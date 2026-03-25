import boto3
import botocore.exceptions
import time
import json
import re
from datetime import datetime, timedelta
from typing import Optional, List, Dict

# -----------------------------
# Helpers
# -----------------------------
def date_to_epoch(date_str: str) -> int:

    cleaned = date_str.replace("\xa0", " ").strip()
    dt = datetime.strptime(cleaned, "%Y-%m-%d %H:%M")
    return int(dt.timestamp())

def wait_for_query(client, query_id: str, poll_seconds: int = 2, max_retries: int = 5) -> dict:

    retries = 0
    while True:
        try:
            resp = client.get_query_results(queryId=query_id)
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ThrottlingException' and retries < max_retries:
                wait = poll_seconds * (2 ** retries)
                print(f"Throttled on get_query_results, retrying in {wait}s...")
                time.sleep(wait)
                retries += 1
                continue
            raise

        retries = 0
        status = resp.get("status")
        if status in ("Running", "Scheduled"):
            time.sleep(poll_seconds)
            continue
        if status == "Complete":
            return resp
        raise RuntimeError(f"Query {query_id} ended with status={status}")

def run_insights_query(client, log_group: str, start_epoch: int, end_epoch: int, query: str, max_retries: int = 5) -> dict:
    for attempt in range(max_retries + 1):
        try:
            start_resp = client.start_query(
                logGroupName=log_group,
                startTime=start_epoch,
                endTime=end_epoch,
                queryString=query,
            )
            return wait_for_query(client, start_resp["queryId"])
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ThrottlingException' and attempt < max_retries:
                wait = 2 * (2 ** attempt)
                print(f"Throttled on start_query, retrying in {wait}s...")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError("start_query failed after all retries")

def results_to_dicts(query_results_resp: dict) -> List[Dict[str, str]]:
    out: List[Dict[str, str]] = []
    for row in query_results_resp.get("results", []):
        out.append({field["field"]: field.get("value", "") for field in row})
    return out

_CWL_REGEX_SPECIAL = re.compile(r'([\\.+*?^${}()\[\]|])')

def safe_regex_literal(text: str) -> str:
    """
    Escape text for use inside /.../ in CloudWatch Logs Insights regex.
    Escapes only characters special in CWL regex syntax, avoiding
    Python-specific escape sequences that CWL doesn't understand.
    """
    return _CWL_REGEX_SPECIAL.sub(r'\\\1', text or "")

def normalize_smart_quotes(s: str) -> str:
    """
    Normalize smart quotes occasionally seen in copied log text.
    """
    return (
        s.replace("“", '"')
         .replace("”", '"')
         .replace("‘", "'")
         .replace("’", "'")
    )

ID_IN_PARENS = re.compile(r"\(([A-Za-z0-9-]{10,})\)")

def extract_ids_from_text(text: str) -> set:
    if not text:
        return set()
    return set(ID_IN_PARENS.findall(text))

# Robust phrase matcher (case/spacing tolerant). No colon dependency.
RESPONSE_PHRASE_RE = re.compile(
    r"(endpoint|method)\s+response\s+body\s+(before|after)\s+transformations",
    re.IGNORECASE,
)

def extract_json_from_query1_message(message: str) -> Optional[dict]:

    if not message:
        return None

    s = normalize_smart_quotes(message).replace("\xa0", " ")

    colon_index = s.find(":")
    if colon_index == -1:
        colon_index = 0

    decoder = json.JSONDecoder()
    idx = s.find("{", colon_index)
    while idx != -1:
        try:
            obj, _end = decoder.raw_decode(s[idx:])
            return obj
        except json.JSONDecodeError:
            idx = s.find("{", idx + 1)

    return None

def extract_json_after_phrase(message: str, phrase: str) -> dict:

    s = normalize_smart_quotes(message).replace("\xa0", " ")

    lower_s = s.lower()
    lower_phrase = phrase.lower()
    pos = lower_s.find(lower_phrase)
    if pos == -1:
        raise ValueError("Phrase not found in message")

    start = pos + len(lower_phrase)

    decoder = json.JSONDecoder()
    idx = s.find("{", start)
    while idx != -1:
        try:
            obj, _end = decoder.raw_decode(s[idx:])
            return obj
        except json.JSONDecodeError:
            idx = s.find("{", idx + 1)

    raise ValueError("No valid JSON object found after phrase")

def parse_response_message(message: str, phrase_used: str) -> Dict[str, Optional[dict]]:

    outer = extract_json_after_phrase(message, phrase_used)

    body_json = None
    body = outer.get("body")

    if isinstance(body, str):
        candidate = normalize_smart_quotes(body).strip()
        if candidate.startswith("{") and candidate.endswith("}"):
            try:
                body_json = json.loads(candidate)
            except json.JSONDecodeError:
                # sometimes double-escaped
                try:
                    body_json = json.loads(candidate.encode("utf-8").decode("unicode_escape"))
                except Exception:
                    body_json = None

    return {"outer": outer, "body_json": body_json}

def iter_filter_log_events_loggroup(
    client,
    log_group: str,
    start_ms: int,
    end_ms: int,
    filter_pattern: str,
    page_limit: int = 10000,
    max_retries: int = 5,
):

    next_token = None
    while True:
        kwargs = dict(
            logGroupName=log_group,
            startTime=start_ms,
            endTime=end_ms,
            filterPattern=filter_pattern,
            limit=page_limit,
        )
        if next_token:
            kwargs["nextToken"] = next_token

        for attempt in range(max_retries + 1):
            try:
                resp = client.filter_log_events(**kwargs)
                break
            except botocore.exceptions.ClientError as e:
                if e.response['Error']['Code'] == 'ThrottlingException' and attempt < max_retries:
                    wait = 2 * (2 ** attempt)
                    print(f"Throttled on filter_log_events, retrying in {wait}s...")
                    time.sleep(wait)
                else:
                    raise
        else:
            raise RuntimeError("filter_log_events failed after all retries")

        for e in resp.get("events", []):
            yield e

        next_token = resp.get("nextToken")
        if not next_token:
            break

def chunked_time_ranges_ms(start_ms: int, end_ms: int, interval_minutes: int = 10):
    interval_ms = int(timedelta(minutes=interval_minutes).total_seconds() * 1000)
    current = start_ms
    while current < end_ms:
        yield current, min(current + interval_ms, end_ms)
        current += interval_ms


# -----------------------------
# Main
# -----------------------------
def main():
    # TODO: set these
    REGION_NAME = "redacted"
    LOG_GROUP_NAME = "redacted"

    client = boto3.client("logs", region_name=REGION_NAME)

    start_time_str = input("Enter START date and time (YYYY-MM-DD HH:MM): ")
    end_time_str = input("Enter END date and time (YYYY-MM-DD HH:MM): ")
    document_number = input("Enter document number to search: ").strip()

    start_epoch = date_to_epoch(start_time_str)
    end_epoch = date_to_epoch(end_time_str)

    # filter_log_events uses milliseconds
    start_ms = start_epoch * 1000
    end_ms = end_epoch * 1000

    # -----------------------------
    # Query 1: Logs Insights search by document number over time range
    # -----------------------------
    doc_regex = safe_regex_literal(document_number)

    query_1 = f"""
    fields @timestamp, @message, @logStream, @log
    | filter @message like /{doc_regex}/
    | sort @timestamp desc
    | limit 10000
    """

    print("\nRunning Query 1 (time range + document number)...")
    resp_1 = run_insights_query(client, LOG_GROUP_NAME, start_epoch, end_epoch, query_1)

    if resp_1.get("status") != "Complete":
        raise RuntimeError(f"Query 1 did not complete successfully: {resp_1.get('status')}")

    rows_1 = results_to_dicts(resp_1)
    print(f"Query 1 returned {len(rows_1)} rows (may be capped by limit).")

    if not rows_1:
        print("No logs found for that time range and document number.")
        return

    start_ms_q2 = max(0, start_ms - 60 * 5 * 1000)  # -5 minutes
    end_ms_q2 = end_ms + 60 * 5 * 1000              # +5 minutes

    printed_any = False

    for r in rows_1:
        ts = r.get("@timestamp", "")
        msg = r.get("@message", "") or ""
        stream = r.get("@logStream", "") or ""

        ids = extract_ids_from_text(msg)
        if not ids:
            continue

        print("\n--- Query 1 hit ---")
        print(f"@timestamp : {ts}")
        print(f"@logStream : {stream}")
        print(f"UUIDs      : {', '.join(sorted(ids))}")

        q1_json = extract_json_from_query1_message(msg)
        print("\n-- Request JSON --")
        if q1_json is not None:
            print(json.dumps(q1_json, indent=2, ensure_ascii=False))
        else:
            print("(No JSON payload found or could not parse)")

        # For each UUID in this hit, search for the corresponding response
        for the_id in sorted(ids):
            if not stream:
                continue

            filter_pattern = f'"{the_id}"'
            found_response = False

            print(f"\n-- Response search for {the_id} --")
            for chunk_start_ms, chunk_end_ms in chunked_time_ranges_ms(start_ms_q2, end_ms_q2):
                if found_response:
                    break
                for event in iter_filter_log_events_loggroup(
                    client=client,
                    log_group=LOG_GROUP_NAME,
                    start_ms=chunk_start_ms,
                    end_ms=chunk_end_ms,
                    filter_pattern=filter_pattern,
                ):
                    message = event.get("message", "") or ""

                    if f"({the_id})" not in message:
                        continue

                    m = RESPONSE_PHRASE_RE.search(message.replace("\xa0", " "))
                    if not m:
                        continue

                    phrase_used = m.group(0)

                    try:
                        parsed = parse_response_message(message, phrase_used)
                    except Exception as e:
                        print(f"  (Found phrase but parsing failed: {e})")
                        continue

                    print("\n-- Response JSON --")
                    print(f"event time : {datetime.fromtimestamp(event.get('timestamp', 0) / 1000)}")
                    print(f"Matched    : {phrase_used}")
                    print(json.dumps(parsed["outer"], indent=2, ensure_ascii=False))

                    if parsed["body_json"] is not None:
                        print("\n-- Response Body JSON (parsed) --")
                        print(json.dumps(parsed["body_json"], indent=2, ensure_ascii=False))

                    found_response = True
                    printed_any = True
                    break

            if not found_response:
                print("  (No response log found for this ID in the search window)")

    print("\nDONE!")

    if not printed_any:
        print("No request-response pairs could be fully matched.")

if __name__ == "__main__":
    main()


