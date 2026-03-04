import boto3
import botocore.exceptions
import time
import json
import re
import csv
from datetime import datetime, timedelta


# Helper function to convert date string to epoch
def date_to_epoch(date_str: str) -> int:
    dt = datetime.strptime(date_str, '%Y-%m-%d %H:%M')
    return int(dt.timestamp())


def chunked_time_ranges(start_epoch: int, end_epoch: int, interval_minutes: int):
    start = datetime.fromtimestamp(start_epoch)
    end = datetime.fromtimestamp(end_epoch)
    delta = timedelta(minutes=interval_minutes)
    current = start

    while current < end:
        chunk_start = int(current.timestamp())
        chunk_end = int(min(current + delta, end).timestamp())
        yield chunk_start, chunk_end
        current += delta


def wait_for_query(client, query_id: str, poll_seconds: int = 2, max_retries: int = 5):
    """
    Wait for a CloudWatch Logs Insights query to finish.
    Retries with exponential backoff on throttling.
    """
    retries = 0
    while True:
        try:
            result = client.get_query_results(queryId=query_id)
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ThrottlingException' and retries < max_retries:
                wait = poll_seconds * (2 ** retries)
                print(f"Throttled on get_query_results, retrying in {wait}s...")
                time.sleep(wait)
                retries += 1
                continue
            raise

        retries = 0
        status = result.get("status")

        if status in ("Scheduled", "Running"):
            time.sleep(poll_seconds)
            continue

        if status == "Complete":
            return result

        raise RuntimeError(f"Query {query_id} ended with status={status}")


def extract_json_objects(message: str, max_objects: int = 5):
    """
    Extract up to `max_objects` balanced JSON objects from a log message.
    Ignores braces inside quoted strings.
    Returns a list of dicts.
    """
    if not message:
        return []

    msg = message
    objects = []
    idx = 0

    while idx < len(msg) and len(objects) < max_objects:
        start_idx = msg.find('{', idx)
        if start_idx == -1:
            break

        brace_count = 0
        in_string = False
        escape = False
        end_idx = None

        for j in range(start_idx, len(msg)):
            ch = msg[j]

            if escape:
                escape = False
                continue

            if ch == '\\':
                escape = True
                continue

            if ch == '"':
                in_string = not in_string
                continue

            if not in_string:
                if ch == '{':
                    brace_count += 1
                elif ch == '}':
                    brace_count -= 1
                    if brace_count == 0:
                        end_idx = j
                        break

        if end_idx is None:
            break

        json_part = msg[start_idx:end_idx + 1]

        try:
            obj = json.loads(json_part)
            if isinstance(obj, dict):
                objects.append(obj)
        except Exception:
            pass

        idx = end_idx + 1

    return objects



def start_query_with_retry(client, max_retries: int = 5, **kwargs):
    """
    Start a CloudWatch Logs Insights query, retrying on throttling.
    """
    for attempt in range(max_retries + 1):
        try:
            return client.start_query(**kwargs)
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ThrottlingException' and attempt < max_retries:
                wait = 2 * (2 ** attempt)
                print(f"Throttled on start_query, retrying in {wait}s...")
                time.sleep(wait)
            else:
                raise


# AWS CloudWatch Logs client
client = boto3.client('logs', region_name='redacted')  # change region if needed

# Prompt for date/time input
start_time_str = input("Enter START date and time (YYYY-MM-DD HH:MM): ")
end_time_str = input("Enter END date and time (YYYY-MM-DD HH:MM): ")
interval_minutes = int(input("Enter interval in minutes: "))

start_epoch = date_to_epoch(start_time_str)
end_epoch = date_to_epoch(end_time_str)

log_group = 'redacted'

all_final_results = []
seen_rows = set()

# Totals across the whole run
total_ids_found = 0
total_q2_scanned = 0
total_q2_matched_ids = 0
total_q2_kept = 0


for chunk_start, chunk_end in chunked_time_ranges(start_epoch, end_epoch, interval_minutes):
    print(f"\nProcessing chunk: {datetime.fromtimestamp(chunk_start)} to {datetime.fromtimestamp(chunk_end)}")

    try:
        # Query 1: find relevant response logs and extract IDs
        query_1 = """
        fields @timestamp, @message, @logStream, @log
        | filter (@message like 'NO_PERMISSION') OR (@message like 'NOT_FOUND')
        | filter @message like 'Method response body after transformations'
        | sort @timestamp desc
        | limit 10000
        """

        response_1 = start_query_with_retry(
            client,
            logGroupName=log_group,
            startTime=chunk_start,
            endTime=chunk_end,
            queryString=query_1,
        )

        query_id_1 = response_1['queryId']

        print("Waiting for first query to complete...")
        result_1 = wait_for_query(client, query_id_1)

        q1_rows = len(result_1.get("results", []))
        if q1_rows == 10000:
            print("WARNING: Query 1 hit the 10,000 row limit. Reduce chunk size or tighten filters.")

        parsed_results_1 = [
            {field['field']: field['value'] for field in row}
            for row in result_1.get('results', [])
        ]

        id_pattern = r"\(([0-9a-fA-F\-]{36})\)"
        id_metadata = {}  # uuid -> {"tPermission": ..., "reasonCode": ...}

        for entry in parsed_results_1:
            message_str_1 = entry.get('@message', '')
            matches = re.findall(id_pattern, message_str_1)
            if not matches:
                continue

            t_permission = None
            reason_code = None
            json_objects_1 = extract_json_objects(message_str_1)
            for obj in json_objects_1:
                if t_permission is None:
                    t_permission = obj.get('tPermission')
                if reason_code is None:
                    reason_code = obj.get('reasonCode')
                if t_permission is not None and reason_code is not None:
                    break

            for uuid in matches:
                if uuid not in id_metadata:
                    id_metadata[uuid] = {
                        "tPermission": t_permission,
                        "reasonCode": reason_code,
                    }

        if not id_metadata:
            print("No IDs found in this chunk.")
            continue

        total_ids_found += len(id_metadata)

        # Per-chunk counters
        scanned_q2 = 0
        matched_id_q2 = 0
        kept_rows_q2 = 0

        # Query 2: broad search, filter matching IDs in Python
        uuid_regex = r"[0-9a-fA-F\-]{36}"

        query_2 = f"""
        fields @timestamp, @message, @logStream, @log
        | filter @message like /{uuid_regex}/
        | filter @message like 'inTransit'
        | filter @message like 'false'
        | filter @message like 'Method request body before transformations'
        | sort @timestamp desc
        | limit 10000
        """

        response_2 = start_query_with_retry(
            client,
            logGroupName=log_group,
            startTime=chunk_start,
            endTime=chunk_end,
            queryString=query_2,
        )

        query_id_2 = response_2['queryId']

        print("Waiting for second query to complete...")
        result_2 = wait_for_query(client, query_id_2)

        q2_rows = len(result_2.get("results", []))
        if q2_rows == 10000:
            print("WARNING: Query 2 hit the 10,000 row limit. Reduce chunk size or tighten filters.")

        parsed_results_2 = [
            {field['field']: field['value'] for field in row}
            for row in result_2.get('results', [])
        ]

        for entry in parsed_results_2:
            scanned_q2 += 1

            cw_timestamp = entry.get('@timestamp', '')
            message_str = entry.get('@message', '')

            # Extract UUID from Query 2 message — no parentheses required here
            uuid_extract_pattern = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
            m = re.search(uuid_extract_pattern, message_str)
            if not m:
                continue

            msg_id = m.group(0)
            if msg_id not in id_metadata:
                continue

            matched_id_q2 += 1

            # Extract all JSON dicts from the message
            json_objects = extract_json_objects(message_str)
            if not json_objects:
                continue

            # Use first JSON object for document extraction
            message_dict = json_objects[0]
            doc = message_dict.get('document') or {}
            if not isinstance(doc, dict):
                doc = {}

            document_type = doc.get('documentType', '') or ''
            document_number = doc.get('documentNumber', '') or ''
            country_code = doc.get('nationality', '') or ''

            dob = doc.get('dateOfBirth') or {}
            formatted_dob = ""

            if isinstance(dob, dict):
                try:
                    day = int(dob.get('day', 0) or 0)
                    month = int(dob.get('month', 0) or 0)
                    year = int(dob.get('year', 0) or 0)
                    if day and month and year:
                        formatted_dob = f"{day:02d}{month:02d}{year}"
                except Exception:
                    formatted_dob = ""

            meta = id_metadata.get(msg_id, {})
            row_obj = {
                "timestamp": cw_timestamp,
                "documentType": document_type,
                "documentNumber": document_number,
                "dateOfBirth": formatted_dob,
                "countryCode": country_code,
                "tPermission": meta.get("tPermission") or "Not Available",
                "reasonCode": meta.get("reasonCode") or "Not Available",
            }

            # Dedup
            row_key = (
                cw_timestamp,
                document_type,
                document_number,
                formatted_dob,
                country_code
            )
            if row_key in seen_rows:
                continue

            seen_rows.add(row_key)
            all_final_results.append(row_obj)
            kept_rows_q2 += 1

        # Roll up chunk totals into run totals
        total_q2_scanned += scanned_q2
        total_q2_matched_ids += matched_id_q2
        total_q2_kept += kept_rows_q2

    except botocore.exceptions.ClientError as e:
        print(f"AWS error during chunk {chunk_start}-{chunk_end}: {e}")
        continue
    except botocore.exceptions.BotoCoreError as e:
        print(f"BotoCore error during chunk {chunk_start}-{chunk_end}: {e}")
        continue


# Final run summary
print("\n=== RUN SUMMARY ===")
print(f"Total IDs found: {total_ids_found}")
print(f"Total Q2 scanned: {total_q2_scanned}")
print(f"Total Q2 matched IDs: {total_q2_matched_ids}")
print(f"Total kept: {total_q2_kept}")
print(f"Total rows in all_final_results: {len(all_final_results)}")

# Output file name using YYYY-MM-DD-HHMM format
start_label = datetime.fromtimestamp(start_epoch).strftime("%Y-%m-%d-%H%M")
end_label = datetime.fromtimestamp(end_epoch).strftime("%Y-%m-%d-%H%M")
csv_output_filename = f"PLS_document_extract_{start_label}_to_{end_label}.csv"

with open(csv_output_filename, 'w', newline='', encoding='utf-8') as csvfile:
    if all_final_results:
        writer = csv.DictWriter(csvfile, fieldnames=all_final_results[0].keys())
        writer.writeheader()
        writer.writerows(all_final_results)

print(f"CSV version saved to: {csv_output_filename}")
