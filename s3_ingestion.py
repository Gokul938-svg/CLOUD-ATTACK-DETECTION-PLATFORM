import boto3
import gzip
import json
import sqlite3
from io import BytesIO
from datetime import datetime, timezone, timedelta

from database import DATABASE_NAME, initialize_database, save_events

AWS_PROFILE = "security-analyst"
S3_BUCKET = "aws-cloudtrail-logs-402002811672-c6b9f618"
S3_REGION = "ap-southeast-2"  # Bucket's home/endpoint region
S3_PREFIX = "AWSLogs/402002811672/CloudTrail/"
DAYS_TO_SCAN = 3  # Recent UTC date folders; increase for a wider backfill.


def initialize_tracking_table():
    with sqlite3.connect(DATABASE_NAME) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS s3_processed_objects (
                object_key TEXT PRIMARY KEY, etag TEXT,
                processed_at TEXT, record_count INTEGER
            )
        """)


def connect_to_s3():
    session = boto3.Session(profile_name=AWS_PROFILE)
    client = session.client("s3", region_name=S3_REGION)
    print("S3 connection successful:", S3_BUCKET)
    return client


def discover_cloudtrail_regions(s3_client):
    """Discover actual region folders in the central CloudTrail bucket."""
    response = s3_client.list_objects_v2(
        Bucket=S3_BUCKET, Prefix=S3_PREFIX, Delimiter="/", MaxKeys=1000
    )
    regions = []
    for item in response.get("CommonPrefixes", []):
        folder = item["Prefix"][len(S3_PREFIX):].strip("/")
        if folder and folder not in {"CloudTrail-Digest"}:
            regions.append(folder)
    return sorted(set(regions))


def is_file_processed(object_key, etag):
    with sqlite3.connect(DATABASE_NAME) as connection:
        row = connection.execute(
            "SELECT etag FROM s3_processed_objects WHERE object_key=?", (object_key,)
        ).fetchone()
    return bool(row and row[0] == etag)


def mark_file_processed(object_key, etag, record_count):
    with sqlite3.connect(DATABASE_NAME) as connection:
        connection.execute("""
            INSERT OR REPLACE INTO s3_processed_objects
            (object_key, etag, processed_at, record_count)
            VALUES (?, ?, ?, ?)
        """, (object_key, etag, datetime.now(timezone.utc).isoformat(), record_count))


def normalize_event(actual_event):
    identity = actual_event.get("userIdentity") or {}
    identity_type = identity.get("type", "Unknown")
    session_context = identity.get("sessionContext") or {}
    issuer = session_context.get("sessionIssuer") or {}
    username = identity.get("userName") or issuer.get("userName")
    if identity_type == "Root":
        username = "Root"
    if not username:
        arn = identity.get("arn", "")
        username = arn.split("/")[-1] if arn else None
    username = username or identity.get("invokedBy") or "Unknown"
    response = actual_event.get("responseElements") or {}
    additional = actual_event.get("additionalEventData") or {}
    return {
        "Event ID": actual_event.get("eventID"),
        "Username": username,
        "Identity Type": identity_type,
        "Event Name": actual_event.get("eventName"),
        "Event Source": actual_event.get("eventSource"),
        "Source IP": actual_event.get("sourceIPAddress"),
        "AWS Region": actual_event.get("awsRegion"),
        "Event Time": actual_event.get("eventTime"),
        "Error Code": actual_event.get("errorCode"),
        "Login Result": response.get("ConsoleLogin"),
        "Error Message": actual_event.get("errorMessage"),
        "MFA Used": additional.get("MFAUsed"),
        "Raw Event": actual_event,
    }


def process_s3_file(s3_client, obj):
    key, etag = obj["Key"], obj.get("ETag", "")
    response = s3_client.get_object(Bucket=S3_BUCKET, Key=key)
    compressed = response["Body"].read()
    with gzip.GzipFile(fileobj=BytesIO(compressed)) as stream:
        payload = json.load(stream)
    records = payload.get("Records", [])
    normalized = [normalize_event(record) for record in records]
    inserted = save_events(normalized)
    # Only mark after all events were committed to SQLite.
    mark_file_processed(key, etag, len(records))
    return len(records), inserted


def iter_recent_objects(s3_client, regions):
    paginator = s3_client.get_paginator("list_objects_v2")
    today = datetime.now(timezone.utc).date()
    for region in regions:
        for offset in range(DAYS_TO_SCAN):
            day = today - timedelta(days=offset)
            prefix = f"{S3_PREFIX}{region}/{day:%Y/%m/%d}/"
            for page in paginator.paginate(Bucket=S3_BUCKET, Prefix=prefix):
                for obj in page.get("Contents", []):
                    if obj["Key"].endswith(".json.gz"):
                        yield obj


def collect_s3_cloudtrail_logs():
    print("\n=== MULTI-REGION CLOUDTRAIL COLLECTION ===")
    initialize_database()
    initialize_tracking_table()
    s3 = connect_to_s3()
    regions = discover_cloudtrail_regions(s3)
    if not regions:
        raise RuntimeError("No CloudTrail region folders found. Check S3 list permissions and bucket prefix.")
    print("Discovered regions:", ", ".join(regions))
    print(f"Scanning the latest {DAYS_TO_SCAN} UTC day folders per region.")
    stats = {"found": 0, "processed": 0, "skipped": 0, "records": 0, "inserted": 0, "errors": 0}
    for obj in iter_recent_objects(s3, regions):
        stats["found"] += 1
        key, etag = obj["Key"], obj.get("ETag", "")
        if is_file_processed(key, etag):
            stats["skipped"] += 1
            continue
        try:
            records, inserted = process_s3_file(s3, obj)
            stats["processed"] += 1
            stats["records"] += records
            stats["inserted"] += inserted
            print(f"Processed {key} | records={records} | new={inserted}")
        except Exception as exc:
            stats["errors"] += 1
            print(f"ERROR {key}: {exc}")
    print("\n=== S3 COLLECTION SUMMARY ===")
    print("Regions discovered:", len(regions), regions)
    print("Files found:", stats["found"])
    print("Files processed:", stats["processed"])
    print("Files skipped:", stats["skipped"])
    print("Records read:", stats["records"])
    print("New events inserted:", stats["inserted"])
    print("File errors:", stats["errors"])
    return stats


if __name__ == "__main__":
    collect_s3_cloudtrail_logs()
