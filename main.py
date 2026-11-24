
import json
import boto3
import pandas as pd

from datetime import datetime, timezone

from database import initialize_database, save_events


# 1. Initialize database
initialize_database()

print("CloudAttackDetection Platform Started!")


# 2. Connect to AWS
session = boto3.Session(
    profile_name="security-analyst"
)

cloudtrail = session.client(
    "cloudtrail",
    region_name="ap-southeast-2"
)

print("AWS CloudTrail connection successful!")


# 3. Define today's time window in UTC
end_time = datetime.now(timezone.utc)

start_time = end_time.replace(
    hour=0,
    minute=0,
    second=0,
    microsecond=0
)

print("\nCollecting today's CloudTrail events...")
print("Start Time (UTC):", start_time)
print("End Time (UTC):", end_time)


# 4. Create a paginator
paginator = cloudtrail.get_paginator(
    "lookup_events"
)

pages = paginator.paginate(
    StartTime=start_time,
    EndTime=end_time,
    PaginationConfig={
        "PageSize": 50
    }
)


# 5. Collect events from all pages
aws_events = []

page_count = 0

for page in pages:

    page_count += 1

    page_events = page.get("Events", [])

    aws_events.extend(page_events)

    print(
        f"Page {page_count}: "
        f"{len(page_events)} events collected"
    )


print("\nTotal Events Collected:", len(aws_events))


# 6. Process all collected events
processed_events = []

for event in aws_events:

    actual_event = json.loads(
        event["CloudTrailEvent"]
    )

    user_identity = actual_event.get(
        "userIdentity", {}
    )

    username = (
        user_identity.get("userName")
        or event.get("Username")
        or "Unknown"
    )

    identity_type = user_identity.get(
        "type", "Unknown"
    )

    # Extract login-related information
    response_elements = (
        actual_event.get("responseElements") or {}
    )

    additional_event_data = (
        actual_event.get("additionalEventData") or {}
    )

    login_result = response_elements.get(
        "ConsoleLogin"
    )

    error_message = actual_event.get(
        "errorMessage"
    )

    mfa_used = additional_event_data.get(
        "MFAUsed"
    )

    processed_event = {

        "Event ID": actual_event.get("eventID"),

        "Username": username,

        "Identity Type": identity_type,

        "Event Name": actual_event.get("eventName"),

        "Event Source": actual_event.get("eventSource"),

        "Source IP": actual_event.get("sourceIPAddress"),

        "AWS Region": actual_event.get("awsRegion"),

        "Event Time": actual_event.get("eventTime"),

        "Error Code": actual_event.get("errorCode"),

        "Login Result": login_result,

        "Error Message": error_message,

        "MFA Used": mfa_used
    }

    processed_events.append(processed_event)


# 7. Save collected events into database
inserted_count = save_events(
    processed_events
)

print("\n========== DATABASE STATUS ==========")

print("New Events Inserted:", inserted_count)


# 8. Create DataFrame
df = pd.DataFrame(
    processed_events
)


# 9. Display event summary
print("\n========== AWS CLOUDTRAIL EVENT SUMMARY ==========")

if not df.empty:

    print(
        "Total Events Collected:",
        len(df)
    )

    print(
        "Unique Identities:",
        df["Username"].nunique()
    )

    failed_events = df["Error Code"].notna().sum()

    print(
        "Events With Error Codes:",
        failed_events
    )

    successful_or_no_error_events = (
        len(df) - failed_events
    )

    print(
        "Events Without Error Codes:",
        successful_or_no_error_events
    )

    login_events = df[
        df["Event Name"] == "ConsoleLogin"
    ]

    print(
        "Console Login Events:",
        len(login_events)
    )

    print(
        "Console Login Failures:",
        (login_events["Login Result"] == "Failure").sum()
    )

else:

    print(
        "No CloudTrail events found for today."
    )


# 10. Collection completed
print("\n========================================")

print("CloudTrail Event Collection Completed!")

print("========================================")
