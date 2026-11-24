
import json
import boto3

from datetime import datetime, timedelta, timezone


# 1. Connect to AWS
session = boto3.Session(
    profile_name="security-analyst"
)

cloudtrail = session.client(
    "cloudtrail",
    region_name="ap-southeast-2"
)


# 2. Define the last 7 days
end_time = datetime.now(timezone.utc)

start_time = end_time - timedelta(days=7)


# 3. Search ConsoleLogin events
paginator = cloudtrail.get_paginator("lookup_events")

pages = paginator.paginate(
    LookupAttributes=[
        {
            "AttributeKey": "EventName",
            "AttributeValue": "ConsoleLogin"
        }
    ],
    StartTime=start_time,
    EndTime=end_time,
    PaginationConfig={
        "PageSize": 50
    }
)


# 4. Inspect login details
count = 0

for page in pages:

    for event in page.get("Events", []):

        actual_event = json.loads(
            event["CloudTrailEvent"]
        )

        count += 1

        print("\n========== LOGIN EVENT ==========")

        print("Username:", event.get("Username"))

        print("Event Time:", actual_event.get("eventTime"))

        print("Source IP:", actual_event.get("sourceIPAddress"))

        print("User Identity:", actual_event.get("userIdentity"))

        print("Error Code:", actual_event.get("errorCode"))

        print("Error Message:", actual_event.get("errorMessage"))

        print(
            "Response Elements:",
            actual_event.get("responseElements")
        )

        print(
            "Additional Event Data:",
            actual_event.get("additionalEventData")
        )


print("\nTotal ConsoleLogin events:", count)
