from database import initialize_database, get_all_events
from s3_ingestion import collect_s3_cloudtrail_logs
from detection_engine import run_detection_engine


def main():
    print("\n==============================================")
    print(" CLOUD ATTACK DETECTION PLATFORM")
    print("==============================================")
    initialize_database()

    # Central multi-region S3 trail is the source of truth; Event History is regional.
    collection = collect_s3_cloudtrail_logs()

    print("\n=== DATABASE SUMMARY ===")
    events = get_all_events()
    print("Total stored CloudTrail events:", len(events))
    identities = sorted({e.get("username") or "Unknown" for e in events})
    regions = sorted({e.get("aws_region") or "Unknown" for e in events})
    print("Identities:", ", ".join(identities[:30]))
    print("Regions:", ", ".join(regions))

    alerts = run_detection_engine()
    print("\nCollection complete. Detection complete.")
    print("Files processed:", collection["processed"])
    print("Detection results this run:", len(alerts))
    print("Now start dashboard with: streamlit run dashboard.py")


if __name__ == "__main__":
    main()
