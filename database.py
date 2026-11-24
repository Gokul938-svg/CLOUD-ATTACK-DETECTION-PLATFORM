
import sqlite3


DATABASE_NAME = "cloud_attack_detection.db"


# 1. Initialize database
def initialize_database():

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    # Create table if it does not exist
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS cloudtrail_events (
        event_id TEXT PRIMARY KEY,
        username TEXT,
        identity_type TEXT,
        event_name TEXT,
        event_source TEXT,
        source_ip TEXT,
        aws_region TEXT,
        event_time TEXT,
        error_code TEXT
    )
    """)

    # Check existing database columns
    cursor.execute(
        "PRAGMA table_info(cloudtrail_events)"
    )

    existing_columns = [
        column[1] for column in cursor.fetchall()
    ]

    # Add new columns without deleting old records
    new_columns = {
        "login_result": "TEXT",
        "error_message": "TEXT",
        "mfa_used": "TEXT"
    }

    for column_name, column_type in new_columns.items():

        if column_name not in existing_columns:

            cursor.execute(
                f"ALTER TABLE cloudtrail_events "
                f"ADD COLUMN {column_name} {column_type}"
            )

    connection.commit()
    connection.close()


# 2. Save CloudTrail events
def save_events(events):

    connection = sqlite3.connect(DATABASE_NAME)

    cursor = connection.cursor()

    inserted_count = 0

    for event in events:

        # Skip events without Event ID
        if not event.get("Event ID"):
            continue

        # Insert new event
        cursor.execute("""
        INSERT OR IGNORE INTO cloudtrail_events (
            event_id,
            username,
            identity_type,
            event_name,
            event_source,
            source_ip,
            aws_region,
            event_time,
            error_code,
            login_result,
            error_message,
            mfa_used
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event["Event ID"],
            event["Username"],
            event["Identity Type"],
            event["Event Name"],
            event["Event Source"],
            event["Source IP"],
            event["AWS Region"],
            event["Event Time"],
            event["Error Code"],
            event.get("Login Result"),
            event.get("Error Message"),
            event.get("MFA Used")
        ))

        inserted_count += cursor.rowcount

        # Update additional details for existing events
        cursor.execute("""
        UPDATE cloudtrail_events
        SET
            login_result = COALESCE(?, login_result),
            error_message = COALESCE(?, error_message),
            mfa_used = COALESCE(?, mfa_used)
        WHERE event_id = ?
        """, (
            event.get("Login Result"),
            event.get("Error Message"),
            event.get("MFA Used"),
            event["Event ID"]
        ))

    connection.commit()
    connection.close()

    return inserted_count


# 3. Retrieve events from the last 7 days
def get_recent_events():

    connection = sqlite3.connect(DATABASE_NAME)

    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
    SELECT *
    FROM cloudtrail_events
    WHERE event_time >= datetime('now', '-7 days')
    ORDER BY event_time DESC
    """)

    events = cursor.fetchall()

    connection.close()

    return [dict(event) for event in events]


# 4. Initialize database when run directly
if __name__ == "__main__":

    initialize_database()

    print("CloudTrail database initialized successfully!")

    print("Database schema updated successfully!")
