import json
import sqlite3
from pathlib import Path

DATABASE_NAME = str(Path(__file__).resolve().with_name("cloud_attack_detection.db"))


def get_connection():
    connection = sqlite3.connect(DATABASE_NAME, timeout=30)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database():
    with get_connection() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS cloudtrail_events (
                event_id TEXT PRIMARY KEY,
                username TEXT,
                identity_type TEXT,
                event_name TEXT,
                event_source TEXT,
                source_ip TEXT,
                aws_region TEXT,
                event_time TEXT,
                error_code TEXT,
                login_result TEXT,
                error_message TEXT,
                mfa_used TEXT,
                raw_event TEXT
            )
        """)
        existing = {row[1] for row in connection.execute("PRAGMA table_info(cloudtrail_events)")}
        migrations = {
            "login_result": "TEXT",
            "error_message": "TEXT",
            "mfa_used": "TEXT",
            "raw_event": "TEXT",
        }
        for name, kind in migrations.items():
            if name not in existing:
                connection.execute(f"ALTER TABLE cloudtrail_events ADD COLUMN {name} {kind}")
        connection.execute("UPDATE cloudtrail_events SET username='Root' WHERE lower(username)='root'")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                alert_id TEXT PRIMARY KEY,
                detection_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                username TEXT,
                event_name TEXT,
                source_ip TEXT,
                aws_region TEXT,
                reason TEXT,
                timestamp TEXT,
                source_event_ids TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        connection.execute("CREATE INDEX IF NOT EXISTS idx_events_time ON cloudtrail_events(event_time)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON cloudtrail_events(username)")
        connection.execute("CREATE INDEX IF NOT EXISTS idx_alerts_time ON security_alerts(timestamp)")


def save_events(events):
    inserted = 0
    with get_connection() as connection:
        for event in events:
            event_id = event.get("Event ID") or event.get("event_id")
            if not event_id:
                continue
            username = event.get("Username") or event.get("username") or "Unknown"
            identity_type = event.get("Identity Type") or event.get("identity_type") or "Unknown"
            if identity_type == "Root":
                username = "Root"
            raw = event.get("Raw Event") or event.get("raw_event")
            if isinstance(raw, dict):
                raw = json.dumps(raw, separators=(",", ":"), default=str)
            cursor = connection.execute("""
                INSERT OR IGNORE INTO cloudtrail_events (
                    event_id, username, identity_type, event_name, event_source,
                    source_ip, aws_region, event_time, error_code, login_result,
                    error_message, mfa_used, raw_event
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event_id, username, identity_type,
                event.get("Event Name") or event.get("event_name"),
                event.get("Event Source") or event.get("event_source"),
                event.get("Source IP") or event.get("source_ip"),
                event.get("AWS Region") or event.get("aws_region"),
                event.get("Event Time") or event.get("event_time"),
                event.get("Error Code") or event.get("error_code"),
                event.get("Login Result") or event.get("login_result"),
                event.get("Error Message") or event.get("error_message"),
                event.get("MFA Used") or event.get("mfa_used"),
                raw,
            ))
            inserted += cursor.rowcount
            # Backfill additional fields if an event was first saved by the older collector.
            connection.execute("""
                UPDATE cloudtrail_events SET
                    login_result=COALESCE(login_result, ?),
                    error_message=COALESCE(error_message, ?),
                    mfa_used=COALESCE(mfa_used, ?),
                    raw_event=COALESCE(raw_event, ?),
                    username=CASE WHEN username IS NULL OR username='Unknown' THEN ? ELSE username END
                WHERE event_id=?
            """, (
                event.get("Login Result") or event.get("login_result"),
                event.get("Error Message") or event.get("error_message"),
                event.get("MFA Used") or event.get("mfa_used"), raw,
                username, event_id,
            ))
    return inserted


def get_all_events():
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM cloudtrail_events ORDER BY event_time DESC").fetchall()
    return [dict(row) for row in rows]


def get_recent_events(days=7):
    with get_connection() as connection:
        rows = connection.execute(
            "SELECT * FROM cloudtrail_events WHERE event_time >= datetime('now', ?) ORDER BY event_time DESC",
            (f"-{int(days)} days",),
        ).fetchall()
    return [dict(row) for row in rows]


def save_alerts(alerts):
    inserted = 0
    with get_connection() as connection:
        for alert in alerts:
            cursor = connection.execute("""
                INSERT OR IGNORE INTO security_alerts (
                    alert_id, detection_type, severity, username, event_name,
                    source_ip, aws_region, reason, timestamp, source_event_ids
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert["alert_id"], alert["detection_type"], alert["severity"],
                alert.get("username"), alert.get("event_name"), alert.get("source_ip"),
                alert.get("aws_region"), alert.get("reason"), alert.get("timestamp"),
                json.dumps(alert.get("source_event_ids", [])),
            ))
            inserted += cursor.rowcount
    return inserted


def get_alerts():
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM security_alerts ORDER BY timestamp DESC").fetchall()
    return [dict(row) for row in rows]


if __name__ == "__main__":
    initialize_database()
    print("Database schema ready:", DATABASE_NAME)
