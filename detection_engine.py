
import hashlib
import ipaddress
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from database import get_all_events, initialize_database, save_alerts

FAILED_LOGIN_THRESHOLD = 5
BRUTE_FORCE_THRESHOLD = 10
TIME_WINDOW_MINUTES = 5
REPEATED_DENIED_THRESHOLD = 5
DENIED_WINDOW_MINUTES = 10

IAM_PRIVILEGE_EVENTS = {
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy",
    "PutUserPolicy", "PutRolePolicy", "PutGroupPolicy",
    "CreatePolicyVersion", "SetDefaultPolicyVersion", "AddUserToGroup",
    "CreateRole", "UpdateAssumeRolePolicy", "CreateLoginProfile",
    "UpdateLoginProfile", "PutRolePermissionsBoundary",
    "PutUserPermissionsBoundary", "DeleteRolePermissionsBoundary",
    "DeleteUserPermissionsBoundary",
}
ACCESS_KEY_EVENTS = {"CreateAccessKey"}
S3_POLICY_EVENTS = {"PutBucketPolicy", "DeleteBucketPolicy"}
CLOUDTRAIL_TAMPERING_EVENTS = {
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors",
    "PutInsightSelectors",
}


def _parse_time(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return None


def _raw(event):
    value = event.get("raw_event")
    if isinstance(value, dict):
        return value
    if value:
        try:
            return json.loads(value)
        except (ValueError, TypeError):
            pass
    return {}


def _alert(rule, severity, event, reason, source_ids=None):
    ids = sorted(set(source_ids or [event.get("event_id", "")]))
    material = rule + "|" + "|".join(ids)
    alert_id = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return {
        "alert_id": alert_id,
        "detection_type": rule,
        "severity": severity,
        "username": event.get("username") or "Unknown",
        "event_name": event.get("event_name"),
        "source_ip": event.get("source_ip"),
        "aws_region": event.get("aws_region"),
        "reason": reason,
        "timestamp": event.get("event_time"),
        "source_event_ids": ids,
    }


def detect_failed_logins(events):
    alerts = []
    for event in events:
        if event.get("event_name") == "ConsoleLogin" and (event.get("login_result") or "").lower() == "failure":
            alerts.append(_alert("Failed Login", "Low", event, "Failed AWS console login attempt."))
    return alerts


def _failure_groups(events):
    failures = [e for e in events if e.get("event_name") == "ConsoleLogin" and (e.get("login_result") or "").lower() == "failure"]
    groups = defaultdict(list)
    for event in failures:
        if _parse_time(event.get("event_time")):
            groups[(event.get("username"), event.get("source_ip"))].append(event)
    for group in groups.values():
        group.sort(key=lambda e: _parse_time(e["event_time"]))
    return groups


def _window_alerts(events, threshold, rule, severity, minutes, reason_prefix):
    alerts = []
    for (username, source_ip), group in _failure_groups(events).items():
        left = 0
        for right, current in enumerate(group):
            current_time = _parse_time(current["event_time"])
            while left <= right and current_time - _parse_time(group[left]["event_time"]) > timedelta(minutes=minutes):
                left += 1
            window = group[left:right + 1]
            if len(window) >= threshold:
                ids = [item["event_id"] for item in window]
                alerts.append(_alert(
                    rule, severity, current,
                    f"{reason_prefix}: {len(window)} failed login attempts for {username} from {source_ip or 'unknown IP'} within {minutes} minutes.",
                    ids,
                ))
                # One alert per completed threshold window; do not emit for every later event in same burst.
                break
    return alerts


def detect_repeated_failed_logins(events):
    return _window_alerts(events, FAILED_LOGIN_THRESHOLD, "Repeated Failed Login", "Medium", TIME_WINDOW_MINUTES, "Repeated login activity")


def detect_brute_force(events):
    return _window_alerts(events, BRUTE_FORCE_THRESHOLD, "Brute Force", "High", TIME_WINDOW_MINUTES, "Possible brute-force activity")


def detect_iam_privilege_changes(events):
    return [_alert("IAM Privilege Change", "High", e, f"Sensitive IAM permission or trust configuration changed: {e.get('event_name')}.") for e in events if e.get("event_name") in IAM_PRIVILEGE_EVENTS]


def detect_access_key_creation(events):
    """Detect successful and denied IAM access-key creation attempts.

    Policy:
      - Successful creation by the root identity: Critical
      - Successful creation by an IAM/other identity: High
      - Denied creation attempt: High

    The normalized event fields are preferred. Raw CloudTrail JSON is used as
    a fallback so this rule also works when identity/error details are only
    present inside raw_event.
    """
    alerts = []

    for event in events:
        if event.get("event_name") not in ACCESS_KEY_EVENTS:
            continue

        raw = _raw(event)
        identity = raw.get("userIdentity") or {}
        request = raw.get("requestParameters") or {}
        response = raw.get("responseElements") or {}
        response_key = response.get("accessKey") or {}

        # Who performed the API call (not the user receiving the new key).
        actor = str(
            event.get("username")
            or identity.get("userName")
            or identity.get("arn")
            or "Unknown"
        ).strip()

        identity_type = str(
            event.get("identity_type")
            or identity.get("type")
            or ""
        ).strip()

        actor_arn = str(identity.get("arn") or "").strip()

        is_root = (
            actor.lower() == "root"
            or identity_type.lower() == "root"
            or actor_arn.endswith(":root")
        )

        # errorCode is absent on successful CloudTrail API calls.
        error_code = event.get("error_code") or raw.get("errorCode")

        target_user = (
            request.get("userName")
            or response_key.get("userName")
            or event.get("target_user")
            or "Unknown"
        )

        if error_code:
            severity = "High"
            reason = (
                f"Access-key creation for IAM user {target_user} was denied "
                f"({error_code}). Verify whether the attempt was authorized."
            )

        elif is_root:
            severity = "Critical"
            reason = (
                f"Root account successfully created a new IAM access key "
                f"for {target_user}. Review this sensitive root-account action."
            )

        else:
            severity = "High"
            reason = (
                f"A new IAM access key was successfully created for "
                f"{target_user}. Verify that the action was authorized."
            )

        alerts.append(
            _alert(
                "Access Key Creation",
                severity,
                event,
                reason
            )
        )

    return alerts


def detect_suspicious_api_activity(events):
    denied = [e for e in events if e.get("error_code") and any(token in e["error_code"].lower() for token in ("accessdenied", "unauthorized", "notauthorized"))]
    groups = defaultdict(list)
    for event in denied:
        dt = _parse_time(event.get("event_time"))
        if dt:
            groups[(event.get("username"), event.get("source_ip"))].append(event)
    alerts = []
    for (username, ip), group in groups.items():
        group.sort(key=lambda e: _parse_time(e["event_time"]))
        left = 0
        for right, current in enumerate(group):
            now = _parse_time(current["event_time"])
            while left <= right and now - _parse_time(group[left]["event_time"]) > timedelta(minutes=DENIED_WINDOW_MINUTES):
                left += 1
            window = group[left:right + 1]
            if len(window) >= REPEATED_DENIED_THRESHOLD:
                alerts.append(_alert("Suspicious API Activity", "Medium", current,
                    f"{len(window)} denied API requests by {username} from {ip or 'unknown IP'} within {DENIED_WINDOW_MINUTES} minutes.",
                    [x["event_id"] for x in window]))
                break
    return alerts


def detect_s3_bucket_policy_changes(events):
    return [_alert("S3 Bucket Policy Change", "High", e, f"S3 bucket access policy was changed: {e.get('event_name')}.") for e in events if e.get("event_name") in S3_POLICY_EVENTS]


def detect_cloudtrail_tampering(events):
    return [_alert("CloudTrail Tampering", "Critical", e, f"CloudTrail logging or trail configuration was modified: {e.get('event_name')}.") for e in events if e.get("event_name") in CLOUDTRAIL_TAMPERING_EVENTS]


def _is_public_cidr(value):
    try:
        network = ipaddress.ip_network(value, strict=False)
        return network.prefixlen == 0
    except (ValueError, TypeError):
        return False


def detect_security_group_exposure(events):
    alerts = []
    for event in events:
        if event.get("event_name") != "AuthorizeSecurityGroupIngress":
            continue
        request = _raw(event).get("requestParameters") or {}
        permissions = request.get("ipPermissions") or request.get("IpPermissions") or []
        exposed = []
        for permission in permissions:
            from_port = permission.get("fromPort", permission.get("FromPort"))
            to_port = permission.get("toPort", permission.get("ToPort"))
            ranges = permission.get("ipRanges") or permission.get("IpRanges") or []
            ipv6 = permission.get("ipv6Ranges") or permission.get("Ipv6Ranges") or []
            public = any(_is_public_cidr(x.get("cidrIp", x.get("CidrIp"))) for x in ranges)
            public = public or any(_is_public_cidr(x.get("cidrIpv6", x.get("CidrIpv6"))) for x in ipv6)
            if public:
                exposed.append(f"ports {from_port}-{to_port}")
        if exposed:
            alerts.append(_alert("Security Group Exposure", "High", event,
                "Security group ingress allows public internet access (0.0.0.0/0 or ::/0): " + ", ".join(exposed)))
    return alerts


def detect_unusual_ip_region(events):
    """Flag new source IPs against a per-identity baseline; ignore ConsoleLogin region routing."""
    eligible = [e for e in events if e.get("username") not in (None, "Unknown", "cloudtrail.amazonaws.com")
                and e.get("identity_type") in ("IAMUser", "Root", "AssumedRole") and e.get("source_ip")]
    parsed = [(e, _parse_time(e.get("event_time"))) for e in eligible]
    parsed = [(e, dt) for e, dt in parsed if dt]
    parsed.sort(key=lambda pair: pair[1])
    history = defaultdict(list)
    alerts = []
    for event, dt in parsed:
        user = event["username"]
        prior = history[user]
        # Require a meaningful baseline before calling an IP unusual.
        if len(prior) >= 5 and event["source_ip"] not in {x[0] for x in prior}:
            alerts.append(_alert("Unusual IP / Region", "Medium", event,
                f"New source IP {event['source_ip']} observed for {user} after {len(prior)} earlier events. Region: {event.get('aws_region') or 'unknown'}."))
        # Console sign-in region can be determined by AWS sign-in routing; do not baseline it as geo evidence.
        if event.get("event_name") != "ConsoleLogin":
            prior.append((event["source_ip"], event.get("aws_region")))
    return alerts


def run_detection_engine():
    initialize_database()
    events = get_all_events()  # No aws_region filter: all collected regions are analysed together.
    rules = [
        detect_failed_logins,
        detect_repeated_failed_logins,
        detect_brute_force,
        detect_iam_privilege_changes,
        detect_access_key_creation,
        detect_suspicious_api_activity,
        detect_s3_bucket_policy_changes,
        detect_cloudtrail_tampering,
        detect_security_group_exposure,
        detect_unusual_ip_region,
    ]
    alerts = []
    print("\n=== CLOUD ATTACK DETECTION ENGINE ===")
    print("Events analysed across all regions:", len(events))
    for rule in rules:
        results = rule(events)
        alerts.extend(results)
        print(f"{rule.__name__}: {len(results)} alert(s)")
    new_alerts = save_alerts(alerts)
    print("Total detection results:", len(alerts))
    print("New alerts saved:", new_alerts)
    return alerts


if __name__ == "__main__":
    run_detection_engine()
