"""Offline smoke test for all 10 detection rules; does not connect to AWS or alter SQLite."""
from datetime import datetime, timedelta, timezone
from detection_engine import (
    detect_failed_logins, detect_repeated_failed_logins, detect_brute_force,
    detect_iam_privilege_changes, detect_access_key_creation,
    detect_suspicious_api_activity, detect_s3_bucket_policy_changes,
    detect_cloudtrail_tampering, detect_security_group_exposure,
    detect_unusual_ip_region,
)

now = datetime.now(timezone.utc)

def event(event_id, name="DescribeInstances", user="TestUser", ip="10.0.0.1",
          error=None, login=None, raw=None, minute=0, region="ap-southeast-2"):
    return {
        "event_id": event_id, "username": user, "identity_type": "IAMUser",
        "event_name": name, "event_source": "ec2.amazonaws.com",
        "source_ip": ip, "aws_region": region,
        "event_time": (now + timedelta(minutes=minute)).isoformat(),
        "error_code": error, "login_result": login, "raw_event": raw or {},
    }

sample = [event("fail-1", name="ConsoleLogin", login="Failure")]
sample += [event(f"repeat-{i}", name="ConsoleLogin", login="Failure", minute=i / 10) for i in range(5)]
sample += [event(f"brute-{i}", name="ConsoleLogin", login="Failure", minute=i / 20) for i in range(10)]
sample += [event("iam", name="AttachUserPolicy")]
sample += [event("key", name="CreateAccessKey")]
sample += [event(f"deny-{i}", error="AccessDenied", minute=i / 10) for i in range(5)]
sample += [event("bucket", name="PutBucketPolicy")]
sample += [event("trail", name="StopLogging")]
sample += [event("sg", name="AuthorizeSecurityGroupIngress", raw={"requestParameters": {"ipPermissions": [{"fromPort": 22, "toPort": 22, "ipRanges": [{"cidrIp": "0.0.0.0/0"}]}]}})]
sample += [event(f"baseline-{i}", ip="192.0.2.10", minute=i) for i in range(6)]
sample += [event("new-ip", ip="198.51.100.25", minute=7)]

rules = [
    detect_failed_logins, detect_repeated_failed_logins, detect_brute_force,
    detect_iam_privilege_changes, detect_access_key_creation,
    detect_suspicious_api_activity, detect_s3_bucket_policy_changes,
    detect_cloudtrail_tampering, detect_security_group_exposure,
    detect_unusual_ip_region,
]
for rule in rules:
    results = rule(sample)
    assert results, f"FAILED: {rule.__name__}"
    print(f"PASS: {rule.__name__} ({len(results)} alert(s))")
print("\nAll 10 detection rule smoke tests passed.")
