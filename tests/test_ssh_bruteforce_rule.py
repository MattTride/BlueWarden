from datetime import datetime

from bluewarden.parsers.ssh_auth import SSHAuthEvent
from bluewarden.rules import ssh_bruteforce


def make_event(ip: str, minute: int, second: int, *, success: bool = False, user: str = "root") -> SSHAuthEvent:
    return SSHAuthEvent(
        timestamp=datetime(2026, 8, 7, 21, minute, second),
        ip=ip,
        user=user,
        method="password",
        success=success,
        invalid_user=False,
        raw_line=f"fake sshd line for {ip}",
    )


def test_detects_five_failures_within_window():
    events = [make_event("203.0.113.5", 0, s) for s in (0, 10, 20, 30, 40)]

    findings = ssh_bruteforce.detect(events, window_seconds=60, threshold=5)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.ip == "203.0.113.5"
    assert finding.technique_id == "T1110.001"
    assert finding.severity == "critical"
    assert finding.count == 5
    assert len(finding.evidence) == 5


def test_does_not_flag_below_threshold():
    events = [make_event("203.0.113.5", 0, s) for s in (0, 10, 20)]

    assert ssh_bruteforce.detect(events, window_seconds=60, threshold=5) == []


def test_ignores_successful_logins():
    events = [make_event("203.0.113.5", 0, s, success=True) for s in (0, 10, 20, 30, 40)]

    assert ssh_bruteforce.detect(events, window_seconds=60, threshold=5) == []


def test_failures_outside_window_are_not_combined():
    early = [make_event("203.0.113.5", 0, s) for s in (0, 10)]
    late = [make_event("203.0.113.5", 5, s) for s in (0, 10, 20)]

    assert ssh_bruteforce.detect(early + late, window_seconds=60, threshold=5) == []


def test_separate_ips_tracked_independently():
    events = [make_event("203.0.113.5", 0, s) for s in (0, 10, 20, 30, 40)]
    events += [make_event("198.51.100.9", 0, s) for s in (0, 10)]

    findings = ssh_bruteforce.detect(events, window_seconds=60, threshold=5)

    assert len(findings) == 1
    assert findings[0].ip == "203.0.113.5"
