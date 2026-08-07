from datetime import datetime

from bluewarden.parsers.access_log import AccessLogEntry
from bluewarden.rules import scan_detection


def make_entry(ip: str, second: int, status: int = 404) -> AccessLogEntry:
    return AccessLogEntry(
        timestamp=datetime(2026, 8, 7, 21, 15, second),
        ip=ip,
        method="GET",
        path=f"/probe-{second}",
        status=status,
        size=0,
        referer="-",
        user_agent="curl/7.68.0",
        raw_line=f"fake access line {second}",
    )


def test_detects_high_frequency_burst():
    entries = [make_entry("203.0.113.10", s) for s in range(20)]

    findings = scan_detection.detect(entries, window_seconds=60, threshold=20)

    assert len(findings) == 1
    assert findings[0].ip == "203.0.113.10"
    assert findings[0].technique_id == "T1595.002"
    assert findings[0].count == 20
    assert len(findings[0].evidence) == 5  # 只保留前 5 条样本


def test_does_not_flag_normal_traffic():
    entries = [make_entry("203.0.113.10", 0), make_entry("203.0.113.10", 30)]

    assert scan_detection.detect(entries, window_seconds=60, threshold=20) == []


def test_separate_ips_tracked_independently():
    entries = [make_entry("203.0.113.10", s) for s in range(20)]
    entries += [make_entry("198.51.100.9", s) for s in (0, 1)]

    findings = scan_detection.detect(entries, window_seconds=60, threshold=20)

    assert len(findings) == 1
    assert findings[0].ip == "203.0.113.10"
