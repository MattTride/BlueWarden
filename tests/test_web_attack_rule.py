from datetime import datetime

from bluewarden.parsers.access_log import AccessLogEntry
from bluewarden.rules import web_attacks


def make_entry(path: str, ip: str = "203.0.113.10") -> AccessLogEntry:
    return AccessLogEntry(
        timestamp=datetime(2026, 8, 7, 21, 15, 0),
        ip=ip,
        method="GET",
        path=path,
        status=200,
        size=100,
        referer="-",
        user_agent="sqlmap/1.6",
        raw_line=f"fake access line for {path}",
    )


def test_detects_sql_injection_pattern():
    findings = web_attacks.detect([make_entry("/?id=1%27%20OR%20%271%27=%271")])

    assert len(findings) == 1
    assert findings[0].technique_id == "T1190"
    assert findings[0].rule == "web_attack_sql_injection"


def test_detects_xss_pattern():
    findings = web_attacks.detect([make_entry("/search?q=%3Cscript%3Ealert(1)%3C/script%3E")])

    assert len(findings) == 1
    assert findings[0].rule == "web_attack_xss"


def test_detects_path_traversal_pattern():
    findings = web_attacks.detect([make_entry("/files?path=../../../../etc/passwd")])

    assert len(findings) == 1
    assert findings[0].rule == "web_attack_path_traversal"


def test_ignores_normal_requests():
    assert web_attacks.detect([make_entry("/index.html")]) == []


def test_one_request_counts_once_even_if_multiple_signatures_match():
    # 路径同时含 "../" 和 "<script>"，只应归为命中的第一个特征，不重复计数
    findings = web_attacks.detect([make_entry("/../../<script>alert(1)</script>")])

    assert len(findings) == 1
