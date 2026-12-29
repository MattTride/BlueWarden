from datetime import datetime

from bluewarden import report
from bluewarden.rules.finding import Finding


def make_finding() -> Finding:
    return Finding(
        rule="ssh_brute_force",
        technique_id="T1110.001",
        technique_name="Brute Force: Password Guessing",
        severity="critical",
        ip="203.0.113.5",
        summary="203.0.113.5 在 60 秒内 5 次 SSH 登录失败，疑似暴力破解",
        count=5,
        window_start=datetime(2026, 8, 7, 21, 0, 0),
        window_end=datetime(2026, 8, 7, 21, 0, 40),
        evidence=["line 1", "line 2"],
    )


def test_to_console_reports_no_findings():
    text = report.to_console([], source="auth.log")

    assert "未发现可疑活动" in text
    assert "auth.log" in text


def test_to_console_includes_finding_details():
    text = report.to_console([make_finding()], source="auth.log")

    assert "T1110.001" in text
    assert "203.0.113.5" in text
    assert "CRITICAL" in text


def test_to_json_serializes_timestamps_as_iso_strings():
    data = report.to_json([make_finding()])

    assert len(data) == 1
    assert data[0]["window_start"] == "2026-08-07T21:00:00"
    assert data[0]["window_end"] == "2026-08-07T21:00:40"
    assert data[0]["technique_id"] == "T1110.001"


def test_write_json_round_trips(tmp_path):
    import json

    path = tmp_path / "report.json"
    report.write_json([make_finding()], path)

    data = json.loads(path.read_text(encoding="utf-8"))
    assert len(data) == 1
    assert data[0]["ip"] == "203.0.113.5"
