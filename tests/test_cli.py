import json
from pathlib import Path

from bluewarden.cli import main


def write_log(tmp_path: Path, name: str, content: str) -> str:
    path = tmp_path / name
    path.write_text(content)
    return str(path)


def test_ssh_check_reports_brute_force(tmp_path, capsys):
    lines = "\n".join(
        f"Aug  7 21:00:{s:02d} host sshd[100]: Failed password for root from 203.0.113.5 port 500{s:02d} ssh2"
        for s in (0, 10, 20, 30, 40)
    )
    log = write_log(tmp_path, "auth.log", lines + "\n")

    exit_code = main(["ssh-check", "--log", log])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "T1110.001" in captured.out
    assert "203.0.113.5" in captured.out


def test_ssh_check_clean_log_returns_zero(tmp_path, capsys):
    log = write_log(
        tmp_path,
        "auth.log",
        "Aug  7 21:16:10 host sshd[1]: Accepted password for alice from 198.51.100.7 port 51900 ssh2\n",
    )

    exit_code = main(["ssh-check", "--log", log])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "未发现可疑活动" in captured.out


def test_web_check_reports_sql_injection(tmp_path, capsys):
    log = write_log(
        tmp_path,
        "access.log",
        '203.0.113.10 - - [07/Aug/2026:21:15:06 +0000] "GET /?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 403 162 "-" "sqlmap/1.6"\n',
    )

    exit_code = main(["web-check", "--log", log])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "T1190" in captured.out


def test_web_check_also_runs_scan_detection(tmp_path, capsys):
    lines = "\n".join(
        f'203.0.113.10 - - [07/Aug/2026:21:15:{s:02d} +0000] "GET /probe-{s} HTTP/1.1" 404 0 "-" "curl/7.68.0"'
        for s in range(20)
    )
    log = write_log(tmp_path, "access.log", lines + "\n")

    exit_code = main(["web-check", "--log", log])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "T1595.002" in captured.out


def test_json_report_written(tmp_path):
    lines = "\n".join(
        f"Aug  7 21:00:{s:02d} host sshd[100]: Failed password for root from 203.0.113.5 port 500{s:02d} ssh2"
        for s in (0, 10, 20, 30, 40)
    )
    log = write_log(tmp_path, "auth.log", lines + "\n")
    json_path = tmp_path / "report.json"

    exit_code = main(["ssh-check", "--log", log, "--json", str(json_path)])

    assert exit_code == 1
    assert json_path.exists()
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(data) == 1
    assert data[0]["technique_id"] == "T1110.001"
    assert data[0]["ip"] == "203.0.113.5"
