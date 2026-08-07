"""确保仓库自带的样例日志始终能跑出 README 里写的结果。"""
from pathlib import Path

from bluewarden.cli import main

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"


def test_sample_auth_log_reports_one_brute_force(capsys):
    exit_code = main(["ssh-check", "--log", str(SAMPLE_DIR / "auth.log")])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "检出数量: 1" in captured.out
    assert "203.0.113.5" in captured.out
    assert "T1110.001" in captured.out


def test_sample_access_log_reports_four_findings(capsys):
    exit_code = main(["web-check", "--log", str(SAMPLE_DIR / "access.log")])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert "检出数量: 4" in captured.out
    assert "T1190" in captured.out
    assert "T1595.002" in captured.out
