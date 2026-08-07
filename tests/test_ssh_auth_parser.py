from datetime import datetime

from bluewarden.parsers import ssh_auth


def test_parses_failed_password_for_known_user():
    line = "Aug  7 21:15:03 host sshd[1234]: Failed password for root from 203.0.113.5 port 51515 ssh2"

    event = ssh_auth.parse_line(line, year=2026)

    assert event is not None
    assert event.timestamp == datetime(2026, 8, 7, 21, 15, 3)
    assert event.ip == "203.0.113.5"
    assert event.user == "root"
    assert event.method == "password"
    assert event.success is False
    assert event.invalid_user is False


def test_parses_failed_password_for_invalid_user():
    line = "Aug  7 21:15:15 host sshd[1234]: Failed password for invalid user oracle from 203.0.113.5 port 51520 ssh2"

    event = ssh_auth.parse_line(line, year=2026)

    assert event is not None
    assert event.user == "oracle"
    assert event.invalid_user is True
    assert event.success is False


def test_parses_accepted_publickey():
    line = "Aug  7 21:16:12 host sshd[1234]: Accepted publickey for alice from 198.51.100.7 port 51900 ssh2"

    event = ssh_auth.parse_line(line, year=2026)

    assert event is not None
    assert event.method == "publickey"
    assert event.success is True
    assert event.invalid_user is False


def test_ignores_unrelated_lines():
    line = "Aug  7 21:17:00 host CRON[999]: pam_unix(cron:session): session opened for user root"

    assert ssh_auth.parse_line(line, year=2026) is None


def test_defaults_to_current_year_when_not_given():
    line = "Aug  7 21:15:03 host sshd[1234]: Failed password for root from 203.0.113.5 port 51515 ssh2"

    event = ssh_auth.parse_line(line)

    assert event is not None
    assert event.timestamp.year == datetime.now().year


def test_parse_file_skips_unrelated_lines(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Aug  7 21:15:03 host sshd[1234]: Failed password for root from 203.0.113.5 port 51515 ssh2\n"
        "Aug  7 21:15:04 host CRON[999]: session opened for user root\n"
        "Aug  7 21:16:10 host sshd[1235]: Accepted password for alice from 198.51.100.7 port 51900 ssh2\n"
    )

    events = ssh_auth.parse_file(log, year=2026)

    assert len(events) == 2
    assert events[0].ip == "203.0.113.5"
    assert events[0].success is False
    assert events[1].user == "alice"
    assert events[1].success is True
