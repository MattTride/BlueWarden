from datetime import datetime, timedelta, timezone

from bluewarden.parsers import access_log


def test_parses_normal_get_request():
    line = '203.0.113.10 - - [07/Aug/2026:21:15:03 +0000] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'

    entry = access_log.parse_line(line)

    assert entry is not None
    assert entry.timestamp == datetime(2026, 8, 7, 21, 15, 3, tzinfo=timezone.utc)
    assert entry.ip == "203.0.113.10"
    assert entry.method == "GET"
    assert entry.path == "/index.html"
    assert entry.status == 200
    assert entry.size == 1234
    assert entry.user_agent == "Mozilla/5.0"


def test_parses_nonzero_utc_offset():
    line = '203.0.113.10 - - [07/Aug/2026:21:15:03 +0800] "GET / HTTP/1.1" 200 500 "-" "curl/7.68.0"'

    entry = access_log.parse_line(line)

    assert entry is not None
    assert entry.timestamp.utcoffset() == timedelta(hours=8)


def test_parses_suspicious_query_string_without_special_handling():
    line = (
        '203.0.113.10 - - [07/Aug/2026:21:15:06 +0000] '
        '"GET /?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 403 162 "-" "sqlmap/1.6"'
    )

    entry = access_log.parse_line(line)

    assert entry is not None
    assert entry.status == 403
    assert entry.user_agent == "sqlmap/1.6"


def test_handles_dash_size_as_zero():
    line = '203.0.113.10 - - [07/Aug/2026:21:15:07 +0000] "GET /favicon.ico HTTP/1.1" 304 - "-" "curl/7.68.0"'

    entry = access_log.parse_line(line)

    assert entry is not None
    assert entry.size == 0


def test_ignores_unrelated_lines():
    assert access_log.parse_line("not a log line at all") is None


def test_parse_file_reads_multiple_entries(tmp_path):
    log = tmp_path / "access.log"
    log.write_text(
        '203.0.113.10 - - [07/Aug/2026:21:15:03 +0000] "GET / HTTP/1.1" 200 500 "-" "Mozilla/5.0"\n'
        '203.0.113.11 - - [07/Aug/2026:21:15:04 +0000] "GET /admin HTTP/1.1" 404 162 "-" "curl/7.68.0"\n'
    )

    entries = access_log.parse_file(log)

    assert len(entries) == 2
    assert entries[0].ip == "203.0.113.10"
    assert entries[1].status == 404
