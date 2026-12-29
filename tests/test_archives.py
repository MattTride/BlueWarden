import gzip
import json

import pytest

from bluewarden.cli import main
from bluewarden.parsers.access_log import parse_line


def test_archive_year_and_invalid_dates(tmp_path):
    log = tmp_path / "auth.log.1.gz"
    output = tmp_path / "report.json"
    with gzip.open(log, "wt", encoding="utf-8-sig") as handle:
        for date in ["Feb 30", "Feb 29"]:
            handle.write(f"{date} 12:30:01 lab sshd[1]: Failed password for a from 192.0.2.1 port 1234 ssh2\n")
    assert main(["ssh-check", "--log", str(log), "--threshold", "1", "--year", "2024",
                 "--json", str(output)]) == 1
    assert json.loads(output.read_text(encoding="utf-8"))[0]["window_start"] == "2024-02-29T12:30:01"


def test_bad_access_date_is_ignored():
    assert parse_line('192.0.2.1 - - [31/Feb/2024:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-"') is None


@pytest.mark.parametrize("extra", [["--window", "-1"], ["--threshold", "0"], ["--year", "0"]])
def test_bad_arguments(extra):
    with pytest.raises(SystemExit) as error:
        main(["ssh-check", "--log", "sample_logs/auth.log", *extra])
    assert error.value.code == 2


def test_input_is_preserved(tmp_path):
    log = tmp_path / "input.log"
    log.write_text("keep this")
    with pytest.raises(SystemExit) as error:
        main(["web-check", "--log", str(log), "--json", str(log)])
    assert error.value.code == 2
    assert log.read_text() == "keep this"


def test_corrupt_archive_is_an_error(tmp_path):
    log = tmp_path / "broken.gz"
    log.write_bytes(b"broken")
    with pytest.raises(SystemExit) as error:
        main(["web-check", "--log", str(log)])
    assert error.value.code == 2
