"""Shared readers for current and rotated UTF-8 logs."""
import gzip
from pathlib import Path
from typing import TextIO


def open_log(path: str | Path) -> TextIO:
    if Path(path).suffix.lower() == ".gz":
        return gzip.open(path, "rt", encoding="utf-8-sig")
    return open(path, encoding="utf-8-sig")
