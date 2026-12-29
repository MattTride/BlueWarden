"""解析 Nginx / Apache combined 格式访问日志为结构化事件。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .input import open_log

ACCESS_LINE_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+'
    r'\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+[^"]*"\s+'
    r'(?P<status>\d{3})\s+(?P<size>[0-9]{1,20}|-)\s+'
    r'"(?P<referer>[^"]*)"\s+"(?P<user_agent>[^"]*)"'
)


@dataclass
class AccessLogEntry:
    timestamp: datetime
    ip: str
    method: str
    path: str
    status: int
    size: int
    referer: str
    user_agent: str
    raw_line: str


def parse_line(line: str) -> AccessLogEntry | None:
    """解析一行 combined 格式访问日志；不匹配该格式返回 None。"""
    match = ACCESS_LINE_PATTERN.match(line)
    if match is None:
        return None

    try:
        timestamp = datetime.strptime(match.group("timestamp"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    size_str = match.group("size")

    return AccessLogEntry(
        timestamp=timestamp,
        ip=match.group("ip"),
        method=match.group("method"),
        path=match.group("path"),
        status=int(match.group("status")),
        size=int(size_str) if size_str.isdigit() else 0,
        referer=match.group("referer"),
        user_agent=match.group("user_agent"),
        raw_line=line.rstrip("\n"),
    )


def parse_file(path: str | Path) -> list[AccessLogEntry]:
    """逐行解析访问日志文件，返回所有能识别的记录，忽略不相关或格式不符的行。"""
    entries: list[AccessLogEntry] = []
    with open_log(path) as handle:
        for line in handle:
            entry = parse_line(line)
            if entry is not None:
                entries.append(entry)
    return entries
