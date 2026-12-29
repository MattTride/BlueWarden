"""解析 Linux SSH 认证日志（auth.log / secure）为结构化事件。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .input import open_log

SSH_LINE_PATTERN = re.compile(
    r"^(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})"
    r"\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+(?P<method>password|publickey)\s+for\s+"
    r"(?:(?P<invalid>invalid\s+user)\s+)?"
    r"(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+"
    r"port\s+(?P<port>\d+)\s+ssh2"
)


@dataclass
class SSHAuthEvent:
    timestamp: datetime
    ip: str
    user: str
    method: str  # "password" 或 "publickey"
    success: bool
    invalid_user: bool
    raw_line: str


def parse_line(line: str, *, year: int | None = None) -> SSHAuthEvent | None:
    """解析一行 sshd 认证日志；不是登录相关的行返回 None。

    auth.log 的时间戳不带年份，year 缺省时取当前年份；测试中显式传入 year
    可以让解析结果不依赖运行时的日期。
    """
    match = SSH_LINE_PATTERN.match(line)
    if match is None:
        return None

    timestamp_str = " ".join(match.group("timestamp").split())
    resolved_year = year or datetime.now().year
    try:
        timestamp = datetime.strptime(f"{resolved_year} {timestamp_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None

    return SSHAuthEvent(
        timestamp=timestamp,
        ip=match.group("ip"),
        user=match.group("user"),
        method=match.group("method"),
        success=match.group("result") == "Accepted",
        invalid_user=match.group("invalid") is not None,
        raw_line=line.rstrip("\n"),
    )


def parse_file(path: str | Path, *, year: int | None = None) -> list[SSHAuthEvent]:
    """逐行解析 auth.log 文件，返回所有能识别的 SSH 事件，忽略不相关的行。"""
    events: list[SSHAuthEvent] = []
    with open_log(path) as handle:
        for line in handle:
            event = parse_line(line, year=year)
            if event is not None:
                events.append(event)
    return events
