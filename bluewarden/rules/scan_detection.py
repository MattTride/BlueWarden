"""扫描行为探测：同一 IP 在短时间内发起大量请求。

判定依据：同一 IP 在滑动时间窗内的请求数达到阈值——不区分状态码，因为
批量探测既可能收获大量 404，也可能命中真实存在的路径而返回 200/403。
对应 MITRE ATT&CK 技术：T1595.002（Active Scanning: Vulnerability Scanning）。
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from bluewarden.parsers.access_log import AccessLogEntry
from bluewarden.rules.attack_mapping import ATTACK_TECHNIQUES
from bluewarden.rules.finding import Finding

TECHNIQUE_ID = "T1595.002"


def detect(
    entries: list[AccessLogEntry],
    *,
    window_seconds: int = 60,
    threshold: int = 20,
) -> list[Finding]:
    """在访问日志里找出同一 IP 短时间内的高频请求。"""
    by_ip: dict[str, list[AccessLogEntry]] = defaultdict(list)
    for entry in entries:
        by_ip[entry.ip].append(entry)

    window = timedelta(seconds=window_seconds)
    findings: list[Finding] = []

    for ip, ip_entries in by_ip.items():
        ip_entries.sort(key=lambda e: e.timestamp)
        for current in ip_entries:
            window_start = current.timestamp - window
            in_window = [e for e in ip_entries if window_start <= e.timestamp <= current.timestamp]
            if len(in_window) >= threshold:
                findings.append(
                    Finding(
                        rule="scan_burst",
                        technique_id=TECHNIQUE_ID,
                        technique_name=ATTACK_TECHNIQUES[TECHNIQUE_ID],
                        severity="warning",
                        ip=ip,
                        summary=f"{ip} 在 {window_seconds} 秒内发起 {len(in_window)} 次请求，疑似扫描",
                        count=len(in_window),
                        window_start=min(e.timestamp for e in in_window),
                        window_end=current.timestamp,
                        evidence=[e.raw_line for e in in_window[:5]],  # 只留前 5 条作样本，避免证据过长
                    )
                )
                break  # 同一 IP 命中一次即可

    return findings
