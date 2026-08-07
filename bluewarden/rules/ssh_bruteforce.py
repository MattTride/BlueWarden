"""SSH 暴力破解检测。

判定依据：同一 IP 在滑动时间窗内失败登录次数达到阈值。
对应 MITRE ATT&CK 技术：T1110.001（Brute Force: Password Guessing）。
"""
from __future__ import annotations

from collections import defaultdict
from datetime import timedelta

from bluewarden.parsers.ssh_auth import SSHAuthEvent
from bluewarden.rules.attack_mapping import ATTACK_TECHNIQUES
from bluewarden.rules.finding import Finding

TECHNIQUE_ID = "T1110.001"


def detect(
    events: list[SSHAuthEvent],
    *,
    window_seconds: int = 60,
    threshold: int = 5,
) -> list[Finding]:
    """在失败登录事件里找出同一 IP 短时间内密集失败的情况。"""
    fails_by_ip: dict[str, list[SSHAuthEvent]] = defaultdict(list)
    for event in events:
        if not event.success:
            fails_by_ip[event.ip].append(event)

    window = timedelta(seconds=window_seconds)
    findings: list[Finding] = []

    for ip, ip_events in fails_by_ip.items():
        ip_events.sort(key=lambda e: e.timestamp)
        for current in ip_events:
            window_start = current.timestamp - window
            in_window = [e for e in ip_events if window_start <= e.timestamp <= current.timestamp]
            if len(in_window) >= threshold:
                findings.append(
                    Finding(
                        rule="ssh_brute_force",
                        technique_id=TECHNIQUE_ID,
                        technique_name=ATTACK_TECHNIQUES[TECHNIQUE_ID],
                        severity="critical",
                        ip=ip,
                        summary=f"{ip} 在 {window_seconds} 秒内 {len(in_window)} 次 SSH 登录失败，疑似暴力破解",
                        count=len(in_window),
                        window_start=min(e.timestamp for e in in_window),
                        window_end=current.timestamp,
                        evidence=[e.raw_line for e in in_window],
                    )
                )
                break  # 同一 IP 命中一次即可，避免窗口滑动重复产出多条 Finding

    return findings
