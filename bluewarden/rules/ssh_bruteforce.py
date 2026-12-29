"""SSH 暴力破解检测。

判定依据：同一 IP 在滑动时间窗内失败登录次数达到阈值。
对应 MITRE ATT&CK 技术：T1110.001（Brute Force: Password Guessing）。
"""
from __future__ import annotations

from collections import defaultdict

from bluewarden.parsers.ssh_auth import SSHAuthEvent
from bluewarden.rules.attack_mapping import ATTACK_TECHNIQUES
from bluewarden.rules.finding import Finding
from bluewarden.rules.window import first_window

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

    findings: list[Finding] = []

    for ip, ip_events in fails_by_ip.items():
        in_window = first_window(ip_events, window_seconds, threshold)
        if in_window:
            findings.append(
                Finding(
                    rule="ssh_brute_force",
                    technique_id=TECHNIQUE_ID,
                    technique_name=ATTACK_TECHNIQUES[TECHNIQUE_ID],
                    severity="critical",
                    ip=ip,
                    summary=f"{ip} 在 {window_seconds} 秒内 {len(in_window)} 次 SSH 登录失败，疑似暴力破解",
                    count=len(in_window),
                    window_start=in_window[0].timestamp,
                    window_end=in_window[-1].timestamp,
                    evidence=[e.raw_line for e in in_window],
                )
            )

    return findings
