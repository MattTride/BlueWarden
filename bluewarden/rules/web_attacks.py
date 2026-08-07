"""Web 层攻击探测：URL 路径/查询串命中已知攻击特征。

判定依据：请求路径（解码后）命中 SQL 注入 / XSS / 目录遍历的特征串。
对应 MITRE ATT&CK 技术：T1190（Exploit Public-Facing Application）。
"""
from __future__ import annotations

import re
from urllib.parse import unquote

from bluewarden.parsers.access_log import AccessLogEntry
from bluewarden.rules.attack_mapping import ATTACK_TECHNIQUES
from bluewarden.rules.finding import Finding

TECHNIQUE_ID = "T1190"

# 每个特征只做粗粒度匹配，宁可稍微宽松也不追求完全精确——
# 目标是给分析师一条值得复核的线索，而不是自动裁定。
SIGNATURES = [
    (
        "sql_injection",
        re.compile(
            r"(\bunion\b.{0,20}\bselect\b|\bor\b\s+['\"]?1['\"]?\s*=\s*['\"]?1|--\s|;--|\bdrop\b\s+\btable\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "xss",
        re.compile(r"(<script\b|javascript:|onerror\s*=|onload\s*=)", re.IGNORECASE),
    ),
    (
        "path_traversal",
        re.compile(r"(\.\./|\.\.%2f|%2e%2e/|/etc/passwd|/etc/shadow)", re.IGNORECASE),
    ),
]


def detect(entries: list[AccessLogEntry]) -> list[Finding]:
    """逐条访问日志检查路径是否命中已知攻击特征。"""
    findings: list[Finding] = []

    for entry in entries:
        target = unquote(entry.path)  # 先解码，避免 %27 之类的编码绕过匹配
        for name, pattern in SIGNATURES:
            if pattern.search(target):
                findings.append(
                    Finding(
                        rule=f"web_attack_{name}",
                        technique_id=TECHNIQUE_ID,
                        technique_name=ATTACK_TECHNIQUES[TECHNIQUE_ID],
                        severity="warning",
                        ip=entry.ip,
                        summary=f"{entry.ip} 请求 {entry.path} 命中 {name} 特征",
                        count=1,
                        window_start=entry.timestamp,
                        window_end=entry.timestamp,
                        evidence=[entry.raw_line],
                    )
                )
                break  # 一条请求只按命中的第一个特征归类，避免重复计数

    return findings
