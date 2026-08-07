"""统一的检测结果结构，供各条规则和 CLI/报告输出共用。"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Finding:
    rule: str  # 规则名，如 "ssh_brute_force"
    technique_id: str  # MITRE ATT&CK 技术编号，如 "T1110.001"
    technique_name: str
    severity: str  # "info" | "warning" | "critical"
    ip: str
    summary: str
    count: int
    window_start: datetime
    window_end: datetime
    evidence: list[str] = field(default_factory=list)
