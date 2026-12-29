"""把 Finding 列表转换为控制台文本或可写入磁盘的 JSON。"""
from __future__ import annotations

import json
from tempfile import NamedTemporaryFile
from dataclasses import asdict
from pathlib import Path

from bluewarden.rules.finding import Finding


def to_console(findings: list[Finding], *, source: str) -> str:
    """生成给人看的控制台报告文本。"""
    lines = [
        "=" * 60,
        f"  BlueWarden 研判报告 —— {source}",
        "=" * 60,
        f"检出数量: {len(findings)}",
        "=" * 60,
    ]

    if not findings:
        lines.append("未发现可疑活动。")
        return "\n".join(lines)

    for finding in findings:
        lines.append("")
        lines.append(f"[{finding.severity.upper()}] {finding.summary}")
        lines.append(f"  技术编号: {finding.technique_id}（{finding.technique_name}）")
        lines.append(f"  IP: {finding.ip}　次数: {finding.count}")
        lines.append(f"  时间窗口: {finding.window_start} → {finding.window_end}")
        for line in finding.evidence[:3]:
            lines.append(f"  证据: {line}")

    return "\n".join(lines)


def to_json(findings: list[Finding]) -> list[dict]:
    """生成可直接 json.dump 的结构，时间字段转成 ISO 8601 字符串。"""
    payload = []
    for finding in findings:
        data = asdict(finding)
        data["window_start"] = finding.window_start.isoformat()
        data["window_end"] = finding.window_end.isoformat()
        payload.append(data)
    return payload


def write_json(findings: list[Finding], path: str | Path) -> None:
    """把检测结果写成 JSON 文件。"""
    target = Path(path)
    handle = NamedTemporaryFile(mode="w", dir=target.parent, encoding="utf-8", delete=False)
    temp = Path(handle.name)
    try:
        with handle:
            json.dump(to_json(findings), handle, ensure_ascii=False, indent=2)
        temp.replace(target)
    finally:
        temp.unlink(missing_ok=True)
