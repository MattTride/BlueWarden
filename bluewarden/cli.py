"""BlueWarden 命令行入口。

用法：
    python3 -m bluewarden ssh-check --log auth.log [--window 60] [--threshold 5] [--json report.json]
    python3 -m bluewarden web-check --log access.log [--window 60] [--threshold 20] [--json report.json]

发现可疑活动时返回退出码 1，未发现时返回 0，方便接入脚本或 cron。
"""
from __future__ import annotations

import argparse

from bluewarden import report
from bluewarden.parsers import access_log, ssh_auth
from bluewarden.rules import scan_detection, ssh_bruteforce, web_attacks
from bluewarden.rules.finding import Finding


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bluewarden", description="蓝队日志研判 CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    ssh_parser = subparsers.add_parser("ssh-check", help="检测 SSH 暴力破解")
    ssh_parser.add_argument("--log", required=True, help="auth.log / secure 文件路径")
    ssh_parser.add_argument("--window", type=int, default=60, help="判定时间窗口（秒），默认 60")
    ssh_parser.add_argument("--threshold", type=int, default=5, help="判定阈值，默认 5")
    ssh_parser.add_argument("--json", help="额外写出 JSON 报告的路径")

    web_parser = subparsers.add_parser("web-check", help="检测 Web 层攻击探测与扫描行为")
    web_parser.add_argument("--log", required=True, help="访问日志文件路径")
    web_parser.add_argument("--window", type=int, default=60, help="扫描判定时间窗口（秒），默认 60")
    web_parser.add_argument("--threshold", type=int, default=20, help="扫描判定阈值，默认 20")
    web_parser.add_argument("--json", help="额外写出 JSON 报告的路径")

    return parser


def run_ssh_check(args: argparse.Namespace) -> list[Finding]:
    events = ssh_auth.parse_file(args.log)
    return ssh_bruteforce.detect(events, window_seconds=args.window, threshold=args.threshold)


def run_web_check(args: argparse.Namespace) -> list[Finding]:
    entries = access_log.parse_file(args.log)
    findings = web_attacks.detect(entries)
    findings += scan_detection.detect(entries, window_seconds=args.window, threshold=args.threshold)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "ssh-check":
        findings = run_ssh_check(args)
    else:
        findings = run_web_check(args)

    print(report.to_console(findings, source=args.log))

    if args.json:
        report.write_json(findings, args.json)
        print(f"\nJSON 报告已写入: {args.json}")

    return 1 if findings else 0
