"""BlueWarden 命令行入口。

用法：
    python3 -m bluewarden ssh-check --log auth.log [--window 60] [--threshold 5] [--json report.json]
    python3 -m bluewarden web-check --log access.log [--window 60] [--threshold 20] [--json report.json]

发现可疑活动时返回退出码 1，未发现时返回 0，方便接入脚本或 cron。
"""
from __future__ import annotations

import argparse
import zlib
from pathlib import Path

from bluewarden import report
from bluewarden.parsers import access_log, ssh_auth
from bluewarden.rules import scan_detection, ssh_bruteforce, web_attacks
from bluewarden.rules.finding import Finding


def positive(value: str) -> int:
    number = int(value)
    if number <= 0:
        raise argparse.ArgumentTypeError("必须为正整数")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="bluewarden", description="蓝队日志研判 CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    ssh_parser = subparsers.add_parser("ssh-check", help="检测 SSH 暴力破解")
    ssh_parser.add_argument("--log", required=True, help="auth.log / secure 文件路径")
    ssh_parser.add_argument("--year", type=int, help="无年份的 SSH 日志所属年份，默认当前年")
    ssh_parser.add_argument("--window", type=positive, default=60, help="判定时间窗口（秒），默认 60")
    ssh_parser.add_argument("--threshold", type=positive, default=5, help="判定阈值，默认 5")
    ssh_parser.add_argument("--json", help="额外写出 JSON 报告的路径")

    web_parser = subparsers.add_parser("web-check", help="检测 Web 层攻击探测与扫描行为")
    web_parser.add_argument("--log", required=True, help="访问日志文件路径")
    web_parser.add_argument("--window", type=positive, default=60, help="扫描判定时间窗口（秒），默认 60")
    web_parser.add_argument("--threshold", type=positive, default=20, help="扫描判定阈值，默认 20")
    web_parser.add_argument("--json", help="额外写出 JSON 报告的路径")

    return parser


def run_ssh_check(args: argparse.Namespace) -> list[Finding]:
    events = ssh_auth.parse_file(args.log, year=args.year)
    return ssh_bruteforce.detect(events, window_seconds=args.window, threshold=args.threshold)


def run_web_check(args: argparse.Namespace) -> list[Finding]:
    entries = access_log.parse_file(args.log)
    findings = web_attacks.detect(entries)
    findings += scan_detection.detect(entries, window_seconds=args.window, threshold=args.threshold)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "ssh-check" and args.year is not None and not 1 <= args.year <= 9999:
        parser.error("--year 必须在 1 到 9999 之间")

    try:
        if args.json:
            output = Path(args.json)
            if output.exists() and output.samefile(args.log):
                parser.error("JSON 报告不能覆盖输入日志")
        check = run_ssh_check if args.command == "ssh-check" else run_web_check
        findings = check(args)
        if args.json:
            report.write_json(findings, args.json)
    except (OSError, EOFError, UnicodeError, zlib.error, OverflowError) as exc:
        parser.error(str(exc))

    print(report.to_console(findings, source=args.log))
    if args.json:
        print(f"\nJSON 报告已写入: {args.json}")
    return 1 if findings else 0
