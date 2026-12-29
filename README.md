# BlueWarden 蓝队日志研判工具

一个用 Python 编写的轻量级命令行工具，面向蓝队 Tier 1 分析师最日常的一类工作：从主机与 Web 服务器日志里找出攻击痕迹，按 [MITRE ATT&CK](https://attack.mitre.org/) 战术技术编号分类，输出可读的研判报告。

它是 [PyHIDS](https://github.com/MattTride/PyHIDS)（实时主机入侵检测系统）的姊妹项目，两者分工不同：PyHIDS 回答"主机上正在发生什么"，BlueWarden 回答"日志里已经发生过什么"。合在一起大致覆盖了 SOC 分析师最核心的两类日常工作——实时监控和事后研判。

[![Tests](https://github.com/MattTride/BlueWarden/actions/workflows/tests.yml/badge.svg)](https://github.com/MattTride/BlueWarden/actions/workflows/tests.yml) · [English](#status) · [样例日志](sample_logs/) · [示例报告](#sample-report)

## 项目状态

> ✅ MVP 已完成（M1–M5）：日志解析、检测规则、命令行、示例日志和文档一应俱全，克隆下来即可用内置样例跑通一遍。后续会不会继续扩展（更多日志格式、更多规则）看情况，不承诺固定节奏。

## 为什么做这个

PyHIDS 证明了"能不能写出会报警的检测代码"，但 SOC 分析师大部分工作时间不是在等实时告警，而是在事后翻日志——复盘一次误报、排查一个可疑 IP、给昨晚的攻击写时间线。这类工作依赖的是日志解析能力和把"一行行文本"翻译成"符合 ATT&CK 框架的证据"的能力，这正是 BlueWarden 想练的技能面。

## 功能特点

- 解析常见日志格式：Linux SSH 认证日志（`auth.log` / `secure`）、Nginx / Apache 访问日志。
- 检测规则覆盖 SSH 暴力破解、Web 层攻击探测（SQL 注入 / XSS / 目录遍历等特征）、短时间高频请求的扫描行为。
- 每条检出结果映射到 MITRE ATT&CK 技术编号（例如 T1110 暴力破解、T1190 利用面向公众的应用），而不是只给一句模糊的"疑似攻击"。
- 命令行摘要输出 + JSON 报告，方便人工复核或接入其它工具。
- 运行时不依赖任何第三方库——和 PyHIDS、[WebCrawler](https://github.com/MattTride/WebCrawler) 一致的"轻量"取向；开发依赖仅 `pytest`。

## 检测规则

| 规则 | 检测对象 | 判定条件 | ATT&CK 技术编号 | 等级 |
|---|---|---|---|---|
| `ssh_bruteforce` | SSH 认证日志 | 同一 IP 在时间窗内失败登录 ≥ 阈值（默认 60 秒 / 5 次） | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | critical |
| `web_attacks` | 访问日志请求路径 | 路径（解码后）命中 SQL 注入 / XSS / 目录遍历特征串 | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | warning |
| `scan_detection` | 访问日志 | 同一 IP 在时间窗内请求数 ≥ 阈值（默认 60 秒 / 20 次） | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning | warning |

阈值均可调用时传参调整；`web_attacks` 的特征匹配没有阈值，命中一次即报告——攻击特征本身就是异常信号，不需要靠次数积累。

## 路线图

- [x] M1　项目脚手架：README、LICENSE、`.gitignore`、包结构
- [x] M2　日志解析器：`auth.log` / 访问日志 → 结构化事件
- [x] M3　检测规则引擎 + MITRE ATT&CK 映射表
- [x] M4　命令行入口 + 报告输出（控制台 / JSON）
- [x] M5　示例日志、使用演示、文档打磨

每个里程碑跑通后单独提交推送，不会一次性把整个项目上传完。

## 运行要求

- Python 3.10 及以上（暂定，随后续开发可能调整）。
- 运行时无第三方依赖；开发依赖仅 `pytest`（见 `requirements-dev.txt`）。

## 快速开始

克隆下来即可用仓库自带的样例日志跑一遍，不需要准备真实日志：

```bash
git clone https://github.com/MattTride/BlueWarden.git
cd BlueWarden
python3 -m venv .venv
source .venv/bin/activate
python3 -m bluewarden ssh-check --log sample_logs/auth.log
```

## 使用方法

```bash
# 用内置样例演示 SSH 暴力破解检测
python3 -m bluewarden ssh-check --log sample_logs/auth.log

# 用内置样例演示 Web 层攻击探测 + 扫描行为（同时跑两条规则）
python3 -m bluewarden web-check --log sample_logs/access.log

# 接真实日志，自定义窗口和阈值，并额外写出 JSON 报告
python3 -m bluewarden ssh-check --log /var/log/auth.log --window 120 --threshold 3 --json report.json
```

### 归档日志与自动化

两个命令都能直接读取 UTF-8 文本和 `.gz` 文件。分析不含年份的旧 SSH 日志时，用 `--year` 指定年份。跨年文件请按年份拆开处理。

```bash
python3 -m bluewarden ssh-check --log auth.log.1.gz --year 2024 --json report.json
```

退出码 `0` 表示没有命中规则，`1` 表示检出可疑活动，`2` 表示参数或文件处理出错。无法匹配的行会被跳过，所以零命中也可能意味着日志格式不匹配。JSON 报告写入成功后才会替换旧报告，且不能与输入日志指向同一文件。

`sample_logs/auth.log` 里混了正常噪音（`CRON`、`sudo`、成功登录、一个只有 2 次失败的良性尝试）和一段来自 `203.0.113.5` 的 6 次连续失败——`ssh-check` 跑出来长这样：

```text
============================================================
  BlueWarden 研判报告 —— sample_logs/auth.log
============================================================
检出数量: 1
============================================================

[CRITICAL] 203.0.113.5 在 60 秒内 5 次 SSH 登录失败，疑似暴力破解
  技术编号: T1110.001（Brute Force: Password Guessing）
  IP: 203.0.113.5　次数: 5
  时间窗口: 2026-08-07 10:00:00 → 2026-08-07 10:00:20
  证据: Aug  7 10:00:00 web01 sshd[1001]: Failed password for admin from 203.0.113.5 port 50001 ssh2
  证据: Aug  7 10:00:05 web01 sshd[1002]: Failed password for admin from 203.0.113.5 port 50002 ssh2
  证据: Aug  7 10:00:10 web01 sshd[1003]: Failed password for admin from 203.0.113.5 port 50003 ssh2
```

`sample_logs/access.log` 里混了正常浏览流量、一段 SQL 注入 / XSS / 目录遍历探测，以及一段扫描爆发——`web-check` 会报出 4 条 `Finding`（3 条攻击特征命中 + 1 条扫描）。

## 项目文件

```text
.
├── bluewarden/
│   ├── __init__.py
│   ├── __main__.py              # 支持 python3 -m bluewarden
│   ├── cli.py                    # 命令行入口（ssh-check / web-check）
│   ├── report.py                # 控制台 / JSON 报告输出
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── ssh_auth.py           # SSH 认证日志解析
│   │   └── access_log.py         # Nginx/Apache 访问日志解析
│   └── rules/
│       ├── __init__.py
│       ├── finding.py            # 统一的检测结果结构
│       ├── attack_mapping.py     # ATT&CK 技术编号映射表
│       ├── ssh_bruteforce.py     # SSH 暴力破解检测
│       ├── web_attacks.py        # Web 层攻击探测
│       └── scan_detection.py     # 扫描行为探测
├── tests/                         # pytest 单元测试
├── sample_logs/
│   ├── auth.log                  # 演示用 SSH 认证日志（含一段暴力破解）
│   └── access.log                # 演示用访问日志（含攻击探测 + 扫描爆发）
├── requirements-dev.txt         # 开发依赖：pytest
├── README.md
├── LICENSE
└── .gitignore
```

## 开发说明

- 解析器只做「文本 → 结构化事件」，不做任何攻击判定；判定逻辑全部在规则引擎里，两者职责分离，各自都可以独立测试。
- `ssh_auth.parse_line` 把「当前年份」做成可选参数而不是在函数内部读 `datetime.now()`：auth.log 本身不含年份，这样测试可以传入固定年份，断言结果不随运行日期漂移。
- 两个解析器都是「宽进严出」：能识别的行返回结构化事件，格式不认识或不相关的行直接返回 `None` 并跳过，不会因为日志里混了无关行（如 `CRON` 记录）就让整个文件解析失败。
- 三条规则统一产出 `Finding`，字段一致（技术编号、等级、IP、证据……），报告输出和 CLI 不需要关心是哪条规则产出的，直接遍历 `Finding` 列表即可。
- `ssh_bruteforce` 和 `scan_detection` 用的是同一种滑动窗口算法（同 IP 在窗口内计数达标即判定），`web_attacks` 则是无状态的单条匹配——攻击特征命中一次就是证据，不需要靠次数积累。
- 每条检测规则都在代码注释里写明对应的 MITRE ATT&CK 技术编号和判定依据，而不是一段不知道为什么这样写的正则表达式。
- `cli.py` 只做「解析参数 → 调用解析器 → 调用规则 → 交给 report 输出」的胶水工作，不包含任何判定逻辑；`web-check` 会依次跑 `web_attacks` 和 `scan_detection` 两条规则，结果合并输出。
- 退出码沿用 PyHIDS 的约定：发现异常返回 1，未发现返回 0，方便直接接入 shell 脚本或 cron。
- `sample_logs/` 里的样例日志是合成的，IP 全部取自 RFC 5737 保留给文档用的网段（`203.0.113.0/24`、`198.51.100.0/24`），不指向任何真实主机；里面刻意混入了正常流量和「够可疑但没到阈值」的良性样本，用来验证规则不会见谁都报。

## 运行测试

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m pytest -v
```

当前 36 个测试全部通过，不联网、不依赖真实日志文件。其中大部分使用 pytest 的 `tmp_path` 临时目录和手工构造的事件对象；另有两个测试直接跑仓库自带的 `sample_logs/`，确保 README 里贴的示例输出不会随代码改动悄悄失效。

## 注意事项

- 日志格式覆盖范围有意保持窄：SSH 只认 Linux syslog 风格的 `auth.log`，访问日志只认 Nginx/Apache 的 combined 格式。其它格式（journald、IIS、自定义格式）不会报错，只是识别不出来、被跳过。
- Web 攻击特征匹配是偏宽松的正则，目标是给分析师一条值得复核的线索，不是终审判决——遇到刚好包含匹配子串的正常请求会产生误报。
- 控制台报告目前只有中文，还没有 `--lang` 参数。
- `ssh_bruteforce` 和 `scan_detection` 目前每个 IP 命中阈值后就 `break`，只报告第一个达标的窗口，不会把该 IP 之后的每一次爆发都单独列出——够用于告警，但不是完整时间线。

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

---

# BlueWarden — Blue-Team Log Triage Toolkit

*English version. 中文说明见上方。*

A lightweight Python command-line tool for one of the most common Tier-1 SOC
tasks: digging attack evidence out of host and web-server logs, classifying it
against [MITRE ATT&CK](https://attack.mitre.org/) technique IDs, and producing
a readable triage report.

It's a companion project to [PyHIDS](https://github.com/MattTride/PyHIDS) (a
real-time host intrusion detection system): PyHIDS answers "what's happening
on the host right now", BlueWarden answers "what already happened, according
to the logs". Together they cover the two core halves of a SOC analyst's
day-to-day work — real-time monitoring and after-the-fact triage.

## Status

> ✅ MVP complete (M1–M5): parsers, detection rules, CLI, sample logs and
> docs are all in place — clone it and you can run the whole thing against
> the bundled samples. Whether it grows further (more log formats, more
> rules) is open; no fixed cadence is promised.

## Motivation

PyHIDS proved I can write detection code that fires an alert. But most of a
SOC analyst's time isn't spent waiting on real-time alerts — it's spent
afterwards, reading logs: reconstructing a false positive, chasing down a
suspicious IP, writing a timeline for last night's attack. That work depends
on log-parsing skill and the ability to translate lines of raw text into
evidence that maps cleanly onto the ATT&CK framework — that's the skill set
BlueWarden is meant to build.

## Features

- Parse common log formats: Linux SSH auth logs (`auth.log` / `secure`),
  Nginx / Apache access logs.
- Detection rules covering SSH brute force, web-layer attack probing (SQLi /
  XSS / path-traversal signatures), and scan-like bursts of high-frequency
  requests.
- Every finding maps to a MITRE ATT&CK technique ID (e.g. T1110 Brute Force,
  T1190 Exploit Public-Facing Application) instead of a vague "looks
  suspicious".
- Console summary output plus a JSON report, for manual review or feeding
  into other tooling.
- No third-party runtime dependencies — the same "stay lightweight"
  philosophy as PyHIDS and [WebCrawler](https://github.com/MattTride/WebCrawler);
  the only development dependency is `pytest`.

## Detection rules

| Rule | Subject | Trigger | ATT&CK technique | Severity |
|---|---|---|---|---|
| `ssh_bruteforce` | SSH auth log | failed logins from one IP ≥ threshold within a window (default 60s / 5) | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Brute Force: Password Guessing | critical |
| `web_attacks` | access log request path | decoded path matches a SQLi / XSS / path-traversal signature | [T1190](https://attack.mitre.org/techniques/T1190/) Exploit Public-Facing Application | warning |
| `scan_detection` | access log | requests from one IP ≥ threshold within a window (default 60s / 20) | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) Active Scanning: Vulnerability Scanning | warning |

All thresholds are keyword arguments you can override at call time. `web_attacks`
has no threshold — a single signature match is itself the evidence, no need to
accumulate a count first.

## Roadmap

- [x] M1  Project scaffold: README, LICENSE, `.gitignore`, package layout
- [x] M2  Log parser: `auth.log` / access log → structured events
- [x] M3  Detection rule engine + MITRE ATT&CK mapping table
- [x] M4  CLI entry point + report output (console / JSON)
- [x] M5  Sample logs, usage demo, documentation polish

Each milestone is committed and pushed on its own once it's working — the
project is not uploaded all at once.

## Requirements

- Python 3.10 or newer (tentative, may change as development continues).
- No third-party runtime dependencies; the only development dependency is
  `pytest` (see `requirements-dev.txt`).

## Quick start

Clone it and run against the bundled sample logs — no real log files needed:

```bash
git clone https://github.com/MattTride/BlueWarden.git
cd BlueWarden
python3 -m venv .venv
source .venv/bin/activate
python3 -m bluewarden ssh-check --log sample_logs/auth.log
```

## Usage

```bash
# SSH brute force detection on the bundled sample
python3 -m bluewarden ssh-check --log sample_logs/auth.log

# Web-layer attack probing + scan detection on the bundled sample (both rules)
python3 -m bluewarden web-check --log sample_logs/access.log

# Against a real log, with a custom window/threshold and a JSON report
python3 -m bluewarden ssh-check --log /var/log/auth.log --window 120 --threshold 3 --json report.json
```

### Archived logs and automation

Both commands accept UTF-8 text and gzip files ending in `.gz`. For older SSH logs, set the missing year explicitly. Split logs spanning New Year before processing.

```bash
python3 -m bluewarden ssh-check --log auth.log.1.gz --year 2024 --json report.json
```

Exit codes are `0` for no matches, `1` for findings and `2` for invalid arguments or file errors. Unrecognized lines are skipped, so check the log format before relying on a zero count. JSON output replaces the previous report only after a successful write. The CLI rejects output paths pointing to the input log.

### Sample report

`sample_logs/auth.log` mixes ordinary noise (`CRON`, `sudo`, successful
logins, a benign 2-failure attempt) with a run of six consecutive failures
from `203.0.113.5`. Here's what `ssh-check` produces:

```text
============================================================
  BlueWarden 研判报告 —— sample_logs/auth.log
============================================================
检出数量: 1
============================================================

[CRITICAL] 203.0.113.5 在 60 秒内 5 次 SSH 登录失败，疑似暴力破解
  技术编号: T1110.001（Brute Force: Password Guessing）
  IP: 203.0.113.5　次数: 5
  时间窗口: 2026-08-07 10:00:00 → 2026-08-07 10:00:20
  证据: Aug  7 10:00:00 web01 sshd[1001]: Failed password for admin from 203.0.113.5 port 50001 ssh2
  证据: Aug  7 10:00:05 web01 sshd[1002]: Failed password for admin from 203.0.113.5 port 50002 ssh2
  证据: Aug  7 10:00:10 web01 sshd[1003]: Failed password for admin from 203.0.113.5 port 50003 ssh2
```

`sample_logs/access.log` mixes normal browsing traffic with a SQLi / XSS /
path-traversal probing run and a scan burst — `web-check` reports 4 findings
(3 signature hits plus 1 scan).

> The console report is Chinese-only for now — it's aimed at the same
> Chinese-speaking SOC audience as PyHIDS's dashboard. English report output
> may be added later (see Caveats near the end of this README).

## Project layout

```text
.
├── bluewarden/
│   ├── __init__.py
│   ├── __main__.py              # enables python3 -m bluewarden
│   ├── cli.py                    # CLI entry point (ssh-check / web-check)
│   ├── report.py                # console / JSON report output
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── ssh_auth.py           # SSH auth log parser
│   │   └── access_log.py         # Nginx/Apache access log parser
│   └── rules/
│       ├── __init__.py
│       ├── finding.py            # shared detection-result type
│       ├── attack_mapping.py     # ATT&CK technique ID table
│       ├── ssh_bruteforce.py     # SSH brute force detection
│       ├── web_attacks.py        # web-layer attack probing
│       └── scan_detection.py     # scan-burst detection
├── tests/                         # pytest unit tests
├── sample_logs/
│   ├── auth.log                  # demo SSH auth log (contains a brute-force run)
│   └── access.log                # demo access log (probing + scan burst)
├── requirements-dev.txt         # dev dependency: pytest
├── README.md
├── LICENSE
└── .gitignore
```

## Development notes

- Parsers only turn text into structured events — they make no attack
  judgement at all; that logic lives entirely in the rule engine, so each
  layer is testable on its own.
- `ssh_auth.parse_line` takes the year as an optional parameter instead of
  reading `datetime.now()` internally: `auth.log` timestamps carry no year,
  so tests can pass a fixed one and assert results that never drift with the
  run date.
- Both parsers are lenient on input: a recognised line becomes a structured
  event, and anything unfamiliar or unrelated returns `None` and is skipped —
  one stray `CRON` line in the log won't fail the whole file.
- All three rules produce the same `Finding` type (technique ID, severity,
  IP, evidence, …), so the report layer and CLI never need to know which
  rule produced a given result — they just iterate a list of `Finding`.
- `ssh_bruteforce` and `scan_detection` share the same sliding-window
  algorithm (count occurrences from one IP inside a window); `web_attacks` is
  stateless single-line matching — a signature hit is itself the evidence,
  no count needed.
- Every rule documents the MITRE ATT&CK technique ID and rationale behind it
  in its module docstring, rather than being an unexplained regex.
- `cli.py` is pure glue: parse arguments → call the parser → call the rule(s)
  → hand off to `report`. No detection logic lives there; `web-check` simply
  runs both `web_attacks` and `scan_detection` and merges the results.
- Exit codes follow the same convention as PyHIDS: 1 when something is found,
  0 otherwise, so it composes directly into shell scripts and cron.
- The sample logs are synthetic. Every IP comes from the RFC 5737
  documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`) and points at
  nothing real. They deliberately include normal traffic and "suspicious but
  under threshold" benign cases, to show the rules don't fire at everything.

## Running tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m pytest -v
```

36 tests currently pass. None touch the network or a real log file — most
use pytest's `tmp_path` fixture and hand-built event objects. Two run
against the bundled `sample_logs/` directly, so the example output quoted in
this README can't silently go stale as the code changes.

## Caveats

- Log format coverage is intentionally narrow: Linux syslog-style `auth.log`
  for SSH, and Nginx/Apache combined format for access logs. Other formats
  (journald, IIS, custom log formats) are not recognised and are silently
  skipped rather than raising an error.
- The web attack signatures are intentionally broad regex matches, meant to
  surface a lead for a human analyst to review — not a definitive verdict.
  They will produce false positives on legitimate requests that happen to
  contain matching substrings.
- The console report is Chinese-only; there's no `--lang` flag yet.
- `ssh_bruteforce` and `scan_detection` currently break on the first window
  that meets the threshold per IP, rather than reporting every subsequent
  window — enough to flag the IP, not a full timeline of every burst.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
