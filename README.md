# BlueWarden 蓝队日志研判工具

一个用 Python 编写的轻量级命令行工具，面向蓝队 Tier 1 分析师最日常的一类工作：从主机与 Web 服务器日志里找出攻击痕迹，按 [MITRE ATT&CK](https://attack.mitre.org/) 战术技术编号分类，输出可读的研判报告。

它是 [PyHIDS](https://github.com/MattTride/PyHIDS)（实时主机入侵检测系统）的姊妹项目，两者分工不同：PyHIDS 回答"主机上正在发生什么"，BlueWarden 回答"日志里已经发生过什么"。合在一起大致覆盖了 SOC 分析师最核心的两类日常工作——实时监控和事后研判。

## 项目状态

> 🚧 开发中，按里程碑分批提交。当前处于 **M3：检测规则引擎**，命令行尚未实现——检测逻辑已经可以在代码里调用并产出结果，但还没有 CLI，需要写几行 Python 才能跑起来。下面「计划功能」一节描述的是设计目标，不是全部已完成的能力，实际进度以「路线图」为准。

## 为什么做这个

PyHIDS 证明了"能不能写出会报警的检测代码"，但 SOC 分析师大部分工作时间不是在等实时告警，而是在事后翻日志——复盘一次误报、排查一个可疑 IP、给昨晚的攻击写时间线。这类工作依赖的是日志解析能力和把"一行行文本"翻译成"符合 ATT&CK 框架的证据"的能力，这正是 BlueWarden 想练的技能面。

## 计划功能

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
- [ ] M4　命令行入口 + 报告输出（控制台 / JSON）
- [ ] M5　示例日志、使用演示、文档打磨

每个里程碑跑通后单独提交推送，不会一次性把整个项目上传完。

## 运行要求

- Python 3.10 及以上（暂定，随后续开发可能调整）。
- 运行时无第三方依赖；开发依赖仅 `pytest`（见 `requirements-dev.txt`）。

## 项目文件（目标结构）

解析器（M2）和规则引擎（M3）都已落地，下表标出剩余部分计划在哪个里程碑落地：

```text
.
├── bluewarden/
│   ├── __init__.py
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── ssh_auth.py         # SSH 认证日志解析（M2）
│   │   └── access_log.py       # Nginx/Apache 访问日志解析（M2）
│   ├── rules/
│   │   ├── __init__.py
│   │   ├── finding.py          # 统一的检测结果结构（M3）
│   │   ├── attack_mapping.py   # ATT&CK 技术编号映射表（M3）
│   │   ├── ssh_bruteforce.py   # SSH 暴力破解检测（M3）
│   │   ├── web_attacks.py      # Web 层攻击探测（M3）
│   │   └── scan_detection.py   # 扫描行为探测（M3）
│   ├── cli.py                   # 命令行入口（M4）
│   └── report.py              # 报告输出（M4）
├── tests/                       # pytest 单元测试
├── sample_logs/                # 演示用样本日志（M5）
├── requirements-dev.txt       # 开发依赖：pytest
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

## 运行测试

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m pytest -v
```

当前 25 个测试全部通过，不联网、不依赖真实日志文件，全部使用 pytest 的 `tmp_path` 临时目录和手工构造的事件对象。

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

> 🚧 Under active development, shipped milestone by milestone. Currently at
> **M3: detection rule engine** — no CLI yet. Detection logic can already be
> called from code and produces results, but there's no command line — you'd
> need a few lines of Python to run it. The "Planned features" section below
> describes design goals, not everything that's finished yet; the roadmap
> reflects actual progress.

## Motivation

PyHIDS proved I can write detection code that fires an alert. But most of a
SOC analyst's time isn't spent waiting on real-time alerts — it's spent
afterwards, reading logs: reconstructing a false positive, chasing down a
suspicious IP, writing a timeline for last night's attack. That work depends
on log-parsing skill and the ability to translate lines of raw text into
evidence that maps cleanly onto the ATT&CK framework — that's the skill set
BlueWarden is meant to build.

## Planned features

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
- [ ] M4  CLI entry point + report output (console / JSON)
- [ ] M5  Sample logs, usage demo, documentation polish

Each milestone is committed and pushed on its own once it's working — the
project is not uploaded all at once.

## Requirements

- Python 3.10 or newer (tentative, may change as development continues).
- No third-party runtime dependencies; the only development dependency is
  `pytest` (see `requirements-dev.txt`).

## Project layout (target)

Both parsers (M2) and the rule engine (M3) are real now — the table below
notes which milestone lands everything else:

```text
.
├── bluewarden/
│   ├── __init__.py
│   ├── parsers/
│   │   ├── __init__.py
│   │   ├── ssh_auth.py         # SSH auth log parser (M2)
│   │   └── access_log.py       # Nginx/Apache access log parser (M2)
│   ├── rules/
│   │   ├── __init__.py
│   │   ├── finding.py          # shared detection-result type (M3)
│   │   ├── attack_mapping.py   # ATT&CK technique ID table (M3)
│   │   ├── ssh_bruteforce.py   # SSH brute force detection (M3)
│   │   ├── web_attacks.py      # web-layer attack probing (M3)
│   │   └── scan_detection.py   # scan-burst detection (M3)
│   ├── cli.py                   # command-line entry point (M4)
│   └── report.py              # report output (M4)
├── tests/                       # pytest unit tests
├── sample_logs/                # demo sample logs (M5)
├── requirements-dev.txt       # dev dependency: pytest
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

## Running tests

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
python3 -m pytest -v
```

25 tests currently pass. None touch the network or a real log file — they
use pytest's `tmp_path` fixture and hand-built event objects.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
