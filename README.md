# BlueWarden 蓝队日志研判工具

一个用 Python 编写的轻量级命令行工具，面向蓝队 Tier 1 分析师最日常的一类工作：从主机与 Web 服务器日志里找出攻击痕迹，按 [MITRE ATT&CK](https://attack.mitre.org/) 战术技术编号分类，输出可读的研判报告。

它是 [PyHIDS](https://github.com/MattTride/PyHIDS)（实时主机入侵检测系统）的姊妹项目，两者分工不同：PyHIDS 回答"主机上正在发生什么"，BlueWarden 回答"日志里已经发生过什么"。合在一起大致覆盖了 SOC 分析师最核心的两类日常工作——实时监控和事后研判。

## 项目状态

> 🚧 开发中，按里程碑分批提交。当前处于 **M1：项目脚手架**，检测功能尚未实现。下面「计划功能」一节描述的是设计目标，不是已完成的能力，实际进度以「路线图」为准。

## 为什么做这个

PyHIDS 证明了"能不能写出会报警的检测代码"，但 SOC 分析师大部分工作时间不是在等实时告警，而是在事后翻日志——复盘一次误报、排查一个可疑 IP、给昨晚的攻击写时间线。这类工作依赖的是日志解析能力和把"一行行文本"翻译成"符合 ATT&CK 框架的证据"的能力，这正是 BlueWarden 想练的技能面。

## 计划功能

- 解析常见日志格式：Linux SSH 认证日志（`auth.log` / `secure`）、Nginx / Apache 访问日志。
- 检测规则覆盖 SSH 暴力破解、Web 层攻击探测（SQL 注入 / XSS / 目录遍历等特征）、短时间高频请求的扫描行为。
- 每条检出结果映射到 MITRE ATT&CK 技术编号（例如 T1110 暴力破解、T1190 利用面向公众的应用），而不是只给一句模糊的"疑似攻击"。
- 命令行摘要输出 + JSON 报告，方便人工复核或接入其它工具。
- 运行时不依赖任何第三方库——和 PyHIDS、[WebCrawler](https://github.com/MattTride/WebCrawler) 一致的"轻量"取向；开发依赖仅 `pytest`。

## 路线图

- [x] M1　项目脚手架：README、LICENSE、`.gitignore`、包结构
- [ ] M2　日志解析器：`auth.log` / 访问日志 → 结构化事件
- [ ] M3　检测规则引擎 + MITRE ATT&CK 映射表
- [ ] M4　命令行入口 + 报告输出（控制台 / JSON）
- [ ] M5　示例日志、使用演示、文档打磨

每个里程碑跑通后单独提交推送，不会一次性把整个项目上传完。

## 运行要求

- Python 3.10 及以上（暂定，随后续开发可能调整）。
- 运行时无第三方依赖；开发依赖（`pytest`）会在 M2 随首批测试一起引入。

## 项目文件（目标结构）

M1 阶段仅有骨架，下表标出各部分计划在哪个里程碑落地：

```text
.
├── bluewarden/
│   ├── __init__.py       # 包版本标记（M1）
│   ├── parsers/           # 日志解析器（M2）
│   ├── rules/              # 检测规则 + ATT&CK 映射（M3）
│   ├── cli.py               # 命令行入口（M4）
│   └── report.py          # 报告输出（M4）
├── tests/                   # pytest 单元测试（M2 起）
├── sample_logs/            # 演示用样本日志（M5）
├── requirements-dev.txt   # 开发依赖：pytest（M2）
├── README.md
├── LICENSE
└── .gitignore
```

## 开发说明

- 解析器与规则引擎目标是不依赖真实文件系统或网络，用合成日志行即可做单元测试——借鉴 PyHIDS 里"领域逻辑与基础设施分层"的做法。
- 每条检测规则都会注明对应的 MITRE ATT&CK 技术编号作为判定依据，而不是拍脑袋写正则。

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
> **M1: project scaffold** — no detection logic exists yet. The "Planned
> features" section below describes design goals, not finished capability;
> the roadmap reflects actual progress.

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

## Roadmap

- [x] M1  Project scaffold: README, LICENSE, `.gitignore`, package layout
- [ ] M2  Log parser: `auth.log` / access log → structured events
- [ ] M3  Detection rule engine + MITRE ATT&CK mapping table
- [ ] M4  CLI entry point + report output (console / JSON)
- [ ] M5  Sample logs, usage demo, documentation polish

Each milestone is committed and pushed on its own once it's working — the
project is not uploaded all at once.

## Requirements

- Python 3.10 or newer (tentative, may change as development continues).
- No third-party runtime dependencies; the development dependency
  (`pytest`) arrives in M2 alongside the first tests.

## Project layout (target)

Only the scaffold exists at M1 — the table below notes which milestone lands
each piece:

```text
.
├── bluewarden/
│   ├── __init__.py       # package version marker (M1)
│   ├── parsers/           # log parsers (M2)
│   ├── rules/              # detection rules + ATT&CK mapping (M3)
│   ├── cli.py               # command-line entry point (M4)
│   └── report.py          # report output (M4)
├── tests/                   # pytest unit tests (from M2)
├── sample_logs/            # demo sample logs (M5)
├── requirements-dev.txt   # dev dependency: pytest (M2)
├── README.md
├── LICENSE
└── .gitignore
```

## Development notes

- Parsers and the rule engine are meant to run without touching the real
  filesystem or network — synthetic log lines are enough for unit tests,
  borrowing PyHIDS's domain/infrastructure separation.
- Every detection rule cites the MITRE ATT&CK technique ID behind it, rather
  than being an unexplained regular expression.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
