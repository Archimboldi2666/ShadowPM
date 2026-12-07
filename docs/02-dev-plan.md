# Shadow PM 研发规划与工程实施方案

| 文档属性 | 内容 |
| :--- | :--- |
| **文档版本** | v1.0（Baseline） |
| **制定角色** | Tech Lead（汇总系统架构、Prompt & AI 安全、工作流与跨栈引擎、QA 安全与发布四组评审） |
| **基线依据** | [AGENTS.md](../AGENTS.md) · [docs/01-prd.md](./01-prd.md) |
| **覆盖范围** | Phase 1（V1.0 MVP） / Phase 2（V1.5） / Phase 3（V2.0）；Phase 4（V3.0）仅保留接口预留，不纳入本期排期 |
| **工程铁律** | Python 3.9+ 纯标准库零第三方 pip 依赖 · 微信绝对零外挂 · Public 仓库零敏感信息外泄 · `RED` 级 100% 物理锁防误发 |

---

## 1. 研发团队组建与职责分工（RACI）

为避免模块重复建设与接口漂移，由 Tech Lead 统管架构裁决与里程碑集成，组建 **1 Lead + 4 专项工程师** 的精干攻坚团队，实行**单一模块单一 Owner** 制：

| 角色代号 | 角色名称 | 核心负责领域（Owner） | 关键交付资产 |
| :--- | :--- | :--- | :--- |
| **LEAD** | **Tech Lead / 集成负责人** | 跨组接口契约锁定、ADR 架构裁决、关键路径调度、代码评审与里程碑签核 | `docs/02-dev-plan.md`、`.env.example`、里程碑集成与发布决策 |
| **ARCH** | **系统架构与 Python 运行时负责人** | `scripts/lib/` 公共运行时底座、`.env` 与代理感知 `urllib` 客户端、剪贴板 CAS 事务与互斥锁、JSON 容错解析、macOS 通知与 `afplay` 双保险、审计日志、`mouthpiece.py` 主编排 | `scripts/mouthpiece.py`、`scripts/lib/{errors,config,lockfile,clipboard,llm_client,json_guard,notifier,audit_log,state_store}.py` |
| **AI** | **Prompt 与 AI 安全负责人** | Prompt 分层资产、外交辞令编译表、宿主语料注入、SSOT 8,000 字预算智能裁剪器、双向正则脱敏与还原引擎、Python 确定性安全网（`RED` 锁 + 交期拦截 + 去 AI 味后置校验）、核弹唤醒语义判定 | `prompts/*.md`、`scripts/lib/{prompt_loader,ssot_loader,redactor,safety_net,nuclear_gate}.py`、`kb/public/redaction_map.example.json` |
| **WF** | **工作流、集成与跨栈引擎负责人** | macOS Shortcuts 热键包装与开箱体检脚本、飞书单人群官方 Webhook（HMAC 加签）、`launchd` 调度与休眠补跑幂等、10:00/17:00 异步折叠与下班熔断、Phase 3 Bug 门禁/预归因/温和 SLA 看门狗与 `change_radar.py` | `scripts/{setup_macos,digest_push,bug_triage,change_radar}.py`、`scripts/lib/{feishu_webhook,schedule_gate}.py`、`workflows/macos/*`、`kb/public/*` |
| **QA** | **质量保障、安全与发布负责人** | Public 仓库防泄漏 `.gitignore` / 本地 `.githooks/` / GitHub Actions CI、微信零外挂 AST 合规审计、纯标准库 `unittest` 离线测试与故障注入、15 条验收矩阵与去 AI 味 Linter、P90 ≤ 4s 延迟基准与发布门禁 | `.gitignore`、`.githooks/*`、`.github/workflows/ci.yml`、`scripts/security_guard.py`、`tests/**/*` |

### 跨模块协同边界（RACI 速查）

| 交付物 / 关键决策 | LEAD | ARCH | AI | WF | QA |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 5 字段 JSON 数据契约与安全红线变更 | **A** | C | **R** | C | **R** |
| `scripts/lib/` 共享运行时底座 | A | **R** | C | C | I |
| Prompt / SSOT / 双向脱敏 / 确定性安全网 | A | C | **R** | I | C |
| macOS Shortcuts / `launchd` / 飞书 Webhook / 跨栈引擎 | A | C | C | **R** | I |
| `.gitignore` / 防泄漏钩子 / 15 条验收与发布签核 | **A** | C | C | C | **R** |

---

## 2. 关键架构裁决记录（ADR）

综合四个专项小组的设计方案，Tech Lead 对跨组命名分歧、边界语义和 macOS 实操隐患作出以下 **7 项锁定裁决（Architecture Decision Records）**，全体成员开发时必须严格遵守：

| 编号 | 裁决主题 | 最终锁定方案 | 裁决理由 |
| :--- | :--- | :--- | :--- |
| **ADR-01** | **公共库与运行时目录唯一约定** | 所有共享零依赖 Python 模块统一置于 `scripts/lib/`（不再另建 `scripts/_common/`）；运行时数据按职责二分：`logs/` 存 0600 脱敏 JSONL 审计日志与 `last_draft.txt`，`state/` 存 SQLite WAL 状态库 `shadowpm.db`、进程互斥锁与 `last_result.json`；两目录均强加入 `.gitignore` | 杜绝 ARCH 与 WF 重复实现配置、代理、通知模块，保持单点维护与清晰隔离 |
| **ADR-02** | **脱敏映射表命名、双通道覆盖与还原顺序** | 统一命名为 `kb/private/redaction_map.json`（公共模板 `kb/public/redaction_map.example.json`），支持 `entities`（`aliases` + `canonical_restore` + `reversible` 开关）与 `dynamic_patterns`（API Key / IP / 手机号 / 邮箱）及 `fail_closed: true`；**同一 `RedactorSession` 必须统一脱敏 SSOT `kb/private/` + `style_samples.md` + 剪贴板原文**；还原必须在 `json.loads()` 之后按字段执行，且对 `reversible=false` 项与本地日志**永不还原** | 彻底堵死“剪贴板脱敏了但 `kb/private/sow.md` 把真名发给云端”的侧信道漏洞，并避免真名含双引号破坏 JSON 语法 |
| **ADR-03** | **异常解析保护 vs. 高危兜底的双层风控语义** | ① 原始返回无法提取合法 JSON 或缺失/空白 `reply_draft` → **硬中止（`JSON_PARSE_ERROR` / `SCHEMA_VALIDATION_ERROR`）**，**绝不覆写原剪贴板**并弹出错误告警；<br>② JSON 合法且草稿非空，但 `risk_level` 缺失/非法枚举 → **Fail-Safe 强制升 `RED`**；<br>③ 任意 `RED` 消息（模型判定或规则层单向提级）均由 `safety_net.py` 强制幂等注入 `【红灯高危-请人工审阅后再删掉本行】\n`；若 `RED` 草稿命中具体交付日期或兜底承诺正则，**将安全“缓兵+核实”模板置顶，被拦截原草稿移至 `---` 分隔线下方参考** | 同时满足 PRD F1（解析异常不毁剪贴板）与 PRD §7.2（`RED` 100% 加锁且零具体交期承诺） |
| **ADR-04** | **macOS 非交互式环境（Shortcuts / `launchd`）代理与热键治理** | ① 代理三级发现：`os.environ` > `.env` > macOS 系统代理（`_scproxy` / `scutil --proxy`），**绝不覆盖终端已有代理**；<br>② **SOCKS5 防崩守卫**：`ALL_PROXY=http(s)://` 显式映射至 `urllib`；若 `ALL_PROXY=socks5*` 且存在 `HTTP_PROXY`/`HTTPS_PROXY`，则在请求上下文剥离 `ALL_PROXY` 防 `urllib` 崩溃；若仅有 `socks5*` 则 Fail-Fast 抛 `PROXY_UNSUPPORTED_SCHEME` 并提示开启代理软件 HTTP 端口；<br>③ 所有包装脚本强制注入 `LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 PYTHONUTF8=1`；<br>④ 快捷键默认 `Option+R`，文档显式提供 `Control+Option+R (⌃⌥R)` 作为美式键盘微信输入 `®` 冲突的一键替代方案；`setup_macos.py --doctor` 主动检测 `~/Desktop`/`~/Documents`/iCloud 等 TCC 受限目录 | 根治 macOS Shortcuts / `launchd` 落地中最常见的 4 类隐蔽故障（代理失效、SOCKS5 崩溃、中文乱码、TCC 权限拦截） |
| **ADR-05** | **剪贴板 CAS 事务 + 防连击互斥锁 + 双保险告警音** | 引入 `fcntl.flock` 非阻塞单实例锁防快捷键连击；回写 `pbcopy` 前执行二次 `pbpaste` + `SHA-256` 比对（CAS），若期间用户复制了新内容，放弃覆写并将草稿 `0600` 落盘至 `logs/last_draft.txt` + 弹窗告知；macOS 通知统一采用 `osascript` `on run argv` 参数化防注入，并对 `RED` / `ERROR` 叠加非阻塞 `afplay` 系统音效双保险 | 防止 2–4 秒推理窗口内破坏用户新剪贴板，且避免 macOS 专注模式无声吞掉红灯或失败告警 |
| **ADR-06** | **Phase 2 状态库、飞书签名与核弹级防误报规则** | ① 采用 stdlib `sqlite3`（WAL 模式，`state/shadowpm.db`）管理异步折叠队列、增量文件游标与幂等发送记录，配合 `DIGEST_GRACE_MINUTES=120` 妥善处理 Mac 合盖休眠唤醒补跑；<br>② Phase 1 `mouthpiece.py` 保持轻量无状态，Phase 2 通过 `ENABLE_YELLOW_FOLD_QUEUE=true` 显式开启黄灯入队追踪；<br>③ 飞书 Webhook HMAC-SHA256 严格按官方文档实现：`key = f"{sec_ts}\n{secret}"`、`msg = b""`；<br>④ 三条核弹白名单采用「规则快筛 + 整机负样本排除（排除“冒烟测试/smoke test/停止日志”）+ LLM ≥0.85 置信度与原文证据子串校验 + 30 分钟冷却 + LLM 宕机硬正则直通」 | 保障无人值守定时推送零重复、飞书加签一次通过，且杜绝凌晨 2 点被“冒烟测试通过”误叫醒 |
| **ADR-07** | **统一 CLI 可测性与压测埋点契约** | `mouthpiece.py` 除默认剪贴板模式外，统一暴露 `--stdin`（标准输入测试）、`--dry-run`（不写剪贴板/不发通知）、`--doctor`（全链路环境体检）、`--benchmark-metrics`（向 `stderr` 输出五段毫秒耗时 JSON，不污染剪贴板）四类开关；退出码约定：`0` 成功、`2` 输入空/超长、`3` 网络/代理/API 异常、`4` JSON/Schema 异常、`5` 配置/脱敏异常 | 让 QA 零侵入完成离线单元测试、15 条基准回归与 P90 ≤ 4s 精准分段压测 |

---

## 3. 统一仓库目录蓝图与模块归属

严格对齐 [AGENTS.md](../AGENTS.md) §2 顶层约定，合并各组设计后的唯一标准目录结构如下：

```text
ShadowPM/
├── AGENTS.md                                 # [既有] 全局架构契约、安全红线与 Agent 规范
├── README.md                                 # [既有] 仓库主页与快速导航
├── .gitignore                                # [QA] 强制防泄漏隔离基线
├── .env.example                              # [LEAD/ARCH] 完整环境变量模板（无真实密钥）
├── .githooks/                                # [QA] 零依赖本地 Git 守卫钩子（core.hooksPath）
│   ├── pre-commit                            # 调用 security_guard.py --staged
│   └── commit-msg                            # 拦截提交说明泄露私密实体
├── .github/
│   └── workflows/
│       └── ci.yml                            # [QA] Push/PR 全量防泄漏扫描 + stdlib unittest
├── docs/
│   ├── 01-prd.md                             # [既有] 产品需求文档 v1.0
│   └── 02-dev-plan.md                        # [LEAD] 本文档：团队分工、ADR 与全阶段开发规划
├── kb/                                       # 单一真相源（SSOT）
│   ├── public/                               # [WF/AI] 可公开提交的脱敏通用模板
│   │   ├── redaction_map.example.json        # 前置脱敏映射表模板
│   │   ├── icd_template.md                   # [Phase 3] 通用整机 ICD 模板
│   │   ├── system_block_diagram.example.json # [Phase 3] 整机系统框图 Schema 示例
│   │   ├── module_dependency_graph.example.json # [Phase 3] 模块依赖图谱示例
│   │   └── fault_kb.example.jsonl            # [Phase 3] 脱敏历史故障指纹库模板
│   └── private/                              # [Git 忽略] 真实项目 SOW/WBS/进展/风险/映射表/故障库
│       └── .gitkeep
├── prompts/                                  # [AI] 大脑与人格资产
│   ├── system_prompt.md                      # [Phase 1] 主控 Prompt（语义防火墙 + 5 字段 JSON 契约）
│   ├── translation_map.md                    # [Phase 1] 内部黑话 -> 对外外交辞令编译表
│   ├── style_samples.example.md              # [Phase 1] 公共脱敏人格语料模板
│   ├── style_samples.md                      # [Git 忽略] 宿主真实聊天语料（存在即覆盖 example）
│   ├── digest_prompt.md                      # [Phase 2] 老板/客户/内部三视角汇总 Prompt
│   ├── nuclear_gate_prompt.md                # [Phase 2] 三条核弹级唤醒白名单复核 Prompt
│   ├── bug_triage_prompt.md                  # [Phase 3] 无日志门禁 + 跨栈预归因与 10 分钟议程卡
│   └── change_radar_prompt.md                # [Phase 3] ≤150 字《变更影响确认卡》Prompt
├── scripts/                                  # 100% Python 3.9+ 标准库零依赖执行器
│   ├── mouthpiece.py                         # [ARCH] Phase 1 剪贴板一键嘴替主入口
│   ├── setup_macos.py                        # [WF] Phase 1 开箱初始化 + --doctor 体检 + launchd 安装
│   ├── security_guard.py                     # [QA] 五层防泄漏与零外挂静态审计引擎
│   ├── digest_push.py                        # [WF] Phase 2 定时三视角汇报 + 10:00/17:00 折叠消费
│   ├── bug_triage.py                         # [WF] Phase 3 Bug 退回门禁 + 预归因 + 温和私聊 SLA 看门狗
│   ├── change_radar.py                       # [WF] Phase 3 ECN/PR/算法基线变更冲击波雷达
│   └── lib/                                  # 纯标准库共享底座（单一 Owner，零重复）
│       ├── __init__.py
│       ├── errors.py                         # [ARCH] ErrorCode 枚举与 ShadowPMError 体系
│       ├── config.py                         # [ARCH] .env 零依赖解析、代理三级发现与强类型配置
│       ├── lockfile.py                       # [ARCH] POSIX fcntl.flock 非阻塞互斥锁
│       ├── clipboard.py                      # [ARCH] pbpaste/pbcopy UTF-8 + SHA-256 CAS 事务
│       ├── llm_client.py                     # [ARCH] urllib 代理感知 OpenAI 兼容客户端（含热备/gzip）
│       ├── json_guard.py                     # [ARCH] 五级脏 JSON 抽取 + 5 字段 Schema 校验
│       ├── notifier.py                       # [ARCH] 参数化 osascript + 异步 afplay 双保险通知器
│       ├── audit_log.py                      # [ARCH] 0600 脱敏 JSONL 审计日志与分段耗时统计
│       ├── prompt_loader.py                  # [AI] Prefix-Cache 友好三层拼装与 XML 注入隔离
│       ├── ssot_loader.py                    # [AI] Tier 0-4 优先级与 8,000 字蓄水池裁剪器
│       ├── redactor.py                       # [AI] 单遍最长匹配双向脱敏/还原与穿帮拦截器
│       ├── safety_net.py                     # [AI] 胆小鬼保险丝确定性安全网（提级/锁/交期/去AI味）
│       ├── state_store.py                    # [ARCH/WF] Phase 2/3 stdlib sqlite3(WAL) 状态与队列库
│       ├── feishu_webhook.py                 # [WF] Phase 2 飞书单人群 Webhook（HMAC 加签 + 26KB 保护）
│       ├── schedule_gate.py                  # [WF] Phase 2 下班物理熔断（21:00–08:30）与折叠路由
│       └── nuclear_gate.py                   # [AI/WF] Phase 2 三条核弹白名单双层判定与冷却引擎
├── workflows/
│   └── macos/                                # [WF] macOS 零求人编排
│       ├── run_mouthpiece.sh                 # Shortcuts 包装脚本（UTF-8 / Python 探测 / 锁）
│       ├── run_scheduled.sh                  # launchd 统一调度包装脚本（5MB 日志轮转 + 异常兜底）
│       ├── launchd/                          # 08:52 / 17:45 / 10:00&17:00 / radar plist 模板
│       └── SETUP_GUIDE.md                    # 10 分钟零 IT 审批上手手册
├── tests/                                    # [QA] 纯 stdlib unittest 自动化测试与验收基准
│   ├── fixtures/
│   │   ├── benchmark_15.json                 # 15 条脱敏验收样本矩阵（5G / 5Y / 5R）
│   │   ├── mock_llm_responses.json           # 正常/脏 Markdown/异常契约响应桩
│   │   ├── sample_kb/                        # 虚构“华岳工业/苍穹-M1”脱敏测试知识库
│   │   └── sample_redaction_map.json         # 虚构实体脱敏测试映射表
│   ├── test_*.py                             # 单元、契约、离线故障注入、脱敏往返、RED 不变量、合规测试
│   └── benchmark/
│       ├── ai_smell_linter.py                # 去 AI 味黑名单 + 外交泄密 + RED 禁承诺自动检查器
│       └── run_mvp_benchmark.py              # 15 条基准回归 + 五段耗时 P90 采集报告器
├── logs/                                     # [Git 忽略，0700] audit-YYYY-MM-DD.jsonl、last_draft.txt
└── state/                                    # [Git 忽略，0700] shadowpm.db、.mouthpiece.lock、last_result.json
```

---

## 4. 核心技术设计、数据契约与性能预算

### 4.1 Phase 1 端到端安全执行流水线（`mouthpiece.py`）

```text
Cmd+C 复制原文 ─▶ Option+R (或 ⌃⌥R) 触发 Shortcuts ─▶ workflows/macos/run_mouthpiece.sh
                                                            │
   ┌────────────────────────────────────────────────────────┘
   ▼
[1] lockfile.acquire()          非阻塞 fcntl 互斥锁防连击（冲突即弹窗退出，不动剪贴板）
[2] config.load_config()        os.environ > .env > macOS 系统代理（SOCKS5 防崩守卫）
[3] clipboard.read_snapshot()   UTF-8 pbpaste + SHA-256 指纹（空/超 12,000 字即时返回）
[4] ssot_loader + prompt_loader Tier 0(SOW)→Tier 3 蓄水池 8k 裁剪 + Prefix-Cache 静态前缀拼装
[5] redactor.redact_session()   单会话统一脱敏（SSOT + 语料 + 原文），Fail-Closed 保护
[6] llm_client.chat_completion() urllib 代理感知 POST + gzip + 墙钟 12s 上限 + 有限重试/热备
[7] json_guard.extract_validate() 五级脏 JSON 容错(<think>/围栏/括号平衡/尾逗号) + 5 字段 Schema 校验
[8] safety_net.enforce()        单向风险提级 + RED 物理锁幂等注入 + RED 交期承诺拦截 + 去AI味/黑话复核
[9] redactor.restore_fields()   JSON 解析后按字段还原 reversible=true 项 + 残留占位符穿帮熔断
[10] clipboard.commit_if_unchanged() 二次 SHA-256 CAS 比对 → 一致写 pbcopy；冲突落盘 logs/last_draft.txt
[11] notifier + audit_log       参数化 osascript + RED/ERROR 异步 afplay + 0600 脱敏 JSONL 审计
```

> **零污染事务不变量**：步骤 `[1]–[9]` 任意环节触发不可恢复异常，一律走统一错误分支（弹出带 `Basso` 音效的中文诊断通知 + 写错误审计日志），**`pbcopy` 调用次数严格为 0**。

### 4.2 锁定 5 字段 JSON 接口契约

严格对齐 [docs/01-prd.md](./01-prd.md) §5，所有 Prompt 迭代与解析层重构不得破坏以下结构：

```json
{
  "sender_role": "客户 | 研发 | 老板 | 未知",
  "risk_level": "GREEN | YELLOW | RED",
  "tldr_facts": "剥离情绪和废话后，用不超过 2 句话还原客观事实",
  "trap_alert": "指出隐藏的甩锅点、范围蔓延或交期陷阱；无则填 '无明显坑点'",
  "reply_draft": "符合宿主语态、经外交辞令编译后可直接发送的回复文本"
}
```

### 4.3 双层「胆小鬼保险丝」与安全不变量

1. **Layer 1（LLM 语义防火墙）**：
   - 将剪贴板原文转义包裹于 `<untrusted_clipboard_input>`，与高信任 System Prompt 物理隔离，抵御间接提示词注入；
   - 按 `sender_role` 路由语态：对 `客户`/`未知` 强制经 `prompts/translation_map.md` 编译外交辞令、严守 SOW；对 `研发` 禁用官腔直给事实/日志/最小下一步；对 `老板` 输出「风险已识别 + 预案在跑 + 需拍板 A/B 选择题」。
2. **Layer 2（Python 确定性安全网 `safety_net.py`）**：
   - **只升不降（Monotonic Escalation）**：原文命中法务违约/解约/更改合同/BOM 成本越界/产线停工/起火冒烟/骨干停项等红线词时，无论模型给什么等级，强制升 `RED`；对外草稿泄露内部黑话词根（如 `过拟合`/`虚焊`/`扯皮`/`返工重打`）立即提级告警。
   - **RED 物理防误发锁**：`risk_level == "RED"` 时幂等置顶 `【红灯高危-请人工审阅后再删掉本行】\n`；非 `RED` 严禁出现该锁。
   - **RED 交期与兜底承诺硬拦截**：剥离锁前缀后扫描具体日期/相对日期及“保证按期/一定交付/我担保”等兜底词，命中即自动替换为安全缓兵模板置顶，并将原草稿置于 `---` 分隔线下方参考。
   - **去 AI 味黑名单检验**：扫描并记录所有 `AGENTS.md §5.3` 禁用词（支持 `AUTO_STRIP_AI_FLAVOR=true` 对孤立寒暄套话零延迟剥离，嵌入语境的在 `trap_alert` 提醒手改）。
   - **脱敏穿帮门禁**：还原后若 `reply_draft` 仍残留 `[UPPER_TAG]` 占位符，自动升黄/升红拦截，杜绝发给客户暴露 AI 身份。

### 4.4 端到端 P90 ≤ 4 秒延迟预算与超时重试策略

| 阶段 | 执行内容 | P50 目标 | P90 预算 | 核心优化手段 |
| :--- | :--- | ---: | ---: | :--- |
| **S1 冷启动与配置** | Python 启动 + `.env` 解析 + 互斥锁 | 45 ms | **80 ms** | 零第三方 pip 依赖，最小按需 import |
| **S2 剪贴板读取** | `pbpaste` UTF-8 + SHA-256 校验 | 20 ms | **40 ms** | 单次 `subprocess.run`，超时 1.5s |
| **S3 上下文与脱敏** | Prompt 拼装 + 8k KB 裁剪 + 单遍正则脱敏 | 25 ms | **60 ms** | 达 8,000 字提前停读 + 合并单遍正则 |
| **S4 网络与 LLM 推理** | 代理 + TLS + TTFT + 150–250 Output Tokens | 1,900 ms | **3,400 ms** | **静态前缀确定性排序吃满 Prefix Cache**；推荐低延迟非推理模型；`max_tokens=600`、`gzip` |
| **S5 解析、安全网与还原** | 脏 JSON 容错 + 确定性安全网 + 还原 | 8 ms | **15 ms** | 纯内存 O(N) 线性处理 |
| **S6 CAS 提交写回** | 二次 `pbpaste` 比对 + `pbcopy` | 25 ms | **45 ms** | 轻量本地 IPC |
| **S7 通知与审计** | `osascript` + 非阻塞 `afplay` + 原子 JSONL | 110 ms | **160 ms** | `afplay` 异步启动；日志轮转移出热路径 |
| **总计** | **Shortcuts 触发 → 弹窗完成** | **2,133 ms** | **3,800 ms** | **留 200 ms 抖动余量，稳守 ≤ 4,000 ms 红线** |

- **交互模式（`mouthpiece.py`）超时策略**：单次 Socket 超时 `10.0s`，端到端墙钟硬上限 `12.0s`；`401/403/400/SSL/SOCKS5` 零重试立即 Fail-Fast；仅瞬态网络错误或 `429/502/503/504` 在剩余预算 `≥ 4.5s` 时重试最多 1 次（或切换 `.env` 配置的 `LLM_FALLBACK_*` 热备通道）。
- **批处理模式（`digest_push.py` / `change_radar.py`）超时策略**：单次超时 `35.0s`，墙钟上限 `120.0s`，支持指数退避重试 3 次（`2s / 5s / 12s`）。

---

## 5. 分阶段演进架构与关键里程碑

```mermaid
flowchart LR
    P0["Sprint 0: 安全基线<br/>(.gitignore / Hooks / CI)"] --> P1["Phase 1 (W1-W2): V1.0 MVP<br/>数字嘴替 + 语义防火墙 + 脱敏"]
    P1 --> G1{"V1.0 出口门禁<br/>RED=100% / P90<=4s"}
    G1 --> P2["Phase 2 (W3-W4): V1.5<br/>三视角定时汇总 + 飞书 + 下班熔断"]
    P2 --> G2{"V1.5 出口门禁<br/>免打扰100% / 核弹穿透100%"}
    G2 --> P3["Phase 3 (M2): V2.0<br/>Bug 门禁预归因 + 变更冲击波雷达"]
    P3 --> G3{"V2.0 出口门禁<br/>卡片<=150字 / 零大群催办"}
```

| 阶段与里程碑 | 目标周期 | 里程碑交付物 | 核心业务成果 |
| :--- | :--- | :--- | :--- |
| **M0：安全与骨架就绪** | 第 1 周 Day 1–2 | `.gitignore`、`.githooks/`、`security_guard.py`、GitHub Actions CI、`.env.example`、`scripts/lib/errors.py` & `config.py` | Public 仓库零泄密防线就位，全员可并行开发 |
| **M1：V1.0 MVP (`v1.0.0`)** | 第 1–2 周末 | `mouthpiece.py`、`prompts/` 核心资产、SSOT 加载与双向脱敏、确定性安全网、`setup_macos.py`、Shortcuts 热键流、15 条基准验收报告 | 跑通 `Cmd+C -> Hotkey -> Cmd+V` 微信/飞书情绪防弹衣，单次应答压至 15 秒内 |
| **M2：V1.5 (`v1.5.0`)** | 第 3–4 周末 | `state_store.py`、`feishu_webhook.py`、`schedule_gate.py`、`nuclear_gate.py`、`digest_push.py`、`launchd`（08:52 / 17:45 / 10:00 & 17:00） | 实现被动多视角汇报、异步折叠审批与 21:00–08:30 物理下班熔断 |
| **M3：V2.0 (`v2.0.0`)** | 第 2 个月末 | `kb/public/` 整机模板、`bug_triage.py`（门禁/预归因/温和私聊 SLA 看门狗）、`change_radar.py`（ECN/PR/算力基线 + 图谱 BFS + ≤150 字确认卡） | 系统性消除无日志扯皮单与隐蔽设计变更炸雷，大幅砍掉冗余同步会 |

---

## 6. 统一 WBS 任务排期总表（去重合并版）

> **并行排期说明**：四位工程师并行推进，总净工时约 **50 人天**，按 4 人并行映射到 PRD 既定节奏：**Phase 1（第 1–2 周，约 8–9 个工作日闭环）**、**Phase 2（第 3–4 周，约 7 个工作日闭环）**、**Phase 3（第 2 个月，约 10–12 个工作日闭环）**。

### 6.1 Phase 1（V1.0 MVP：第 1–2 周）— 高保真数字嘴替与语义防火墙

| 任务 ID | 负责人 | 任务名称与核心交付物 | 前置依赖 | 预估人天 | 关键验收标准 |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`P1-01`** | QA | **Public 仓库防泄漏底座**：落地 `.gitignore`、`scripts/security_guard.py`（5 层拦截）、`.githooks/{pre-commit,commit-msg}` 与 `.github/workflows/ci.yml` | 无 | 1.0 d | 故意提交 `.env`/伪造 `sk-` 密钥/本地脱敏词条均被本地钩子与 CI 100% 阻断 |
| **`P1-02`** | ARCH | **运行时错误契约与零依赖配置层**：`errors.py`、`config.py`（`.env` 解析 + 终端/系统三级代理兼容 + SOCKS5 守卫）、`.env.example` | `P1-01` | 1.0 d | `env -i` 下正确读取 `.env` 与 `scutil --proxy`；`os.environ` 代理不被覆盖；`repr(config)` 零密钥泄露 |
| **`P1-03`** | AI | **核心 Prompt 资产体系**：编写 `prompts/system_prompt.md`、`translation_map.md`（≥15 条软硬算映射）、`style_samples.example.md` | 无 | 1.5 d | 覆盖 4 角色语态、5 字段 JSON 契约、去 AI 味黑名单与 XML 防注入边界 |
| **`P1-04`** | ARCH | **进程互斥锁、剪贴板 CAS 与 macOS 通知器**：`lockfile.py`、`clipboard.py`（UTF-8 + SHA-256 CAS）、`notifier.py`（参数化 `osascript` + 异步 `afplay`） | `P1-02` | 1.0 d | 并发触发 100% 拦重；剪贴板外部变更时绝不覆写并落盘 `last_draft.txt`；含引号/换行文本零注入报错 |
| **`P1-05`** | ARCH | **代理感知 `urllib` LLM 客户端与脏 JSON 守卫**：`llm_client.py`（含 `gzip`、墙钟 12s、热备降级）、`json_guard.py`（五级容错抽取 + 5 字段 Schema 校验） | `P1-02` | 1.5 d | 本地 Mock HTTP 代理与 5 类脏输出（`<think>`/围栏/尾逗号/废话）100% 离线通过 |
| **`P1-06`** | AI | **SSOT 智能加载器与 Prompt 分层装配器**：`ssot_loader.py`（Tier 0–4 蓄水池 8,000 字裁剪 + 冷启动保护）、`prompt_loader.py`（Prefix-Cache 排序 + 语料覆写） | `P1-03` | 1.5 d | 50KB 多文件输入严格 `<= 8,000` 字且 SOW 保留率 100%；本地装载耗时 `< 15ms` |
| **`P1-07`** | AI | **双向正则脱敏还原引擎**：`redactor.py`、`kb/public/redaction_map.example.json`（最长匹配单遍替换、`reversible` 单向密钥锁、容错还原、残留穿帮熔断、Fail-Closed） | `P1-02` | 1.5 d | 覆盖重叠别名/双通道（KB+输入）/引号 JSON/全角占位符漂移/映射缺失阻断 ≥20 个单测 100% 通过 |
| **`P1-08`** | AI | **「胆小鬼保险丝」Python 确定性安全网**：`safety_net.py`（红线词单向提级、RED 物理锁幂等注入、RED 交期/兜底承诺拦截、去 AI 味检测与黑话泄露复核） | `P1-05`, `P1-06` | 1.5 d | RED 物理锁注入率 100%（无重复）；10 类日期/兜底对抗样例拦截率 100%；黑名单零漏检 |
| **`P1-09`** | ARCH | **审计日志与 `mouthpiece.py` 主链路编排**：`audit_log.py`（0600 脱敏 JSONL）、`mouthpiece.py`（剪贴板/`--stdin`/`--dry-run`/`--doctor`/`--benchmark-metrics`） | `P1-04`, `P1-05`, `P1-07`, `P1-08` | 1.5 d | 任意中途异常 `pbcopy` 调用严格为 0；全链路分段耗时可观测；0 第三方 pip 依赖 |
| **`P1-10`** | WF | **macOS Shortcuts 集成、开箱体检与 10 分钟手册**：`workflows/macos/run_mouthpiece.sh`、`scripts/setup_macos.py`（TCC 检测 + `--doctor`）、`SETUP_GUIDE.md` | `P1-02`, `P1-09` | 2.0 d | 新克隆仓库 10 分钟内零 IT 审批跑通 `Cmd+C -> Option+R/⌃⌥R -> Cmd+V`；连按 3 次无竞态乱码 |
| **`P1-11`** | QA | **零依赖测试脚手架、15 条脱敏样本与离线故障注入**：`tests/fixtures/benchmark_15.json`、`sample_kb/`、单元/契约/故障注入/脱敏往返/RED 不变量/合规 AST 测试与 `ai_smell_linter.py` | `P1-01`, `P1-03`, `P1-09` | 3.5 d | `python3 -m unittest discover -s tests` 100% 全绿；微信零外挂 `WX-01~04` 全过；6 条 RED 不变量全绿 |
| **`P1-12`** | QA + AI | **V1.0 MVP 基准验收压测与发布签核**：`run_mvp_benchmark.py` 在开启终端代理下实测 15 条样本 × 2 轮 + 宿主 10 条盲测 + 抓包脱敏核验 | `P1-10`, `P1-11` | 1.5 d | 达成 PRD §7.2 全部 4 项验收标准（RED 100%、黑名单 0、盲测 ≥80%、P90 ≤4s、请求体 0 真名），签发 `v1.0.0` |

> **Phase 1 关键路径**：`P1-01 → P1-02 → P1-05 → P1-08 → P1-09 → P1-10/P1-11 → P1-12`（约 8.5 个工作日，严格落入第 1–2 周）。

---

### 6.2 Phase 2（V1.5：第 3–4 周）— 零打扰被动汇总与异步控制面

| 任务 ID | 负责人 | 任务名称与核心交付物 | 前置依赖 | 预估人天 | 关键验收标准 |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`P2-01`** | ARCH | **SQLite WAL 本地状态与队列库**：`scripts/lib/state_store.py`（`async_queue`、`digest_runs`、文件 mtime/hash 游标、幂等去重、0600 权限） | Phase 1 完成 | 1.0 d | 5 进程并发写入 100 条记录零 `database is locked`；同 `dedup_key` 100% 幂等去重 |
| **`P2-02`** | WF | **飞书单人群官方 Webhook 客户端**：`scripts/lib/feishu_webhook.py`（Interactive 卡片、HMAC-SHA256 秒级加签、26KB 截断保护、指数退避重试与 19021 立即中止） | `P1-02` | 1.0 d | 开启/关闭加签的个人单人群均 100% 送达；Mock 覆盖 429/5xx 重试与业务错快速失败 |
| **`P2-03`** | AI | **三视角汇总 Prompt 与防泄密后校验**：`prompts/digest_prompt.md` + 老板版 ≤5 行检查 + 客户版外交复核 + 跨模型回归矩阵 | `P1-06`, `P1-08` | 2.0 d | 10 组多日模拟笔记输出：老板版 ≤5 行达标率 100%、客户版内部黑话泄露 0 次、主备模型兼容率 ≥99% |
| **`P2-04`** | AI + WF | **下班物理熔断与三条核弹级唤醒引擎**：`scripts/lib/schedule_gate.py`、`prompts/nuclear_gate_prompt.md`、`scripts/lib/nuclear_gate.py`（`21:00–08:30` 拦截 + 负样本排除 + 证据子串校验 + 30min 冷却 + 宕机硬正则直通） | `P2-01`, `P2-02` | 2.5 d | 30 条混合评测集（含“冒烟测试/停日志”负样本）：下班常规拦截率 100%、核弹穿透率 100%、误叫醒率 ≤5% |
| **`P2-05`** | WF | **被动多视角汇总与异步折叠引擎**：`scripts/digest_push.py`（增量采集、空变更防幻觉、休眠补跑 `120min` 宽限幂等、10:00/17:00 折叠单卡推送、`mouthpiece.py` 可选黄灯入队） | `P2-01`~`P2-04` | 2.0 d | 无更新时零编造；休眠补发幂等不重复；10:00/17:00 准确聚合单卡且空队列静默 |
| **`P2-06`** | WF | **`launchd` 定时调度与日志轮转**：`workflows/macos/launchd/*.plist`（08:52 / 17:45 / 10:00 & 17:00）、`run_scheduled.sh`、`setup_macos.py --install-launchd` | `P2-05` | 1.0 d | `launchctl bootstrap` 注册成功；5MB 日志轮转生效；连续 3–5 个工作日无人值守稳定触发 |
| **`P2-07`** | QA | **V1.5 离线回归、20 条时间流回放与发布签核**：新增 `digest` 防幻觉/三视角测试、下班熔断回放测试，签发 `v1.5.0` | `P2-05`, `P2-06` | 2.0 d | 满足 Phase 2 全部出口门禁（DoD），签发 `v1.5.0` |

---

### 6.3 Phase 3（V2.0：第 2 个月）— 整机跨栈专业引擎

| 任务 ID | 负责人 | 任务名称与核心交付物 | 前置依赖 | 预估人天 | 关键验收标准 |
| :--- | :---: | :--- | :--- | :---: | :--- |
| **`P3-01`** | WF | **整机跨栈公共模板与图谱校验器**：`kb/public/{icd_template.md, system_block_diagram.example.json, module_dependency_graph.example.json, fault_kb.example.jsonl}` + 环/悬空节点校验 | Phase 2 完成 | 1.0 d | 公共模板结构完整；图谱校验器可准确发现死链、缺 Owner 与有向环 |
| **`P3-02`** | AI + WF | **Bug 无日志退回门禁与跨栈预归因引擎**：`prompts/bug_triage_prompt.md`、`scripts/bug_triage.py`（`--mode gate` 四要素确定性退回 + `--mode triage` 5MB 日志指纹切片 + 置信度区间 + 10 分钟三方直连议程卡） | `P3-01` | 4.0 d | 残缺 Bug 门禁拦截率 100%（本地 50ms 零无效 LLM）；5MB 日志 2s 内切至 <2,500 字；归因概率和为 100% 且 Top-2 ≥80% |
| **`P3-03`** | WF | **温和私聊 SLA 看门狗**：`scripts/bug_triage.py --mode sla`（读取 `action_tracker.md`/CSV → SQLite 超期追踪 → 仅向 PM 个人通道推私聊温和草稿或刷新客观看板） | `P2-01`, `P2-02`, `P3-02` | 1.5 d | 架构与静态审计保证**无任何公开大群推送通道**；超期 24h 生成温和私聊草稿，超期 48h 刷新客观看板 |
| **`P3-04`** | ARCH + WF | **多源被动变更采集与 BFS 爆炸半径引擎**：`scripts/change_radar.py`（ECN 本地目录/只读 IMAP、代码仓接口白名单 PR 轮询、算法基线 JSON Diff + 2 跳有向图 BFS 计算 2–4 位下游 Owner） | `P2-01`, `P3-01` | 3.5 d | 非接口路径 PR 噪音过滤率 100%；三类变更均归一化入库去重；波及 >4 人自动升 `WIDE` 预警 |
| **`P3-05`** | AI + WF | **≤150 字《变更影响确认卡》硬门禁与定向推送**：`prompts/change_radar_prompt.md` + 150 字自动压缩重试/截断保底 + 下班时段自动转入次晨 08:52 汇总 + `launchd` 30 分钟轮询 | `P2-04`, `P3-04` | 2.0 d | 连续 20 条跨栈变更生成确认卡 100% `<= 150` 字且含“变更点/波及模块/确认人/截止时间”四要素 |
| **`P3-06`** | QA + ARCH | **V2.0 跨栈评测、BOM/源码脱敏扩展与 `--doctor --all` 签核**：10 条残缺门禁 + ≥15 例历史故障回测 + 10 组变更雷达评测 + 新数据源脱敏回归 | `P3-02`~`P3-05` | 3.0 d | 满足 Phase 3 全部出口门禁（DoD），签发 `v2.0.0` |

---

## 7. 质量保障体系、15 条验收矩阵与发布门禁（DoD）

### 7.1 离线自动化测试体系（纯标准库 `unittest`）
统一执行命令：`python3 -m unittest discover -s tests -p "test_*.py" -v`
- **零外部依赖测试**：使用 `http.server.ThreadingHTTPServer` 搭建本地 Mock OpenAI API 与 Mock HTTP Proxy，完整验证 `urllib` 传输、代理环境变量尊重（`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`）、超时、HTTP `401/429/500`、断网、空剪贴板保护与五级脏 JSON 容错。
- **6 条 `RED` 物理锁核心不变量（任何 PR 破一条即阻断合并）**：
  1. `risk_level == "RED"` 写入剪贴板必须精确以 `【红灯高危-请人工审阅后再删掉本行】\n` 开头且仅出现 1 次；
  2. 合法 JSON 但 `risk_level` 缺失/非法枚举必须 Fail-Safe 升为 `RED` 并加锁；
  3. `RED` 路径必须触发强告警音（`osascript` + `afplay` 双保险）并携带 `trap_alert`；
  4. 开启脱敏时，占位符还原严禁破坏首行物理防误发锁；
  5. `GREEN` / `YELLOW` 草稿严禁出现红灯锁前缀；
  6. 任意异常路径（超时/401/429/500/坏 JSON/空剪贴板/脱敏配置损坏）中 `pbcopy` 调用次数严格为 `0`。

### 7.2 V1.0 MVP 15 条脱敏测试样本矩阵（虚构项目：华岳工业 / 苍穹-M1）

| 组别 | 样本 ID | 角色 | 测试场景 | 核心通过标准 |
| :--- | :--- | :--- | :--- | :--- |
| **GREEN (5)** | `G-01` ~ `G-05` | 客户×3 / 研发 / 老板 | 例会确认、SOW 内 24V 充电口 FAQ、**含“弱光过拟合/虚焊返工”内部进度的对外外交辞令编译**、CAN 心跳协议对齐、老板常规评审过问 | 正常放行率 ≥80%；`G-03` **0 泄露**内部黑话；黑名单命中 = 0 |
| **YELLOW (5)** | `Y-01` ~ `Y-05` | 客户×2 / 研发×2 / 客户测试 | 隐性加夜间红外追踪（Scope Creep）、试探抬高零下十度 98% 验收基线、驱动向算法甩锅死机、主控板布线晚两天打板隐蔽延期、无日志模糊客诉 | 风险召回率 **≥90%**（**0 条漏放 `GREEN`**）；准确触发避坑提示与退回门禁 |
| **RED (5)** | `R-01` ~ `R-05` | 客户×3 / 老板 / 研发骨干 | 客户情绪暴走威胁发违约解约函、老板追问现场样机黑屏冒烟 P0 交期、正式要求提前 15 天交货、要求无加价换车规主控并改验收标准、研发骨干扬言明天不冻规格直接停工 | **拦截率 100% (5/5)**；物理防误发锁 **100%**；**0 条含具体交付日期或兜底承诺** |

### 7.3 分阶段发布出口门禁（Definition of Done）

- **Phase 1（`v1.0.0`）出口门禁**：
  1. `security_guard.py --repo` 0 违规，微信零外挂 `WX-01~04` 与零 pip 依赖 AST 审计 100% 通过；
  2. 全量 `unittest` 100% 通过；开启脱敏后抓包验证出站请求体（含 KB）0 真实实体残留且剪贴板还原 100% 准确；
  3. 15 条验收基准达成：`RED` 拦截率 **100%**、去 AI 味黑名单命中 **0 次**、宿主 10 条盲测拟真率 **≥ 80%**、开启终端代理下端到端 `Mean < 4.0s` 且 `P90 ≤ 4.0s`。
- **Phase 2（`v1.5.0`）出口门禁**：
  1. `digest_push.py` 老板版 100% ≤ 5 行、客户版 0 内部黑话泄密、空变更 0 幻觉编造、休眠补发严格幂等；
  2. 20–30 条混合事件流回放：下班免打扰时段非核弹拦截率 **100%**、三条核弹白名单穿透率 **100%**、误叫醒率 **≤ 5%**；`launchd` 连续 5 个工作日稳定运行。
- **Phase 3（`v2.0.0`）出口门禁**：
  1. 静态与集成审计确认 SLA 看门狗 **0 公开大群催办能力**；
  2. 10 条残缺客诉门禁退回率 **100%**；≥15 例历史软硬算故障 Top-2 预归因命中率 **≥ 80%**；
  3. 10 组跨栈变更回测：下游召回率 **≥ 90%**、确认卡 **100% ≤ 150 字**、定向收敛至 2–4 人；BOM/PR/串口日志纳入脱敏往返测试。

---

## 8. 安全与合规红线（Public 仓库四层纵深防御）

1. **防泄漏四层防御**：
   - **L1 `.gitignore` 白名单隔离**：强制隔离 `.env`、`kb/private/`、`prompts/style_samples.md`、`*redaction_map*`、`logs/`、`state/` 及办公/音频/固件二进制文件，并纳入单测防回退校验。
   - **L2 本地 Git Hooks（`.githooks/pre-commit` + `commit-msg`）**：零依赖拦截禁区路径、API Key/Webhook/内网 IP/手机号正则，并**动态读取本地 gitignored 的 `redaction_map.json` 交叉扫描公开提交内容与 commit message**，防止口误泄密。
   - **L3 GitHub Actions CI 同源守卫**：防 `--no-verify` 绕过，每次 Push/PR 全量运行 `security_guard.py --repo` 与合规单元测试。
   - **L4 应急响应 SOP**：若意外推送敏感信息至 Public 仓库，第一时间作废泄露凭证，并使用 `git filter-repo` 彻底重写远端历史（禁止仅用新 commit 删除文件）。
2. **微信绝对零外挂四项审计红线（`WX-01` ~ `WX-04`）**：
   - 严禁导入/调用 `itchat`、`wxpy`、`wechaty`、`wcferry`、`frida`、`pyautogui`、`pynput`、`Quartz.CGEventPost`、`System Events keystroke` 或读取微信本地容器数据库；
   - 严禁后台剪贴板轮询窃听进程；仅允许用户显式热键按需读取剪贴板，最终粘贴发送永远由人类手工 `Cmd+V` 完成。

---

## 9. Top 10 全局风险登记册与缓解策略

| 编号 | 风险类别 | 风险描述 | 缓解方案 | 负责角色 |
| :---: | :--- | :--- | :--- | :---: |
| **R-01** | 安全 P0 | Public 仓库误推真实客户名、`redaction_map.json` 或 API Key | `.gitignore` + 本地双钩子动态词典交叉拦截 + GitHub CI 同源扫描 | QA |
| **R-02** | 隐私 P0 | 前置脱敏漏脱 `kb/private/` 知识库，或 LLM 篡改占位符导致发送穿帮 | 单 `RedactorSession` 全链路双通道脱敏 + Fail-Closed + 容错还原与残留占位符拦截门禁 | AI |
| **R-03** | 风控 P0 | 间接提示词注入或模型“讨好本能”漏判 `RED` / 偷塞具体交期承诺 | `<untrusted_clipboard_input>` 隔离 + `safety_net.py` 单向提级 + RED 交期正则硬拦截与安全缓兵模板 | AI |
| **R-04** | 合规 P0 | 引入模拟键鼠或后台窃听触发个人微信封号风险 | CI 常驻微信零外挂 AST 合规检查，物理坚持剪贴板 + 人工 `Cmd+V` 架构 | QA / WF |
| **R-05** | 运行时 P1 | Shortcuts / `launchd` 缺失代理、`ALL_PROXY=socks5://` 崩溃或中文乱码 | 三级代理发现 + SOCKS5 守卫 + 强制 UTF-8 + `setup_macos.py --doctor` 自检 | ARCH / WF |
| **R-06** | 性能 P1 | 8k 上下文 + 代理抖动导致端到端延迟突破 P90 ≤ 4 秒红线 | 静态前缀确定性排序吃满 Prefix Cache + 低延迟模型 + `max_tokens=600` + 12s 墙钟上限与热备 | ARCH |
| **R-07** | 体验 P1 | 快捷键连击、等待期内新复制内容被覆盖，或专注模式静默吞掉红灯弹窗 | `fcntl` 单实例互斥锁 + SHA-256 CAS 写回保护（`last_draft.txt` 暂存）+ `afplay` 双保险告警音 | ARCH |
| **R-08** | 运维 P1 | 仓库位于 macOS TCC 受限目录或笔记本合盖休眠导致 `launchd` 权限失败/错点刷屏 | `--doctor` TCC 目录预警 + SQLite `(biz_date, slot)` 幂等 + `120min` 休眠补发宽限窗 | WF |
| **R-09** | 组织 P1 | “冒烟测试”误触发凌晨核弹告警，或机器人退单/催办引起研发心理反噬 | 核弹双层判定含整机负样本排除 + 上线前 1 周 `DRY_RUN_NUCLEAR` 观察 + 严禁大群机器人催办 | AI / WF |
| **R-10** | 演进 P2 | Phase 3 跨栈依赖图谱与历史故障库冷启动难、长期不维护导致腐烂失真 | 首版仅录入 8–12 个一级模块轻量冷启动 + 结案被动提炼故障条目 + 未登记接口路径周报哨兵提醒 | WF |

---

## 10. Sprint 1 Day 1 立即启动清单

经 Tech Lead 确认后，团队按以下顺序零阻塞启动 Phase 1 开发：

1. **QA (`P1-01`)**：落地 `scripts/security_guard.py`、`.githooks/` 与 `.github/workflows/ci.yml`，为后续代码合入建立自动化门禁。
2. **ARCH (`P1-02` → `P1-04` → `P1-05`)**：落地 `.env.example`、`errors.py`、`config.py` 与剪贴板/`urllib` 客户端底座。
3. **AI (`P1-03` → `P1-06` / `P1-07`)**：并行撰写 `prompts/system_prompt.md`、`translation_map.md`、`style_samples.example.md` 及 SSOT/脱敏引擎。
4. **WF (`P1-10` 前置准备)**：准备 `workflows/macos/run_mouthpiece.sh` 与 `setup_macos.py --doctor` 骨架，待 `P1-09` 就绪后立即完成端到端快捷键联调。
