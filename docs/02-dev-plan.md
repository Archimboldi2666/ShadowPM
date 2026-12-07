# Shadow PM 研发规划与工程实施方案（10x 极简实战版）

| 文档属性 | 内容 |
| :--- | :--- |
| **文档版本** | v2.0（10x Lean Baseline，由 v1.0 50.0 人天压缩至 **4.5 人天**，工时缩减 **91% / 11.1x**） |
| **制定角色** | Tech Lead |
| **基线依据** | [AGENTS.md](../AGENTS.md) · [docs/01-prd.md](./01-prd.md) |
| **交付模式** | **1 名宿主/工程师 + AI Coding Agent 规格驱动并行交付**（替代传统 5 人协作） |
| **绝不妥协红线** | Python 3.9+ 纯标准库零 pip 依赖 · 微信绝对零外挂 · Public 仓库零泄密 · 5 字段 JSON 契约 · `RED` 级 100% 物理锁且 0 具体交期承诺 · V1.0 15 条验收全部达标 |

---

## 1. 为什么能砍掉 10 倍工时？（第一性原理瘦身账本）

v1.0 方案（50.0 人天）犯了典型的**“用企业级中台架构去写个人效率外骨骼”**的过度设计错误：拆了 16 个 `scripts/lib/` 子模块、自研 SQLite WAL 队列、自研 5 层 AST 扫描器、自研多平台 Git/IMAP 轮询器、自研 4 级蓄水池排版器，违背了 [AGENTS.md](../AGENTS.md) §1「零求人优先、轻量化、情绪防弹衣优先于重资产基建」的初衷。

通过 **“架构暴力做减法（砍 75% 伪基建）× AI-Native 研发范式（再提速 3x）”** 两个乘法杠杆，将总开发工时从 **50.0 人天压缩至 4.5 人天（11.1x）**，同时 **100% 守住 PRD 所有核心功能与安全红线**：

| 维度 | v1.0 重型方案 | v2.0 10x 极简方案 | 工时变化 |
| :--- | :--- | :--- | :---: |
| **Phase 1（V1.0 MVP）** | 18.0 人天（16+ 模块文件） | **1.8 人天**（`common.py` + `mouthpiece.py`） | **10.0x ↓** |
| **Phase 2（V1.5 被动汇总）** | 11.5 人天（SQLite + 独立调度器 + 安装器） | **1.2 人天**（`digest_push.py` + `queue.jsonl` + `crontab`） | **9.6x ↓** |
| **Phase 3（V2.0 跨栈引擎）** | 15.0 人天（独立 `bug_triage.py` + 4 套外部采集器） | **1.5 人天**（`mouthpiece --mode triage` + 极简 `change_radar.py`） | **10.0x ↓** |
| **跨组联调与沟通开销** | 5.5 人天（5 人接口对齐/评审） | **0 人天**（1 人 + Coding Agent 端到端闭环） | **消除** |
| **总计** | **50.0 人天（~5,000+ 行 / 30+ 文件）** | **4.5 人天（~900 行 / 4 核心脚本 + 4 Prompt + 3 测试）** | **11.1x ↓** |

### 1.1 精准“砍什么 vs. 留什么”清单

| 被砍掉的过度设计（省下 ~45 人天） | 极简替代方案（成本低 10 倍） | 守住的红线（绝不打折） |
| :--- | :--- | :--- |
| 16 个碎片化 `scripts/lib/*.py` | 合并为 **1 个 `scripts/common.py`（~180 行）** + 3 个主脚本 | 100% Python 3 标准库零 pip 依赖、清晰纯函数可测 |
| 自研 4 级 Water-Filling SSOT 排序裁剪器 | 按文件名字典序（`01-sow.md` / `02-status.md` / `03-risks.md`）拼接并截断 8,000 字（15 行） | SOW 永远优先挂载、零超窗、无文件时安全降级 |
| 自研 `state_store.py`（SQLite WAL + Schema 迁移） | 单文件 `state/queue.jsonl` + `fcntl` 锁（30 行；个人每天仅几十条事件） | 10:00/17:00 折叠、`(date, slot)` 幂等防重、休眠宽限 |
| 自研 400 行 `setup_macos.py` + `launchd` 生成器 | `mouthpiece.py --check`（30 行自检）+ 3 行 `crontab` / 1 份 `.plist` 样例 + 1 页安装说明 | 10 分钟零 IT 审批开箱、检测代理/UTF-8/通知权限 |
| 独立 `bug_triage.py` + 5MB 日志解析引擎 | **复用 `mouthpiece.py --mode triage`** + `prompts/triage_prompt.md` + 25 行正则窗口切片与四要素门禁 | 无日志/无复现 100% 退回、预归因置信度区间 + 10 分钟三方议程卡 |
| 独立 SLA 看门狗系统 | **直接并入 `digest_push.py`**（读 `kb/private/actions.md` 超期项，附在个人飞书卡尾部） | 架构级绝无大群公开催办通道，只给 PM 推温和私聊草稿 |
| 自研 IMAP / GitHub / GitLab / Gitee 4 套采集器 | `change_radar.py` 统一吃 **stdin / `kb/private/changes/` 目录**（外部通过 `gh pr diff` 或管道喂入）+ 15 行 JSON 图谱 BFS | 准确算 2–4 人下游爆炸半径，严格 `<= 150` 字确认卡 |
| 自研 500 行 5 层 AST 扫描器 + 压测框架 | **40 行 `.githooks/pre-commit`** + 15 行 GitHub CI + `tests/test_core.py` + `tests/eval_v1.py` | 拦禁区路径/密钥/本地私密词典/微信外挂词；15 条验收与 P90 ≤ 4s 自动跑通 |

---

## 2. 极简仓库目录蓝图（100% 对齐 AGENTS.md §2）

全仓核心代码严格控制在 **~900 行纯 Python 3.9+ 标准库**，一眼看懂、一小时可读完、零维护包袱：

```text
ShadowPM/
├── AGENTS.md                           # [既有] 全局架构契约与红线
├── README.md                           # [既有] 仓库主页与 10 分钟上手入口
├── .gitignore                          # [既有] Public 仓库强隔离基线
├── .env.example                        # 极简环境变量模板（15 行）
├── .githooks/pre-commit                # 40 行零依赖防泄漏钩子（禁区路径/密钥/私密词典/微信禁词）
├── .github/workflows/ci.yml            # 15 行 CI：防泄漏检查 + unittest 全量回归
├── docs/
│   ├── 01-prd.md                       # [既有] PRD v1.0
│   └── 02-dev-plan.md                  # [本文档] 10x 极简研发规划
├── kb/
│   ├── public/
│   │   ├── redaction_map.example.json  # 前置脱敏映射表样例
│   │   ├── icd_template.md             # [Phase 3] 通用 ICD 与模块依赖图谱模板
│   │   └── module_deps.example.json    # [Phase 3] 极简有向依赖图谱 {"mod": ["downstream"]}
│   └── private/                        # [Git 忽略] 01-sow.md / 02-status.md / 03-risks.md / redaction_map.json
├── prompts/
│   ├── system_prompt.md                # [Phase 1] 主控规则（语义防火墙 + 角色路由 + 5 字段 JSON 契约）
│   ├── translation_map.md              # [Phase 1] 内部黑话 -> 外交辞令编译表
│   ├── style_samples.example.md        # [Phase 1] 公共脱敏语料样例（本地 style_samples.md 存在即覆盖）
│   ├── digest_prompt.md                # [Phase 2] 老板/客户/内部三视角汇总 + 三条核弹白名单判定
│   ├── triage_prompt.md                # [Phase 3] Bug 预归因区间 + 10 分钟三方直连议程卡
│   └── change_radar_prompt.md          # [Phase 3] ≤150 字《变更影响确认卡》
├── scripts/
│   ├── common.py                       # ~180 行共享底座：.env/代理urllib/KB读取/双通道脱敏/JSON解析/通知/飞书Webhook
│   ├── mouthpiece.py                   # ~160 行：Phase 1 剪贴板一键嘴替（Phase 3 扩展 --mode triage）
│   ├── digest_push.py                  # ~180 行：Phase 2 三视角汇总 + 10:00/17:00 折叠 + 下班熔断（Phase 3 内嵌温和 SLA）
│   └── change_radar.py                 # ~150 行：Phase 3 变更输入解析 + BFS 爆炸半径 + ≤150 字确认卡
├── workflows/
│   └── macos/
│       ├── SETUP.md                    # 1 页纸 10 分钟上手（Shortcuts 3 行脚本 + Option+R/⌃⌥R + crontab）
│       └── crontab.example             # 08:52 / 17:45 / 10:00 / 17:00 定时模板
└── tests/
    ├── fixtures/
    │   ├── benchmark_15.json           # 15 条脱敏验收样本（5 GREEN / 5 YELLOW / 5 RED）
    │   └── sample_kb/                  # 虚构“华岳工业 / 苍穹-M1”脱敏知识库与脱敏映射表
    ├── test_core.py                    # Phase 1 离线单测（Mock LLM/Proxy、故障不毁剪贴板、双通道脱敏、RED 锁不变量、零外挂审计）
    ├── eval_v1.py                      # Phase 1 实测验收器（15 条跑分 + 去 AI 味 Linter + P90 ≤ 4s 统计）
    ├── test_phase2.py                  # Phase 2 单测（三视角防泄密、空变更防幻觉、20 条下班熔断+核弹回放）
    └── test_phase3.py                  # Phase 3 单测（无日志门禁、预归因、零大群催办、≤150 字确认卡硬校验）
```

---

## 3. 核心架构契约（轻量但零妥协）

### 3.1 `scripts/common.py`（~180 行，7 个核心纯函数）
1. **`load_env()`**：20 行解析 `.env`，优先级 `os.environ > .env > macOS scutil --proxy`；不覆盖终端已有代理；检测 `ALL_PROXY=socks5*` 时若已有 `HTTP(S)_PROXY` 则安全剥离，否则明确报错指引。
2. **`load_kb(max_chars=8000)`**：按文件名升序扫描 `kb/private/*.md`（约定 `01-sow.md` 置顶）拼接并截断至 `max_chars`；空目录安全降级不编造。
3. **`Redactor`**：加载 `kb/private/redaction_map.json`（开启但损坏时 **Fail-Closed 直接中止**），按别名长度降序编译单遍正则 + 动态正则（API Key / IP / 手机号）；**同一实例统一脱敏 KB + 语料 + 原文**；`json.loads()` 后再按字段还原 `reversible=true` 项，并检测残留 `[UPPER_TAG]` 穿帮占位符。
4. **`call_llm(messages)`**：纯标准库 `urllib.request`（自动走代理 + `gzip` + `timeout=10s` + 瞬态 5xx/429 最多重试 1 次）。
5. **`parse_json(raw)`**：剥离 `<think>` 与 Markdown 围栏 → 提取最外层 `{...}` → `json.loads()` → 校验 5 字段契约（`sender_role`, `risk_level`, `tldr_facts`, `trap_alert`, `reply_draft`）。坏 JSON / 空草稿直接抛错保剪贴板；非法 `risk_level` 按 Fail-Safe 升 `RED`。
6. **`enforce_guardrails(result, raw_input)`**：
   - 原文命中法务违约/解约/更改合同/BOM 越界/产线停工/起火冒烟/骨干停项词 → 单向强制升 `RED`；
   - `RED` 幂等置顶 `【红灯高危-请人工审阅后再删掉本行】\n`；若命中具体交付日期或兜底承诺正则，自动置顶安全缓兵模板并将拦截原稿置于 `---` 下方；
   - 扫描去 AI 味黑名单与对外内部黑话词根（命中则标注 `trap_alert` 或按开关剥离孤立寒暄套话）。
7. **`notify_macos()` & `send_feishu()`**：参数化 `osascript`（`on run argv` 防注入）+ `RED/ERROR` 非阻塞 `afplay` 双保险告警音；飞书 Webhook 支持官方 HMAC-SHA256 秒级加签（`key = f"{ts}\n{secret}"`, `msg = b""`）与 3 次退避重试。

### 3.2 `scripts/mouthpiece.py` 剪贴板零损毁事务
```text
fcntl 非阻塞锁 → UTF-8 pbpaste + SHA-256 → 拼装静态前缀(吃满 Prefix Cache) + 双通道脱敏
→ urllib 调 LLM (P90 ≤ 4s) → parse_json + enforce_guardrails → 按字段还原
→ 二次 pbpaste SHA-256 比对一致后 pbcopy（冲突写 logs/last_draft.txt）→ 弹窗通知
```
- **铁律**：任何前置异常绝不调用 `pbcopy`，必弹 `Basso` 告警音通知具体原因。
- **CLI 模式**：默认剪贴板模式；`--stdin` / `--dry-run` 供测试与压测；`--check` 30 行自检环境/代理/API/通知；Phase 3 新增 `--mode triage` 复用全链路做 Bug 门禁与预归因。

### 3.3 `scripts/digest_push.py` 异步控制面（Phase 2 + Phase 3 SLA）
- **三视角编译**：扫描 `kb/private/` 近 24h 变更，输出老板版（强制 ≤5 行）、客户版（外交编译 0 黑话）、内部盯办版（Phase 3 附带 `actions.md` 超期项的**私聊温和提醒草稿**，代码级无大群 Webhook）。
- **轻量折叠与下班熔断**：`state/queue.jsonl` 记录待折叠事件与 `(biz_date, slot)` 幂等键（含 120 分钟休眠补发宽限）；`21:00–08:30` 默认静音落盘次晨 08:52 释放，仅命中**三条核弹白名单**（内置“冒烟测试/smoke test”负样本排除 + LLM ≥0.85 原文证据校验 + 宕机硬正则直通）才穿透告警。

### 3.4 `scripts/change_radar.py` 极简变更雷达（Phase 3）
- 统一消费 `stdin` 或 `kb/private/changes/` 新增变更描述（ECN Markdown / `gh pr diff` / 算法基线 JSON Diff）→ 读取 `kb/private/module_deps.json` 做 2 跳 BFS 锁定受影响 2–4 位 Owner → LLM 编译并强校验 `len(card) <= 150`（超长自动压缩重试 1 次）→ 推送 PM 个人飞书单人群审核转发。

---

## 4. 10x 极简 WBS 排期总表（总计 **4.5 人天**）

> **执行节奏**：**1 人 + Coding Agent**，按阶段闭环，每个阶段结束必须跑通自动化门禁测试再进入下一阶段。

### Phase 1（V1.0 MVP：高保真数字嘴替 & 语义防火墙）— **1.8 人天**

| 任务 ID | 任务名称与交付物 | 前置 | 工时 | 验收标准 |
| :--- | :--- | :--- | :---: | :--- |
| **`L1-01`** | **安全守卫与配置基线**：`.env.example`、40 行 `.githooks/pre-commit`（禁区路径/密钥/私密词典/微信禁词）、15 行 `.github/workflows/ci.yml` | 无 | **0.2 d** | 故意暂存 `.env` 或伪造 `sk-` 密钥 100% 被拦截；CI 绿色通过 |
| **`L1-02`** | **Prompt 与脱敏模板资产**：`prompts/system_prompt.md`、`translation_map.md`、`style_samples.example.md`、`kb/public/redaction_map.example.json` | 无 | **0.4 d** | 锁定 5 字段 JSON 契约、4 角色语态、≥15 条软硬算外交辞令、完整去 AI 味黑名单与 XML 防注入隔离 |
| **`L1-03`** | **核心运行时与一键嘴替**：`scripts/common.py`（~180 行）+ `scripts/mouthpiece.py`（~160 行，含 `--stdin/--dry-run/--check`） | `L1-01`, `L1-02` | **0.5 d** | 0 第三方 pip 依赖；代理/SOCKS5/UTF-8/双通道脱敏/CAS 剪贴板/RED 锁与交期拦截全部跑通 |
| **`L1-04`** | **macOS 快捷键 10 分钟上手**：`workflows/macos/SETUP.md`（Shortcuts 3 行脚本、`Option+R` / `⌃⌥R`、通知权限、代理排错） | `L1-03` | **0.2 d** | 零 IT 审批 10 分钟内实机跑通 `Cmd+C -> Hotkey -> Cmd+V` |
| **`L1-05`** | **离线测试套件 + 15 条 MVP 基准验收**：`tests/fixtures/benchmark_15.json`、`tests/test_core.py`、`tests/eval_v1.py` + 宿主 10 条盲测 | `L1-03`, `L1-04` | **0.5 d** | 全量 `unittest` 全绿；15 条实测 `RED` 100% 且 0 交期承诺、黑名单 0 命中、盲测 ≥80%、开启代理 **P90 ≤ 4s**、请求体 0 真名残留 → 签发 **`v1.0.0`** |

### Phase 2（V1.5：零打扰被动汇总 & 异步熔断）— **1.2 人天**

| 任务 ID | 任务名称与交付物 | 前置 | 工时 | 验收标准 |
| :--- | :--- | :--- | :---: | :--- |
| **`L2-01`** | **汇总与核弹判定 Prompt**：`prompts/digest_prompt.md`（老板/客户/内部三视角 + 三条核弹白名单规则） | `L1-05` | **0.2 d** | 老板版 ≤5 行约束、客户版零内部黑话、核弹证据子串输出契约明确 |
| **`L2-02`** | **定时汇总、飞书 Webhook 与下班熔断**：`scripts/digest_push.py`（~180 行，含 `state/queue.jsonl` 10:00/17:00 折叠、HMAC 加签、`21:00–08:30` 熔断与核弹穿透） | `L2-01` | **0.5 d** | 无变更零编造；休眠补发幂等；“冒烟测试”等负样本 0 误叫醒；核弹真样本 100% 穿透 |
| **`L2-03`** | **定时调度配置**：`workflows/macos/crontab.example`（`08:52`/`17:45`/`10:00`/`17:00`）与极简 `launchd` 模板 | `L2-02` | **0.2 d** | 实机触发准点送达 PM 个人飞书单人群卡片 |
| **`L2-04`** | **V1.5 离线回归与熔断回放验收**：`tests/test_phase2.py`（三视角泄密检查、空变更防幻觉、20 条下班熔断+核弹回放） | `L2-02` | **0.3 d** | 下班非核弹拦截 100%、核弹穿透 100%、误叫醒 ≤5% → 签发 **`v1.5.0`** |

### Phase 3（V2.0：跨栈 Bug 定界 & 变更冲击波雷达）— **1.5 人天**

| 任务 ID | 任务名称与交付物 | 前置 | 工时 | 验收标准 |
| :--- | :--- | :--- | :---: | :--- |
| **`L3-01`** | **Bug 无日志门禁与跨栈预归因**：扩展 `mouthpiece.py --mode triage` + `prompts/triage_prompt.md` + `kb/public/icd_template.md` | `L2-04` | **0.4 d** | 缺版本号/复现步骤/日志 100% 本地秒退；完整日志输出置信度区间 + 10 分钟三方直连议程卡 |
| **`L3-02`** | **温和私聊 SLA 看门狗**：在 `digest_push.py` 内嵌 `kb/private/actions.md` 超期扫描，仅向个人通道推温和私聊草稿 | `L2-02` | **0.2 d** | 代码级 0 公开大群催办通道；超期项产出温和私聊草稿与客观看板片段 |
| **`L3-03`** | **变更冲击波雷达**：`scripts/change_radar.py`（~150 行）+ `prompts/change_radar_prompt.md` + `kb/public/module_deps.example.json` | `L2-04` | **0.6 d** | 支持 ECN/PR Diff/算力基线统一输入；2 跳 BFS 锁定 2–4 人；确认卡 100% `<= 150` 字 |
| **`L3-04`** | **V2.0 跨栈验收与安全回归**：`tests/test_phase3.py`（10 条残缺门禁、历史故障回测、10 组变更雷达 150 字校验、BOM/日志脱敏测试） | `L3-01`~`L3-03` | **0.3 d** | 残缺退回 100%、零大群点名 100%、确认卡 ≤150 字 100% → 签发 **`v2.0.0`** |

---

## 5. 发布门禁（DoD）与不可妥协底线

尽管工时压缩了 **11.1 倍**，但以下 **4 条硬性出口门禁一分不减**：

1. **安全与零外挂零容忍**：`.gitignore` + `.githooks/pre-commit` + GitHub CI 全绿；严禁引入 `itchat`/`wxpy`/`pyautogui`/`pynput`/`System Events keystroke` 或后台剪贴板轮询；脱敏开启时抓包出站请求体（含 `kb/private/`）**0 真名残留**。
2. **V1.0 风控与拟真达标**：15 条脱敏样本 `RED` 拦截率 **100% (5/5)**、物理锁注入 **100%**、RED 具体交期承诺 **0 条**；`YELLOW` 召回 **≥ 90%**（0 条漏放 `GREEN`）；去 AI 味黑名单命中 **0 次**；宿主盲测 **≥ 80%**；开启终端代理下端到端 **P90 ≤ 4.0s**。
3. **V1.5 零打扰底线**：`digest_push.py` 老板版 ≤ 5 行、客户版 0 内部黑话；下班免打扰拦截 **100%**、三条核弹白名单穿透 **100%** 且负样本（如“冒烟测试”）误叫醒 **≤ 5%**。
4. **V2.0 组织心理学底线**：无日志残缺 Bug 门禁拦截 **100%**；SLA 看门狗 **0 公开大群催办能力**；《变更影响确认卡》**100% ≤ 150 字**且定向收敛至 2–4 人。

---

## 6. 立即开工（Day 1 即可用上 V1.0 MVP）

按本计划，**今天就可在 1.8 人天内把 Phase 1（`L1-01` ~ `L1-05`）一次性写完并跑通验收**：
1. 先落 `L1-01` + `L1-02`（安全钩子 + Prompt 资产）；
2. 紧接落 `L1-03`（`common.py` + `mouthpiece.py` 共 ~340 行纯标准库代码）；
3. 马上跑 `L1-05`（离线 Mock 单测 + 15 条验收评估）并配好 Shortcuts 投入日常实战。
