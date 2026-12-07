# Shadow PM 研发规划与工程实施方案（2.0 人天极致极简版）

| 文档属性 | 内容 |
| :--- | :--- |
| **文档版本** | v3.0（Ultimate Lean Baseline：从 v2.0 4.5 人天再砍 **55.6%** → **2.0 人天 / 16 小时**，较 v1.0 50.0 人天压缩 **25x / -96%**） |
| **制定角色** | Tech Lead |
| **基线依据** | [AGENTS.md](../AGENTS.md) · [docs/01-prd.md](./01-prd.md) |
| **代码体量上限** | **仅 3 个脚本 ≤ 410 行纯 Python 3.9+ 标准库**（严格 1:1 对齐 `AGENTS.md §2`，零多余抽象） |
| **绝不妥协红线** | 零 pip 依赖 · 微信绝对零外挂 · Public 仓库零泄密 · 5 字段 JSON 契约 · `RED` 100% 物理锁且 0 具体交期承诺 · 15 条验收全部达标 |

---

## 1. 如何再砍掉 50%+？（把所有功能压回同一个本质管道）

v2.0（4.5 人天 / ~900 行）虽然已经去掉了中台重基建，但仍残留着 **“按功能写独立系统”** 的思维惯性（独立 `common.py`、独立 `queue.jsonl` 折叠队列、独立 `triage` 模块、手写 JSON 图谱 BFS、独立 `pre-commit` 脚本、4 个测试文件）。

回归物理本质：**Shadow PM 三个阶段的全部能力，本质上都是同一条管道**——`[读本地文本] → [双通道脱敏] → [拼 Prompt + KB 调 LLM] → [确定性安全校验] → [还原输出]`。砍掉最后一层非必要自研轮子，总工时压至 **2.0 人天（16 小时）**：

| 版本演进 | 总工时 | 生产脚本数 & 代码行 | 较上一版缩减 | 较 v1.0 缩减 |
| :--- | :---: | :--- | :---: | :---: |
| v1.0（传统 5 人重型架构） | 50.0 人天 | 22+ 文件 / ~5,000+ 行 | — | — |
| v2.0（10x 瘦身版） | 4.5 人天 | 4 脚本 + 6 Prompt / ~900 行 | **-91.0% (11.1x)** | -91.0% |
| **v3.0（极致极简版）** | **2.0 人天（16h）** | **3 脚本 + 3 Prompt / ≤410 行** | **-55.6% (2.25x)** | **-96.0% (25.0x)** |

### 1.1 第二轮再砍 55% 的 6 把精准手术刀

| 砍掉的残留成本（省下 2.5 人天） | 极致替代方案（接近 0 边际成本） | 守住的 PRD / AGENTS 红线 |
| :--- | :--- | :--- |
| **删掉 `scripts/common.py`** | `mouthpiece.py`（≤220 行）本身既是入口又导出 5 个纯函数；`digest_push.py` 与 `change_radar.py` 直接 `from mouthpiece import ...` | 严格 1:1 匹配 `AGENTS.md §2` 三脚本目录，零额外文件 |
| **删掉 `triage` 代码与独立 `triage_prompt.md`** | Bug 无日志退回门禁 + 预归因区间 + 10 分钟三方议程卡直接写进 `prompts/system_prompt.md` + `kb/public/icd_template.md`（**0 行新 Python 代码**） | 残缺 Bug 100% 礼貌退回，带日志自动给置信度区间与 10 分钟议程卡 |
| **删掉 `state/queue.jsonl` 折叠状态机 & `fcntl` / CAS / `afplay` / 自研代理探测器** | ① 仅在拿到合法草稿后最后一步才调用 `pbcopy`（失败天然 0 覆写）；<br>② Python `urllib.request` 原生自动读 `HTTP(S)_PROXY` 与 macOS 系统代理（只需 5 行 `socks5` 友好报错）；<br>③ 下班熔断（`21:00–08:30`）：非核弹摘要直接追加 `logs/morning_inbox.md`，次晨 `08:52` 早报一键带出并清空，命中核弹立即穿透飞书（**10 行代码消灭整套队列状态机**） | 失败绝不毁剪贴板、`RED`/`ERROR` `osascript` 自带系统告警音、下班 100% 静音且核弹 100% 穿透 |
| **删掉 JSON 依赖图谱解析 & 手写 BFS 算法** | 整机核心模块仅 8–12 个，直接维护 1 份 15 行 Markdown 表 `kb/private/module_deps.md`，交给 LLM 算下游模块与 2–4 位 Owner；Python 只留 5 行 `len(card) <= 150` 硬门禁（超长自动压缩重试 1 次） | 爆炸半径准确锁定 2–4 人，确认卡 100% `<= 150` 字 |
| **删掉 3 份零散 Prompt 文件** | `digest_push.py`（三视角+核弹判定）与 `change_radar.py`（确认卡）的 15 行短提示词直接内嵌各自文件顶部常量，只保留 `AGENTS.md` 约定的 3 份 `prompts/*.md` | 零模板拼接 Bug，单文件可读懂全逻辑 |
| **删掉自研 `.githooks/` 脚本 + 4 个拆散测试文件** | 安全防泄漏 = 已就位强 `.gitignore` + GitHub 原生免费 Secret Scanning + 合规断言内嵌测试；测试合并为 **1 个 `tests/test_all.py`** + **1 个 `tests/eval_v1.py`** | 100% 覆盖故障注入、代理、脱敏往返、RED 锁、零外挂、零依赖、下班核弹与 150 字门禁 |

---

## 2. 极致极简目录结构（与 AGENTS.md §2 严丝合缝）

```text
ShadowPM/
├── AGENTS.md                           # [既有] 全局架构契约与红线
├── README.md                           # [既有] 主页与 5 分钟上手说明
├── .gitignore                          # [既有] Public 仓库强防泄漏基线
├── .env.example                        # 10 行环境变量模板
├── .github/workflows/ci.yml            # 10 行 CI：跑 python3 -m unittest tests/test_all.py
├── docs/
│   ├── 01-prd.md                       # [既有] PRD v1.0
│   └── 02-dev-plan.md                  # [本文档] 2.0 人天极致极简研发规划
├── kb/
│   ├── public/
│   │   ├── redaction_map.example.json  # 脱敏映射表模板
│   │   ├── icd_template.md             # [Phase 3] 通用 ICD 与故障库模板
│   │   └── module_deps.example.md      # [Phase 3] 15 行模块依赖关系表模板
│   └── private/                        # [Git 忽略] 01-sow.md / 02-status.md / actions.md / redaction_map.json
├── prompts/
│   ├── system_prompt.md                # 主控提示词（语义防火墙 + 5 字段契约 + 黑名单 + Bug 门禁/预归因）
│   ├── translation_map.md              # 外交辞令编译表
│   └── style_samples.example.md        # 公开语料模板（本地 style_samples.md 存在即覆盖）
├── scripts/                            # 全部生产代码合计 ≤ 410 行纯 Python 3 标准库
│   ├── mouthpiece.py                   # ≤220 行：Phase 1 一键嘴替 + 导出公共原语（Phase 3 零代码复用定界）
│   ├── digest_push.py                  # ≤110 行：Phase 2 三视角汇总 + 飞书 + 下班熔断（含 Phase 3 温和私聊 SLA）
│   └── change_radar.py                 # ≤80 行：Phase 3 变更输入 + Markdown 依赖表 + ≤150 字确认卡
├── workflows/
│   └── macos/
│       └── SETUP.md                    # 1 页纸：Shortcuts 3 行脚本 (Option+R / ⌃⌥R) + 3 行 crontab
└── tests/
    ├── fixtures/
    │   ├── benchmark_15.json           # 15 条脱敏验收样本（5 GREEN / 5 YELLOW / 5 RED）
    │   └── sample_kb/                  # 虚构“华岳工业 / 苍穹-M1”知识库与脱敏测试表
    ├── test_all.py                     # 统一离线单测（覆盖 Phase 1–3 全部契约、安全、代理、合规不变量）
    └── eval_v1.py                      # 60 行：15 条实测打分 + 去 AI 味黑名单检测 + P90 ≤ 4s 测速
```

---

## 3. 三脚本职责与代码预算（总计 ≤ 410 行）

1. **`scripts/mouthpiece.py`（≤ 220 行，核心引擎 + 复用底座）**：
   - `load_env()`（15 行）：解析 `.env` 不覆盖已有 `os.environ`，`ALL_PROXY=socks5*` 时友好报错指引。
   - `load_kb()`（15 行）：按文件名升序读 `kb/private/*.md` 截断 8,000 字（`01-sow.md` 优先）。
   - `Redactor`（35 行）：加载 `kb/private/redaction_map.json`（开启损坏即 **Fail-Closed 中止**），按词长降序单遍正则 + 密钥/IP/手机正则，**同一实例同时脱敏 KB + 语料 + 原文**；JSON 解析后再按字段还原 `reversible=true` 项并检查残留占位符穿帮。
   - `call_llm()` & `parse_json()`（50 行）：原生代理 `urllib.request`（`timeout=10s`，瞬态 5xx/429 重试 1 次）；剥离 `<think>` 与围栏提取 `{...}`；坏 JSON / 空草稿抛错保剪贴板；非法 `risk_level` 升 `RED`。
   - `enforce_guardrails()`（45 行）：法务/物理/停项红线词单向升 `RED`；`RED` 幂等置顶 `【红灯高危-请人工审阅后再删掉本行】\n` + 交期/兜底承诺正则拦截（安全缓兵模板置顶，原稿放 `---` 下方）；去 AI 味黑名单与对外内部黑话复核。
   - CLI 主流程（60 行）：UTF-8 `pbpaste` → 流水线 → 仅成功时 `pbcopy` → 参数化 `osascript`（`RED` 用 `Sosumi`，错误用 `Basso`）；支持 `--stdin` / `--dry-run` / `--check`。
2. **`scripts/digest_push.py`（≤ 110 行，复用 `mouthpiece`）**：
   - 扫描 `kb/private/` 近 24h 变更 + `logs/morning_inbox.md`（昨夜暂存）+ `actions.md`（超期项生成温和私聊草稿，**架构级零大群 Webhook**）。
   - 调 `mouthpiece.call_llm` 编译老板（强制 ≤5 行）/ 客户（外交编译 0 黑话）/ 内部三视角；`send_feishu()` 支持官方 HMAC-SHA256 秒级加签（`key = f"{ts}\n{secret}"`, `msg = b""`）与退避重试。
   - `should_interrupt()`（15 行）：`21:00–08:30` 默认写入 `logs/morning_inbox.md` 静音等待次晨 `08:52` 带出；仅三条核弹白名单（内置“冒烟测试/smoke test”负样本排除）允许穿透告警。
3. **`scripts/change_radar.py`（≤ 80 行，复用 `mouthpiece` + `digest_push`）**：
   - 读 `stdin` 或 `kb/private/changes/` 新增变更（ECN / `gh pr diff` / 算法基线 Diff）+ `kb/private/module_deps.md` 依赖表 → 调 LLM 生成《变更影响确认卡》→ 强校验 `len(card) <= 150`（超长自动压缩重试 1 次）→ 经 `digest_push` 推送至个人飞书单人群（含 2–4 位需确认人名单，受下班熔断保护）。

---

## 4. 2.0 人天（16 小时）WBS 极简排期

> **交付节奏**：**1 人 + Coding Agent**；每小时产出直接落代码跑单测，**最快 1 天内用上 V1.0 MVP，2 天走完三阶段全部闭环**。

| 阶段 | 任务 ID | 任务名称与交付物 | 前置 | 精确工时 | 验收标准 |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **Phase 1**<br>V1.0 MVP<br>**0.8 d (6.5h)** | **`S1-1`** | **Prompt 与脱敏模板**：`.env.example`、`prompts/system_prompt.md`（含 5 字段契约、角色路由、黑名单、Bug 无日志门禁）、`translation_map.md`、`style_samples.example.md`、`kb/public/redaction_map.example.json` | 无 | **1.5 h** | 覆盖 4 角色语态、≥15 条外交辞令、完整去 AI 味黑名单与 XML 防注入隔离 |
| | **`S1-2`** | **`scripts/mouthpiece.py`（≤220 行）**：实现全部核心原语与剪贴板快捷键主链路（`--stdin`/`--dry-run`/`--check`） | `S1-1` | **2.5 h** | 0 pip 依赖；代理/双通道脱敏/脏 JSON/RED 锁与交期拦截/错误零污染剪贴板全跑通 |
| | **`S1-3`** | **1 页安装手册 + 离线测试 + 15 条验收**：`workflows/macos/SETUP.md`、`tests/fixtures/benchmark_15.json`、`tests/test_all.py`、`tests/eval_v1.py` + 10 条宿主盲测 | `S1-2` | **2.5 h** | `unittest` 全绿；15 条实测 `RED` 100%（0 交期承诺）、黑名单 0、盲测 ≥80%、开启代理 **P90 ≤ 4s**、请求体 0 真名残留 → **`v1.0.0`** |
| **Phase 2**<br>V1.5 汇总熔断<br>**0.6 d (4.5h)** | **`S2-1`** | **`scripts/digest_push.py`（≤110 行）**：三视角编译 + `actions.md` 温和私聊提醒 + 飞书单人群 HMAC Webhook + `21:00–08:30` 下班熔断（`morning_inbox.md` 暂存 + 三条核弹穿透） | `S1-3` | **3.0 h** | 无变更 0 编造；老板 ≤5 行、客户 0 黑话；“冒烟测试” 0 误叫醒；核弹 100% 穿透 |
| | **`S2-2`** | **3 行 `crontab` + 补充 Phase 2 单测**：更新 `SETUP.md` 定时配置，在 `tests/test_all.py` 增加三视角与 20 条下班核弹回放用例 | `S2-1` | **1.5 h** | 实机准点推送飞书卡片；下班拦截 100%、核弹穿透 100%、误叫醒 ≤5% → **`v1.5.0`** |
| **Phase 3**<br>V2.0 跨栈雷达<br>**0.6 d (5.0h)** | **`S3-1`** | **Bug 预归因模板扩展（0 行新代码）**：`kb/public/icd_template.md` + 完善 `system_prompt.md` 预归因置信度区间与 10 分钟三方直连议程卡规范 | `S2-2` | **1.5 h** | `mouthpiece.py` 实测残缺客诉 100% 退回，带日志样本输出置信度区间 + 10 分钟议程卡 |
| | **`S3-2`** | **`scripts/change_radar.py`（≤80 行）**：`kb/public/module_deps.example.md` + 读 `stdin`/`changes/` + ≤150 字确认卡硬门禁 + 复用 `digest_push` 推送 | `S2-2` | **2.0 h** | ECN / `gh pr diff` / 算法基线统一接入，确认卡 100% `<= 150` 字且定位 2–4 人 |
| | **`S3-3`** | **补充 Phase 3 单测与 CI**：在 `tests/test_all.py` 补全门禁/预归因/零大群催办/150 字校验/BOM 脱敏测试 + `.github/workflows/ci.yml` | `S3-1`, `S3-2` | **1.5 h** | 全仓单测与安全合规检查 CI 全绿 → **`v2.0.0`** |

---

## 5. 不可妥协的出口门禁与物理下限说明

- **全部 4 条安全与质量底线原封不动保留**：
  1. **零外挂 & 零泄密**：`test_all.py` 每次提交自动扫描 `scripts/` 零第三方 pip 依赖、零微信外挂库/模拟键鼠调用、`.gitignore` 敏感路径防回退；配合 GitHub 原生 Secret Scanning 零代码防密钥外泄。
  2. **V1.0 验收门禁**：15 条样本 `RED` **100%**（物理锁 100% / 0 具体交期承诺）、`YELLOW` 召回 **≥90%**、黑名单 **0 命中**、宿主盲测 **≥80%**、代理环境 **P90 ≤ 4.0s**、出站请求体 **0 真名残留**。
  3. **V1.5 验收门禁**：老板版 **≤5 行**、客户版 **0 内部黑话**、下班免打扰拦截 **100%**、三条核弹穿透 **100%** 且负样本误叫醒 **≤5%**。
  4. **V2.0 验收门禁**：残缺 Bug 门禁退回 **100%**、SLA 看门狗 **0 公开大群催办路径**、变更确认卡 **100% ≤ 150 字**且定向收敛至 2–4 人。
- **工程物理下限提示**：**2.0 人天（16 小时 / ≤410 行代码）已到达“完整交付 Phase 1–3 且不损任何红线”的最小下限**。若追求当天极限见效，建议优先落地 **Phase 1（0.8 人天 / 6.5 小时）**，当天即可投入日常微信/飞书实战，再按实际体感决定 Phase 2/3 启动节奏。
