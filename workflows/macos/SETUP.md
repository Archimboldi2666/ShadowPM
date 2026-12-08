# Shadow PM macOS 10 分钟零求人上手手册

> 全程无需 IT 审批、无需 sudo、无需安装第三方 Python 包；微信侧坚持「复制 + 快捷键 + 人工粘贴」绝对零封号。

## 1. 基础配置（3 分钟）

1. **避免受限目录**：建议将仓库放在 `~/ShadowPM` 或 `~/mygit/ShadowPM`（不要放 `~/Desktop`、`~/Documents` 或 iCloud 目录下，以免后续定时任务触发 macOS TCC 权限拦截）。
2. **创建 `.env`**：
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
   填写 `LLM_BASE_URL`、`LLM_API_KEY`、`LLM_MODEL`。若日常终端开了代理（`HTTP_PROXY` / `HTTPS_PROXY`），程序默认自动尊重；如果在快捷指令里抓不到终端代理，可在 `.env` 中取消注释填入本地 HTTP 代理端口（注意：Python 标准库 `urllib` 不支持纯 `socks5://`，请使用代理客户端的 HTTP 端口）。
3. **配置前置脱敏映射表（默认开启，Fail-Closed）**：
   - 复制 `kb/public/redaction_map.example.json` 为 `kb/private/redaction_map.json`（已被 `.gitignore` 忽略），填写真实客户名与项目代号；若暂不启用脱敏，可在 `.env` 中显式设置 `ENABLE_REDACTION=false`。
4. **（可选）放入私有真相源与个人语料**（均已被 `.gitignore` 忽略）：
   - 在 `kb/private/` 放入 `01-sow.md`、`02-status.md`、`03-risks.md`（按文件名顺序挂载，总上限 8,000 字符）；
   - 复制 `prompts/style_samples.example.md` 为 `prompts/style_samples.md` 并贴入你自己的 5–15 条真实回复。

## 2. 冒烟体检（1 分钟）

```bash
python3 scripts/mouthpiece.py --check
```

退出码为 `0` 且终端输出「LLM 配置、提示词、知识库与脱敏检查通过」即表示本地配置、代理路由、提示词/知识库、脱敏映射表与 macOS 命令行工具均已就绪（`--check` 不发网络请求、不发真实弹窗，首次实跑快捷键时在系统提示中允许通知即可）。

## 3. 绑定 macOS 全局快捷键（3 分钟）

1. 打开 macOS **「快捷指令 (Shortcuts)」** App → 菜单栏「快捷指令」→「设置」→「高级」→ 勾选 **「允许运行脚本」**。
2. 点击 `+` 新建快捷指令，命名 `ShadowPM 嘴替`：
   - 右侧「详细信息 (i)」勾选 **「用作快速操作」** 与 **「服务菜单」**；
   - 点击 **「添加键盘快捷键」**，设为 `Option + R`（若在微信输入框偶发打出 `®` 符号，改绑 **`Control + Option + R` (`⌃⌥R`)**）。
3. 左侧搜索并拖入 **「运行 Shell 脚本」**，Shell 选 `/bin/zsh`，填入以下 3 行（替换为你本机真实仓库路径）：
   ```bash
   export LANG=en_US.UTF-8 LC_ALL=en_US.UTF-8 PYTHONUTF8=1
   cd /path/to/ShadowPM
   /usr/bin/env python3 scripts/mouthpiece.py
   ```
4. 打开「系统设置 → 通知 → 脚本编辑器（Script Editor）」，允许通知并建议设为 **「提醒」** 样式，避免 `YELLOW` / `RED` 预警被横幅一闪而过。

## 4. 日常使用与本地验收

- **日常使用**：微信 / 飞书框选消息 `Cmd+C` → 按 `Option+R`（或 `⌃⌥R`）→ 3 秒内收到绿/黄/红灯桌面弹窗 → 确认无误后 `Cmd+V` 发送。
  - 若触发 **`RED` 红灯熔断**：剪贴板首行会强制写入 `【红灯高危-请人工审阅后再删掉本行】`，人工核实改写后再删除首行发送。
  - 若断网 / 密钥错误 / 剪贴板为空：弹出带告警音的错误通知，**绝不覆盖原剪贴板内容**。
- **命令行干跑测试**（不修改剪贴板、不弹窗）：
  ```bash
  echo "对了，顺手把夜间红外追踪加上吧，这周一起测了" | python3 scripts/mouthpiece.py --stdin --dry-run
  ```
- **运行 15 条验收基准与 P90 测速**：
  ```bash
  python3 -m unittest discover -s tests -p "test_*.py" -v
  python3 tests/eval_v1.py --mode live
  ```

## 5. Phase 2：零打扰被动汇总、飞书单人群推送与下班熔断（V1.5）

1. **配置飞书单人群 Webhook（推荐）或离线 Markdown 兜底**：
   - 在飞书建一个**只有你自己的单人群** → 群设置 → 群机器人 → 添加自定义机器人 → 开启「签名校验」→ 将 `Webhook 地址` 与 `密钥` 写入 `.env` 的 `FEISHU_WEBHOOK_URL` 和 `FEISHU_WEBHOOK_SECRET`。
   - 若公司限制自定义机器人，**留空 `FEISHU_WEBHOOK_URL`**（或运行时加 `--local`），脚本会自动将三视角摘要写入 `logs/digests/YYYY-MM-DD-<slot>.md` 并触发 macOS 桌面提醒。
   - **架构红线**：`digest_push.py` 仅向个人单人群或本地文件推送，**绝不配置或调用任何大群公开催办 Webhook**。
2. **可选维护 `kb/private/actions.md`**（记录未闭环行动项与截止日期，超期项自动生成温和私聊提醒草稿附在内部视角尾部，供宿主按需私发）。
3. **验证与手动试跑**：
   ```bash
   python3 scripts/digest_push.py --check
   python3 scripts/digest_push.py --slot morning --dry-run
   python3 scripts/digest_push.py --slot evening --local
   ```
4. **配置 `crontab` 定时推送**（先执行 `mkdir -p logs` 确保日志目录存在，再 `crontab -e` 加入以下 3 行，替换仓库路径）：
   ```cron
   LANG=en_US.UTF-8
   52 8 * * 1-5 cd /path/to/ShadowPM && mkdir -p logs && /usr/bin/env python3 scripts/digest_push.py --slot morning >> logs/cron.log 2>&1
   45 17 * * 1-5 cd /path/to/ShadowPM && mkdir -p logs && /usr/bin/env python3 scripts/digest_push.py --slot evening >> logs/cron.log 2>&1
   ```
5. **下班物理熔断（默认 `21:00–08:30`）**：
   - 非核弹级事件自动静默追加到 `logs/morning_inbox.md`，不打扰睡眠；次晨 `08:52` 早报成功送达后自动带出并清空。
   - 仅当命中三条核弹白名单（商业违约/超 `AUTH_COST_LIMIT_RMB` 成本越界、产线停线/样机起火冒烟/独供断产、核心骨干停项罢工；已排除「冒烟测试 / smoke test」负样本）时立即穿透推送。

## 6. Phase 3：跨栈 Bug 定界与变更冲击波雷达（V2.0）

1. **跨栈 Bug 退回门禁与预归因（零新增配置，直接复用 Phase 1 快捷键）**：
   - 将 [kb/public/icd_template.md](../../kb/public/icd_template.md) 复制为 `kb/private/04-icd.md` 并填入真实接口与故障特征；
   - 遇到模糊客诉直接 `Cmd+C → Option+R` 自动生成温和退回补充模板；遇到带日志报错自动输出跨栈置信度区间与 10 分钟三方直连议程卡。
2. **变更冲击波雷达（ECN / 代码 PR / 算法基线）**：
   - 复制 [kb/public/module_deps.example.md](../../kb/public/module_deps.example.md) 为 `kb/private/module_deps.md`；
   - 接入代码 PR Diff、算法基线变更或 `kb/private/changes/` 下的 ECN 文档，自动输出 **≤ 150 字《变更影响确认卡》** 并收敛至 2–4 位需确认接口人：
   ```bash
   python3 scripts/change_radar.py --check
   gh pr diff 42 | python3 scripts/change_radar.py --stdin --dry-run
   python3 scripts/change_radar.py kb/private/changes/ecn-01.md
   ```

## 7. 可选扩展：飞书自建应用双向对话机器人（WebSocket 长连接）

> 若希望直接在**飞书个人单人群**或**机器人单聊**里发消息并秒收彩色风控卡片回复（无需公网 IP、无需域名、0 第三方 pip 依赖），可启用 `scripts/feishu_bot.py`。

1. **飞书开放平台基础权限与本机凭据准备（第 1 步）**：
   - 在你的自建应用中开启「机器人」能力；
   - 「权限管理」开通 `im:message:send_as_bot`，以及接收消息权限（`im:message.p2p_msg:readonly`、`im:message.group_at_msg:readonly` 或 `im:message.group_msg`）；
   - 在本机 `.env` 填入 `FEISHU_APP_ID` 与 `FEISHU_APP_SECRET`（权限 `chmod 600 .env`）。
2. **先建立长连接，再在飞书后台保存订阅并完成配对（第 2 步，顺序不可颠倒）**：
   - 先在本机启动发现模式（保持终端运行，使飞书后台能检测到已建立的长连接，避免保存订阅时报「应用未建立长连接」）：
     ```bash
     python3 scripts/feishu_bot.py --discover
     ```
   - 保持 `--discover` 运行的同时，回到飞书开放平台「事件与回调 → 事件配置」，订阅方式选择 **「使用长连接接收事件」**，保存后添加事件 **`im.message.receive_v1`**，发布应用版本，并将机器人拉入你的**飞书单人群**（注意：仅保留你本人 + 机器人，勿拉他人入群）。
   - 给机器人发一条测试消息完成配对（单聊直接发「测试」；若群聊仅开通 `im:message.group_at_msg:readonly`，请在单人群里 **`@机器人 测试`**）；终端会打印你的 `open_id` 与 `chat_id`，随后按 `Ctrl+C` 停止 `--discover`。
   - 将打印出的 ID 填入 `.env` 的 `FEISHU_ALLOWED_OPEN_IDS`（必填）与 `FEISHU_ALLOWED_CHAT_IDS`（群聊白名单；机器人回复群聊前会自动核对发信人及受众，敏感内容不会泄漏给第三方）。
3. **体检与运行**：
   ```bash
   python3 scripts/feishu_bot.py --check
   python3 scripts/feishu_bot.py
   ```
   - 直接发消息（支持文字、富文本 `post`、多选群聊**合并转发 `merge_forward`**，且消息内直接附带的飞书 `docx`/`wiki`/`base`/`sheets`/`board` 链接会自动实时读取前 2 个作为当次结构化参考上下文）→ 嘴替模式（返回 🟢/🟡/🔴 彩色卡片，RED 固定红锁，同时写入 10 分钟短时记忆供连续追问改稿）。
   - `/pin <飞书链接> [别名]`、`/pins`、`/unpin <别名或编号>`、`/refresh`（`/刷新`）→ 动态挂载最多 5 个飞书实时数据源（支持文档表格/复选框/嵌入多维表格/独立多维表格/电子表格/画板），只存链接引用至 `kb/private/pinned_refs.json`，5 分钟内存缓存按需实时拉取（需在 `.env` 配置本机 `FEISHU_API_SKILL_DIR=~/.codex/skills/feishu-api` 且单宿主绑定，未配置时优雅降级为纯标准库只读）。
     使用 Clash 或 macOS 系统代理且有意让飞书直连时，将 `NO_PROXY` 和 `no_proxy` 都设为 `localhost,127.0.0.1,feishu.cn,.feishu.cn`，保留已有的绕过项。若飞书必须走代理，需使用支持该代理的技能传输层，或清空 `FEISHU_API_SKILL_DIR` 使用内置 REST 客户端。
   - `/clear` 或 `/清空` → 清空当前短时上下文记忆（切换项目防串台）
   - `/digest [文本]` 或 `/摘要 [文本]` → 三视角汇总卡（不带文本时若刚转发过聊天记录则自动汇总该段对话，否则扫描本地 `kb/private/`）
   - `/radar [变更内容]` 或 `/变更 [变更内容]` → ≤150 字变更影响确认卡（不带文本时自动承接最近短时上下文）
   - `/sync <飞书链接> [文件名.md]` 或 `/同步` → 只读拉取云文档/多维表格/电子表格结构化内容，写入 `kb/private/synced/` 供离线快照或 Phase 1 微信快捷键使用（作为外部不可信参考层挂载；配置 `FEISHU_USER_TOKEN_FILE` 或 `FEISHU_API_SKILL_DIR` 时，`FEISHU_ALLOWED_OPEN_IDS` 须仅有一位宿主）。
   - `/kb` 或 `/知识库` → 查看本地资料、已 `/pin` 实时源与同步资料的挂载状态和字符预算。
   - `/help` 或 `/帮助` → 指令速查卡
4. **macOS `launchd` 后台常驻（可选，合盖唤醒自动重连）**：
   ```bash
   mkdir -p logs ~/Library/LaunchAgents
   sed "s|/path/to/ShadowPM|$PWD|g" workflows/macos/com.shadowpm.feishu-bot.plist.example > ~/Library/LaunchAgents/com.shadowpm.feishu-bot.plist
   launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/com.shadowpm.feishu-bot.plist
   # 查看日志：tail -f logs/feishu_bot.err.log
   # 停止卸载：launchctl bootout "gui/$(id -u)/com.shadowpm.feishu-bot"
   ```
