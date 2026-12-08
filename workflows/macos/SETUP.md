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
