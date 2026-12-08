# Shadow PM Windows 10/11 十分钟零求人上手手册

> 全程无需管理员权限、无需 IT 审批、无需安装第三方 Python 包；微信侧坚持「`Ctrl+C` + 快捷键 + 人工 `Ctrl+V`」绝对零封号。
>
> 示例统一用仓库根 `C:\ShadowPM`、Windows PowerShell 5.1、`py -3`。Linux/macOS 侧见 [../macos/SETUP.md](../macos/SETUP.md)。

## 1. 基础配置（3 分钟）

1. **安装 Python 3.11 或以上**：到 python.org 下载 Windows installer（64-bit），安装第一屏**必须勾选 `Add python.exe to PATH`**。任务计划与 AutoHotkey 都靠 PATH 找 `pythonw.exe`，漏勾这一步后面全要手工兜底。
   装完**新开**一个 PowerShell 验证：
   ```powershell
   py -3 --version
   ```
2. **仓库位置**：建议 `C:\ShadowPM` 或 `D:\mygit\ShadowPM`，用纯 ASCII 路径。
   - 不要放 OneDrive / 坚果云等同步目录：登录前目录不可用，任务计划会在开机阶段扑空。
   - 含空格路径可用（脚本与任务参数都逐项加引号），含中文路径在 Python 3 下也能跑，但一旦出编码问题，排障成本会翻倍。
3. **（可选）虚拟环境**：本项目零第三方依赖，`venv` 不是必需项，只在想钉死解释器版本时建：
   ```powershell
   py -3 -m venv .venv
   ```
   之后把下文所有 `py -3` 换成 `.\.venv\Scripts\python.exe`。`Activate.ps1` 常被执行策略挡住，**不要为它去改全局策略**，直接写全路径即可。
4. **创建 `.env`**：
   ```powershell
   Copy-Item .env.example .env
   ```
   填 `LLM_BASE_URL`、`LLM_API_KEY`、`LLM_MODEL`。终端里已有 `HTTP_PROXY` / `HTTPS_PROXY` 时程序默认自动尊重；若常驻任务抓不到终端代理，见第 7 章。
5. **配置前置脱敏映射表**（默认开启，Fail-Closed）：复制 `kb\public\redaction_map.example.json` 为 `kb\private\redaction_map.json`（已被 `.gitignore` 忽略），填写真实客户名与项目代号；暂不启用可在 `.env` 里显式写 `ENABLE_REDACTION=false`。
6. **（可选）放入私有真相源与个人语料**（均已被 `.gitignore` 忽略）：在 `kb\private\` 放 `01-sow.md`、`02-status.md`、`03-risks.md`（按文件名顺序挂载，总上限 8,000 字符）；复制 `prompts\style_samples.example.md` 为 `prompts\style_samples.md` 并贴入你自己的 5–15 条真实回复。

## 2. 权限加固（2 分钟）

**先讲清一件事：Windows 上 `chmod 600` 无效。** NTFS 只认 ACL（访问控制列表）：Git Bash / WSL 里的 `chmod` 只能翻「只读」那一个属性位，既区分不了 600/644/755，也挡不住同机其他账户；Python 的 `os.chmod` 在 Windows 上同样只改只读位。真正的隔离要用 `icacls`。

PowerShell 里在仓库根执行（文件属主是你，**不需要管理员**）：

```powershell
# .env：切断从父目录继承来的 Everyone / Users 读取权限，只留你自己可读写
icacls ".env" /inheritance:r /grant:r "${env:USERNAME}:(R,W)"

# kb\private：整棵子树只留你自己（含以后新建的文件）
icacls "kb\private" /inheritance:r /grant:r "${env:USERNAME}:(OI)(CI)(F)" /T
```

参数含义：

- `/inheritance:r`：删除从上级目录继承的 ACE。不删的话，父目录给的 `Users` 读取权限依然生效，等于没改。
- `/grant:r`：用新权限**替换**同名账户的旧权限（不加 `:r` 是追加）。
- `(OI)(CI)(F)`：文件继承、目录继承、完全控制。
- `/T`：同时作用于现有子项。

验证：

```powershell
icacls ".env"
```

只剩你自己（以及可能残留的 `SYSTEM` / `Administrators`）就对了。管理员本来就能夺取所有权，别浪费时间去对抗它——真正的防线是 `.env` 永不进仓库。需要恢复继承时执行 `icacls ".env" /inheritance:e`。

`prompts\style_samples.md` 同样是私密语料，建议照第一条单独收紧。

## 3. 冒烟体检（1 分钟）

```powershell
py -3 scripts\mouthpiece.py --check
py -3 scripts\feishu_bot.py --check
py -3 scripts\digest_push.py --check
```

- `mouthpiece.py --check`：退出码 `0` 且打印「LLM 配置、提示词、知识库与脱敏检查通过」即表示配置、代理路由、提示词/知识库、脱敏映射表都已就绪。Windows 侧它还会检查剪贴板与提示音依赖：剪贴板走 `ctypes` 调 `user32`，不依赖外部命令，也不需要任何补装；提示音用标准库 `winsound`。找不到 `powershell.exe` 时只提示「RED 告警将只播放系统提示音」，不影响使用。
- `feishu_bot.py --check`：打印「飞书应用、白名单与 LLM 脱敏配置检查通过」。**还没配飞书应用前这条必然失败，属预期**，先做第 5 章第 1 步再回来。
- `digest_push.py --check`：打印「摘要配置检查通过」。

三个 `--check` 都**不发网络请求、不弹真实通知、不改剪贴板**。

## 4. 一键嘴替快捷键（3 分钟）

**铁律**：微信侧永远是 `Ctrl+C` → 快捷键 → 通知确认 → 人工 `Ctrl+V`。脚本只读写系统剪贴板 + 弹通知，**绝不 Hook 微信进程，也绝不模拟按键往聊天窗口里打字**——那类外挂是封号主因，且会把草稿打进当时恰好获得焦点的任意窗口。

### 方案 A（推荐）：AutoHotkey v2

1. 从 autohotkey.com 安装 **AutoHotkey v2**（不要装 v1，脚本用了 v2 语法）。
2. 双击 `workflows\windows\mouthpiece.ahk`，首次会问是否信任脚本，允许即可；托盘出现图标表示常驻。
3. 用法：在微信/飞书里选中消息 `Ctrl+C` → 按 `Ctrl+Alt+M` → 3 秒内收到绿/黄/红灯通知 → 确认后 `Ctrl+V` 发送。
4. 脚本自己推导路径：以脚本所在目录（`workflows\windows`）上两级为仓库根；存在 `.venv` 时自动用 `.venv\Scripts\pythonw.exe`。
5. 改热键：编辑 `mouthpiece.ahk` 里的 `^!m` 那一行。`^` = Ctrl，`!` = Alt，`+` = Shift，`#` = Win，所以 `^!r` 就是 `Ctrl+Alt+R`。
6. 排障：热键的运行日志在 `logs\mouthpiece_hotkey.log`；托盘右键 → Open 可看脚本。
7. 开机自启（可选）：`Win+R` 输入 `shell:startup`，把 `mouthpiece.ahk` 的**快捷方式**丢进去。

### 方案 B（零工具安装）：`.lnk` 快捷方式

1. 在桌面或开始菜单里右键 → 新建 → 快捷方式。
2. 位置填 `pythonw.exe` 的绝对路径加脚本参数，例如：
   ```text
   "C:\Users\<你>\AppData\Local\Programs\Python\Python311\pythonw.exe" "C:\ShadowPM\scripts\mouthpiece.py"
   ```
   （不确定路径就 PowerShell 里跑 `py -3 -c "import sys; print(sys.executable)"`，把末尾的 `python.exe` 改成 `pythonw.exe`。）
3. 命名「ShadowPM 嘴替」→ 右键属性：**起始位置**填 `C:\ShadowPM`，**快捷键**框里直接按下 `Ctrl+Alt+M` → 确定。
4. 把快捷方式放在**开始菜单或桌面**（Windows 只为这两个位置的快捷方式注册全局热键）。

方案 B 的代价：没有重试、没有日志。而且 `pythonw.exe` 的控制台流为空（`sys.stderr` 是 `None`），脚本在写错误信息那一步就会抛异常，**失败时连提示音都不会有**——日常成功路径够用，一旦怀疑出问题，换回方案 A 看 `logs\mouthpiece_hotkey.log`。

### 日常验收

- 若触发 **`RED` 红灯熔断**：剪贴板首行被强制写入 `【红灯高危-请人工审阅后再删掉本行】`，人工核实改写后删掉首行再发。
- 若断网 / 密钥错误 / 剪贴板为空：弹带告警音的错误通知，**绝不覆盖原剪贴板内容**。
- 命令行干跑测试（不改剪贴板、不弹窗）：
  ```powershell
  "对了，顺手把夜间红外追踪加上吧，这周一起测了" | py -3 scripts\mouthpiece.py --stdin --dry-run
  ```
- 跑一遍 15 条验收基准与测试：
  ```powershell
  py -3 -m unittest discover -s tests -p "test_*.py" -v
  py -3 tests\eval_v1.py --mode live
  ```

## 5. 后台常驻：飞书机器人（任务计划程序）

1. **先把飞书应用侧配好**。开放平台建应用 → 开「机器人」能力 → 开通 `im:message:send_as_bot` 与接收消息权限 → `.env` 填 `FEISHU_APP_ID` / `FEISHU_APP_SECRET`。配对与白名单步骤与 macOS 完全一致，见 [../macos/SETUP.md](../macos/SETUP.md) 第 7 章第 1–2 步，只把 `python3` 换成 `py -3`，即：
   ```powershell
   py -3 scripts\feishu_bot.py --discover
   ```
   把打印出的 `open_id` / `chat_id` 写进 `FEISHU_ALLOWED_OPEN_IDS` / `FEISHU_ALLOWED_CHAT_IDS`（Fail-Closed，空着就谁都不回）。
2. **先干跑**，看清要注册什么、命令行长什么样：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File workflows\windows\install_tasks.ps1 -DryRun
   ```
3. **正式注册**（当前用户，不需要管理员）：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File workflows\windows\install_tasks.ps1
   ```
   可选参数：`-RepoRoot C:\ShadowPM`（默认取脚本上两级）、`-PythonExe "C:\...\python.exe"`（默认依次找 `.venv\Scripts\python.exe`、`py -3` 解析结果、PATH 里的 `python.exe`，再自动换成同目录的 `pythonw.exe` 启动）。
4. **注册出来的东西**：任务名 `ShadowPM Feishu Bot`，触发器「登录时」，操作 `pythonw.exe -X utf8 scripts\feishu_bot.py`，工作目录为仓库根，失败后 1 分钟重启（上限 999 次，任务计划没有真正的「无限」），执行时长上限设为「无」（默认的 3 天会自动杀进程）。任务以「仅在用户登录时运行」注册，不需要存密码、不写系统目录、不装服务。**同名任务会先删再建，脚本可反复执行。**
5. **验证**：
   ```powershell
   Get-ScheduledTask -TaskName "ShadowPM Feishu Bot" | Get-ScheduledTaskInfo
   Start-ScheduledTask -TaskName "ShadowPM Feishu Bot"
   Get-Content logs\feishu_bot.log -Tail 20 -Wait
   ```
   `LastTaskResult` 为 `0` 表示成功启动。
6. **日志**：`logs\feishu_bot.log`（追加写，可随时删）。`pythonw.exe` 没有控制台，所以脚本外面套了一层 `cmd /s /c` 做重定向，登录瞬间会闪一下命令行窗口，属正常。`logs\` 整个目录已被 `.gitignore` 忽略，里面还有机器人的短时记忆队列；除 `morning_inbox.md` 里未处理的熔断条目外，随时可清空。

## 6. Phase 2 定时汇总（08:52 / 17:45）

1. **不用单独操作**，与第 5 章同一个 `install_tasks.ps1` 一起注册：
   | 任务名 | 触发 | 命令 |
   | :--- | :--- | :--- |
   | `ShadowPM Digest Morning` | 周一至周五 08:52 | `pythonw.exe -X utf8 scripts\digest_push.py --slot morning` |
   | `ShadowPM Digest Evening` | 周一至周五 17:45 | `pythonw.exe -X utf8 scripts\digest_push.py --slot evening` |

   `--slot` 必须显式传：`digest_push.py` 不带 `--slot` 时默认按 `morning` 跑，晚间这条漏传就会在 17:45 生成一份早报。三个任务都会先删后建，重复执行无副作用。
2. **手动试跑**：
   ```powershell
   py -3 scripts\digest_push.py --check
   py -3 scripts\digest_push.py --slot morning --dry-run
   py -3 scripts\digest_push.py --slot evening --local
   ```
   `--local` 不推 Webhook，把三视角摘要写到 `logs\digests\YYYY-MM-DD-<slot>.md` 并弹桌面通知，适合先看排版。
3. **下班物理熔断（默认 `21:00–08:30`，`.env` 里 `OFF_HOURS_START` / `OFF_HOURS_END`）**：
   - 非核弹级事件静默追加到 `logs\morning_inbox.md`，不打扰睡眠；次晨 `08:52` 早报成功送达后自动带出并清空。
   - 仅命中三条核弹白名单（商业违约 / 超 `AUTH_COST_LIMIT_RMB` 成本越界、产线停线 / 样机起火冒烟 / 独供断产、核心骨干停项罢工；已排除「冒烟测试 / smoke test」负样本）时立即穿透推送。
   - 熔断是脚本内部的判断，与任务计划无关；任务只在设定时间点被唤起。
4. **错过时间点**：任务设置了「如果错过计划开始时间，请尽快启动任务」，笔记本合盖/关机后唤醒会补跑一次。
5. **卸载全部三个任务**：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File workflows\windows\uninstall_tasks.ps1 -DryRun
   powershell -NoProfile -ExecutionPolicy Bypass -File workflows\windows\uninstall_tasks.ps1
   ```
   `-DryRun` 只打印将要删什么。

## 7. 代理与证书

1. **默认尊重环境变量**：`HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY`（大小写都认）。只设了 `ALL_PROXY` 时它兜底 `http` / `https` 两种 scheme；`NO_PROXY` 命中则不代理。
2. **只支持 `http://` 代理端口**：`urllib` 不支持 `socks5://`，也不支持 `https://` 代理隧道。填错会直接报「请改用 HTTP 代理端口」，别指望它静默直连。
3. **常驻任务读不到你某个终端里临时的 `$env:HTTP_PROXY`**——那只是那个窗口的进程环境。要让任务计划也走代理，二选一：
   ```powershell
   # 方式一：写用户级持久环境变量（HKCU，不需要管理员；只对之后新起的进程生效）
   setx HTTP_PROXY  http://127.0.0.1:7890
   setx HTTPS_PROXY http://127.0.0.1:7890
   # 撤销：
   reg delete HKCU\Environment /v HTTP_PROXY /f
   ```
   方式二：直接写进 `.env` 的 `HTTP_PROXY=` / `HTTPS_PROXY=` 行。注意优先级——脚本先读 `.env`，再用进程环境变量覆盖，所以**系统环境变量的值会盖掉 `.env` 里的同名项**。
4. **企业自签根证书**：把一个或多个 PEM 根证书拼成一个文件（例如 `C:\certs\corp-root.pem`），让 Python 的默认 SSL 上下文用它当信任根：
   ```powershell
   setx SSL_CERT_FILE C:\certs\corp-root.pem
   ```
   两个坑：设了 `SSL_CERT_FILE` 就不再使用系统证书库，所以这个文件里要**同时**包含公共根证书，否则正常 HTTPS 站点会一起失败；`.env` 对它无效（它属于进程环境，脚本不从 `.env` 注入），必须用 `setx` 或 `$env:SSL_CERT_FILE`。
5. **飞书直连**：用 Clash 之类做全局代理又想飞书直连时，把飞书域名加进 `NO_PROXY`（`.env` 或 `setx` 均可）：
   ```text
   NO_PROXY=localhost,127.0.0.1,feishu.cn,.feishu.cn
   ```

## 8. 与 macOS 的差异对照

| 能力 | macOS（见 [../macos/SETUP.md](../macos/SETUP.md)） | Windows |
| :--- | :--- | :--- |
| 后台常驻 | `launchd` LaunchAgent + `launchctl bootstrap` | 任务计划程序 `Register-ScheduledTask`（`install_tasks.ps1`） |
| 崩溃重启 | `KeepAlive` + `ThrottleInterval` | `-RestartInterval` 1 分钟 + `-RestartCount 999` |
| 取消 3 天自杀 | 无此概念 | `-ExecutionTimeLimit 0`；`schtasks` 回退路径设不了，需在 GUI 里取消勾选 |
| 定时任务 | `crontab`（`52 8 * * 1-5`） | `New-ScheduledTaskTrigger -Weekly -DaysOfWeek ... -At` |
| 桌面通知 | `osascript display notification` | `powershell.exe -WindowStyle Hidden` 调 WinRT toast，配 `winsound` 系统提示音 |
| 剪贴板 | `pbpaste` / `pbcopy` | `ctypes` 调 `user32`（`OpenClipboard` / `SetClipboardData`），无外部命令 |
| 权限收紧 | `chmod 600` | `icacls /inheritance:r /grant:r`（`chmod` 在 NTFS 上只改只读位） |
| 全局快捷键 | 快捷指令（`⌥R` / `⌃⌥R`） | AutoHotkey v2（`^!m`）或 `.lnk` 属性里的快捷键 |
| 脚本外壳 | `/bin/zsh` + `export LANG` | `cmd /s /c` 做日志重定向，`pythonw.exe` 无控制台 |
| UTF-8 | `LANG` / `LC_ALL` / `PYTHONUTF8=1` | `-X utf8` 或 `PYTHONUTF8=1`（三个入口都已内置 stdout/stderr 重配置） |

## 9. 常见问题

1. **中文输出乱码**：`mouthpiece.py` / `feishu_bot.py` / `digest_push.py` 三个入口在 Windows 上都会把 `stdout` / `stderr` 重配置为 UTF-8，直接跑不会乱。任务计划里另外用 `-X utf8` 启动，日志文件按 UTF-8 落盘，用 VS Code 打开（或新版记事本）即可正常显示。若你把输出重定向进管道再交给别的工具，仍需给那个工具设 `PYTHONUTF8=1`。
2. **只响提示音、没有弹窗**：组策略或 Server 版禁用 WinRT 通知时，toast 是「尽力而为」——提示音照响、剪贴板照写、业务不中断。先看「设置 → 系统 → 通知」里是否允许桌面通知；不要为此改注册表或关防火墙。
3. **`node` 不在 PATH**：`FEISHU_API_SKILL_DIR` 这条桥接**不会静默退化**。只要配了 `FEISHU_API_SKILL_DIR` 而 PATH 里找不到 `node`，读取飞书文档就会直接报「请安装 Node.js 并加入 PATH」。两条路选一条：装上 Node.js 并加进 PATH；或者把 `.env` 里的 `FEISHU_API_SKILL_DIR` 注释掉，退回内置纯标准库 REST 只读客户端（功能少一些，但零依赖）。
4. **快捷键没反应**：先看托盘里有没有 AutoHotkey 图标（脚本没在跑就不会有热键）；`.lnk` 方案则确认快捷方式在开始菜单或桌面，且属性里快捷键没被别的软件占用。杀毒软件拦截 `.ahk` 也是常见原因。
5. **任务没起来**：`Get-ScheduledTaskInfo` 看 `LastTaskResult`；`logs\feishu_bot.log` 为空说明连解释器都没找到，用 `-PythonExe` 显式指定 `python.exe` 的绝对路径重装一次。
6. **`Ctrl+V` 粘出旧内容**：说明上一次请求还没跑完（LLM 超时由 `.env` 的 `LLM_TIMEOUT_SEC` 控制），等通知出来再粘。热键脚本对 15 秒内的重复按键做了防抖，连按不会发两次。

## 附：命令速查

| 场景 | 命令 |
| :--- | :--- |
| 体检 | `py -3 scripts\mouthpiece.py --check` |
| 干跑嘴替 | 见第 4 章末尾的 `--stdin --dry-run` 示例 |
| 注册常驻 | `powershell -NoProfile -ExecutionPolicy Bypass -File workflows\windows\install_tasks.ps1` |
| 看任务 | `Get-ScheduledTask -TaskName "ShadowPM Feishu Bot" \| Get-ScheduledTaskInfo` |
| 立即跑 | `Start-ScheduledTask -TaskName "ShadowPM Feishu Bot"` |
| 看日志 | `Get-Content logs\feishu_bot.log -Tail 20 -Wait` |
| 卸载常驻 | `powershell -NoProfile -ExecutionPolicy Bypass -File workflows\windows\uninstall_tasks.ps1` |
