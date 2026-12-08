# Shadow PM 双平台（macOS + Windows）适配与代码管理方案

> 目标：**核心能力只写一份**，平台差异收敛到少数适配点；macOS 与 Windows 的功能、风控分级、脱敏强度、输出格式完全一致，仅「系统原语」按平台实现。

---

## 1. 设计原则

1. **一份业务逻辑，两套系统原语**：LLM 协议、语义防火墙、风险分级、脱敏、飞书 WebSocket/REST、知识库编排全部与平台无关；只有「文件安全、剪贴板、通知、进程与信号、后台常驻」按平台实现。
2. **零第三方依赖不变**：Windows 侧只用 `ctypes` / `msvcrt` / `winsound` / `winreg` 等标准库模块，且必须写在平台分支内懒导入（由 `tests/test_all.py` 的 stdlib 合规用例强制）。
3. **安全红线不因平台降级**：POSIX 的 `O_NOFOLLOW` / `dir_fd` / 权限位语义，在 Windows 上用「逐级拒绝 reparse point + 句柄真实路径校验 + 信任目录白名单」等价实现，不做「Windows 就放松」的例外。
4. **CI 即契约**：`ubuntu-latest` / `macos-latest` / `windows-latest` 三平台矩阵跑同一套单测与离线评测，任何平台回归都阻塞合入。

---

## 2. 平台差异收敛点（唯一允许出现 `IS_WINDOWS` / `sys.platform` 的位置）

| 模块 | 抽象点 | POSIX（macOS/Linux） | Windows |
| :--- | :--- | :--- | :--- |
| `scripts/local_files.py` | `directory()` 返回的「目录句柄」 | `dir_fd` 目录 fd 链 | 绝对路径锚点 |
| | 路径穿越/符号链接 | `O_NOFOLLOW` + `dir_fd` | 逐级 `lstat` 拒绝 reparse point + `GetFinalPathNameByHandleW` 二次校验 |
| | 文件锁 | `fcntl.flock` | `msvcrt.locking` |
| | 原子写 | `os.replace(src_dir_fd, dst_dir_fd)` | `os.replace` + `PermissionError` 短退避重试 |
| `scripts/mouthpiece.py` | 剪贴板 | `pbpaste` / `pbcopy` | Win32 `OpenClipboard` / `Get/SetClipboardData(CF_UNICODETEXT)`（毫秒级、无黑窗、UTF-16 无乱码） |
| | 桌面通知 | `osascript display notification` | WinRT toast（PowerShell 隐藏窗口）+ `winsound` 系统提示音 |
| | 控制台编码 | 天然 UTF-8 | `configure_stdio()` 把 stdout/stderr 切 UTF-8 |
| `scripts/feishu_bot.py` | 优雅退出信号 | `SIGINT` / `SIGTERM` | `SIGINT` / `SIGTERM` / `SIGBREAK` |
| `scripts/feishu_api_bridge.py` | 权限/属主校验 | `st_uid` + 组可写位 | 拒绝 reparse + 信任目录白名单（`%USERPROFILE%`/`%LOCALAPPDATA%`/`Program Files`/`%TEMP%` 等） |
| | 子进程 stdout | `selectors` 监听管道 | 读线程 + 字节上限（`selectors` 在 Windows 不支持管道） |
| | 进程树强杀 | `os.killpg(SIGKILL)` | `taskkill /F /T /PID` |
| | 子进程环境 | `PATH/HOME/LANG/LC_ALL` | 追加 `SYSTEMROOT/COMSPEC/USERPROFILE/APPDATA/LOCALAPPDATA/TEMP/TMP/PATHEXT/WINDIR...` |

平台差异之外，**不允许**再出现任何 `if windows` 分支。

---

## 3. 分阶段任务拆解

### 阶段 1：核心可用（已合入）
- [x] `local_files.py` 双后端（真正全仓共用的底座）。
- [x] `mouthpiece.py`：`.env` 读取复用 `local_files`；Win32 剪贴板；WinRT toast + 系统提示音；`configure_stdio()`。
- [x] `feishu_bot.py`：`SIGBREAK` 注册；stdio 编码。
- [x] `feishu_api_bridge.py`：路径安全、`SYSTEM_ENV`、读线程、`taskkill /T`。
- [x] 单测平台分流：`POSIX_ONLY` 标注、`node` 测试桩在 Windows 用解释器副本 `node.exe`、`0o600` 断言改为跨平台 helper。

### 阶段 2：桌面体验闭环
- [x] `workflows/windows/SETUP.md`：10 分钟零求人手册。
- [x] `workflows/windows/install_tasks.ps1` / `uninstall_tasks.ps1`：任务计划程序（登录自启、失败重试、取消 72 小时限制、`icacls` 权限加固）。
- [x] `workflows/windows/mouthpiece.ahk`：AutoHotkey v2 一键嘴替。

### 阶段 3：高阶桥接
- [x] Windows 启用 `FEISHU_API_SKILL_DIR` 时的结构化只读桥接（docx/wiki/base/sheets/board）。

### 阶段 4：CI 与回归
- [x] 三平台矩阵 CI 全绿（`ubuntu-latest` / `macos-latest` / `windows-latest`，214 项单测 + 离线评测）。
- [x] reparse point 拦截、符号链接技能文件拒绝、`taskkill /T` 收进程树：由既有用例在 Windows runner 上**真实执行**覆盖。
- [ ] Win32 剪贴板往返（`OpenClipboard` + UTF-16 `CF_UNICODETEXT`）尚无自动化测试，属手工验收项。
- [ ] `workflows/windows/install_tasks.ps1` 的 `-DryRun` 需在真实 Windows 桌面机跑一次（CI 无交互会话，不注册任务计划）。

---

## 4. 代码管理与分支策略

```
main                      ← 始终可发布，三平台 CI 全绿
└── feat/windows-support  ← 本次适配总分支
    ├── feat/win-fs-layer      local_files 双后端
    ├── feat/win-desktop       剪贴板/通知/stdio
    ├── feat/win-bridge        子进程/权限/环境
    └── feat/win-workflows     workflows/windows + CI 矩阵
```

- **提交规范**：Conventional Commits，scope 取 `fs` / `desktop` / `bridge` / `workflows` / `ci`。
- **合入策略**：子分支 rebase 到 `feat/windows-support` 保持线性；总分支以 squash merge 进 `main`。
- **平台回归门禁**：`main` 的保护规则要求 `test (ubuntu-latest)`、`test (macos-latest)`、`test (windows-latest)` 三者全绿。
- **文件换行**：`.gitattributes` 固定 `*.py/*.sh/*.md` 为 LF、`*.ps1/*.ahk/*.bat/*.cmd` 为 CRLF，避免 Windows 检出污染逐字节断言。

### 新增代码的落位规则

| 新增能力 | 落位 |
| :--- | :--- |
| 跨平台文件读写/加锁 | `scripts/local_files.py`（**唯一入口**，禁止再写 `os.open(..., dir_fd=...)`） |
| 平台原语 | 现有模块内的 `IS_WINDOWS` 分支或 `sys.platform` 分支，私有 `_windows_*` 函数 |
| 平台工作流/安装脚本 | `workflows/<platform>/` |
| 平台相关断言 | `tests/test_all.py` 内 `POSIX_ONLY` 或 `os.name == "nt"` 分支 |

---

## 5. 安全等价性对照

| 威胁 | POSIX 手段 | Windows 手段 |
| :--- | :--- | :--- |
| 符号链接逃逸出仓库 | `O_NOFOLLOW` + `dir_fd` 链 | 逐级 `lstat` 拒绝 `FILE_ATTRIBUTE_REPARSE_POINT` + `GetFinalPathNameByHandleW` 真实路径前缀校验 |
| 他人可写文件被加载 | `st_uid` + `0o022` + sticky bit | 拒绝 reparse + 拒绝 UNC 网络共享与 `%PUBLIC%` 公共可写目录；本地 NTFS 目录由 ACL 承担 |
| `.env` / 令牌文件被替换 | `O_NOFOLLOW` 普通文件校验 | 同上 + `st_file_attributes` 校验 |
| 写文件被打断留下半个文件 | 临时文件 + `fsync` + `os.replace` | 同上 + `PermissionError` 重试 |
| 子进程泄漏 | 进程组 + `killpg` | 新进程组 + `taskkill /F /T` |

已知差异（有意为之，已在代码注释与 SETUP 中说明）：
- Windows 无 `chmod 0600` 语义，权限由 NTFS ACL 承担，安装脚本用 `icacls` 收紧 `.env` 与 `kb\private`；
- WinRT toast 在部分组策略/Server 版不可用，此时仍播放系统提示音（RED 告警不会静默）。

---

## 6. 验证清单

```bash
# 三平台同一命令
python -m unittest discover -s tests -p "test_*.py" -v
python tests/eval_v1.py --mode offline
```

| 验证项 | 期望 |
| :--- | :--- |
| macOS 本地全量单测 | 214/214 通过 |
| Ubuntu / macOS / Windows CI | 三平台全绿 |
| 离线评测 | 15/15 通过，5/5 RED 锁，0 泄露 |
| `mouthpiece.py --check` | macOS 校验 `pbpaste/pbcopy/osascript`；Windows 校验 `winsound` 并提示 toast 可用性 |
