#Requires AutoHotkey v2.0
#SingleInstance Force
;
; Shadow PM 嘴替热键（Windows / AutoHotkey v2）
;
; 热键：Ctrl+Alt+M —— 选中聊天消息后 Ctrl+C → Ctrl+Alt+M → 看通知 → 人工 Ctrl+V。
; 工作方式：pythonw.exe 静默运行 scripts\mouthpiece.py，读系统剪贴板、调 LLM、
;           把回复草稿写回剪贴板并弹绿/黄/红灯桌面通知。全流程不出现黑窗。
;
; 为什么不用 SendInput 往微信里粘贴（重要）：
;   1) 微信侧任何 Hook / 模拟键鼠 / 注入都属于外挂，是封号的首要原因（AGENTS.md 第 7 章）；
;   2) 模拟按键会把草稿打进「当时恰好获得焦点的那个窗口」，可能是别的群、别人私聊、
;      甚至终端和文档；而「写剪贴板 + 人按 Ctrl+V」把最后一步交给本人确认，
;      RED 红灯草稿（首行带【红灯高危-请人工审阅后再删掉本行】）绝不会被误发出去。
;
; 换热键：改下面的 ^!m 一行。^ = Ctrl，! = Alt，+ = Shift，# = Win，
;         所以 ^!r 就是 Ctrl+Alt+R，^!+m 是 Ctrl+Alt+Shift+M。
; 路径推导：A_ScriptDir 是 <repo>\workflows\windows，上两级即仓库根，
;           换仓库位置不用改脚本，但本文件必须留在 workflows\windows 里。
; 日志：<repo>\logs\mouthpiece_hotkey.log（.gitignore 已忽略 logs\）。
; 本文件为 UTF-8，无 BOM：AutoHotkey v2 一律按 UTF-8 读取脚本。

; 防抖：15 秒内的二次按键直接忽略，避免两次请求并发覆盖剪贴板。
busyUntil := 0

^!m::LaunchMouthpiece()

LaunchMouthpiece() {
    global busyUntil
    if (A_TickCount < busyUntil)
        return

    q := Chr(34)
    repoRoot := A_ScriptDir . '\..\..'
    scriptPath := repoRoot . '\scripts\mouthpiece.py'

    if !FileExist(scriptPath) {
        TrayTip('找不到 scripts\mouthpiece.py：请把 mouthpiece.ahk 放回 <repo>\workflows\windows', 'ShadowPM', 3)
        return
    }

    logDir := repoRoot . '\logs'
    try {
        if !DirExist(logDir)
            DirCreate(logDir)
    } catch as err {
        TrayTip('无法创建 logs 目录：' . err.Message, 'ShadowPM', 3)
        return
    }

    logFile := logDir . '\mouthpiece_hotkey.log'
    pythonw := FindPythonw(repoRoot)
    command := q . pythonw . q . ' -X utf8 ' . q . scriptPath . q . ' >> ' . q . logFile . q . ' 2>&1'

    ; 外面套一层 cmd 只为一件事：把 stdout/stderr 重定向到日志。
    ; pythonw.exe 没有控制台，sys.stderr 是 None，脚本在失败路径上先写 stderr 再弹通知，
    ; 不重定向的话那句 print 会抛异常、把本该出现的错误通知吞掉（AGENTS.md 禁止静默吞错）。
    ; /d 跳过 AutoRun，/s 只剥掉最外层一对引号，路径已整体加引号，含空格也能跑。
    ; Hide 让 cmd 窗口不闪现。若想彻底去掉这层外壳，把下面 Run 的目标换成
    ;   q . pythonw . q . ' -X utf8 ' . q . scriptPath . q
    ; 代价是失败时完全静默：stderr 为 None，那句 print 先抛异常，连提示音都弹不出来。
    try {
        Run(q . A_ComSpec . q . ' /d /s /c ' . q . command . q, repoRoot, 'Hide')
    } catch as err {
        TrayTip('启动 pythonw.exe 失败：' . err.Message, 'ShadowPM', 3)
        return
    }

    busyUntil := A_TickCount + 15000
}

FindPythonw(repoRoot) {
    ; 优先用仓库内的虚拟环境，其次退回 PATH 里的 pythonw.exe（Run 会按 PATH 解析）。
    for candidate in [repoRoot . '\.venv\Scripts\pythonw.exe', repoRoot . '\venv\Scripts\pythonw.exe'] {
        if FileExist(candidate)
            return candidate
    }
    return 'pythonw.exe'
}
