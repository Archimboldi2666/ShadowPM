#Requires -Version 5.1
<#
.SYNOPSIS
    注册 ShadowPM 的 Windows 任务计划程序条目（当前用户，无需管理员）。

.DESCRIPTION
    注册三个任务，同名任务先删再建（幂等，可反复执行）：
      ShadowPM Feishu Bot        登录时启动，失败 1 分钟后重启，执行时长不设上限
      ShadowPM Digest Morning    周一至周五 08:52，--slot morning
      ShadowPM Digest Evening    周一至周五 17:45，--slot evening
    日志写入 <repo>\logs\feishu_bot.log 与 <repo>\logs\digest_*.log。

    不需要提权：任务以 -LogonType Interactive 注册（仅在用户登录时运行），
    不保存密码、不写系统目录、不装服务。若 Register-ScheduledTask 仍被组策略拒绝，
    自动退回 schtasks.exe（见 Register-SchtasksTask）。

    编码：本文件保存为 UTF-8 with BOM。Windows PowerShell 5.1 会把无 BOM 的 .ps1
    按系统 ANSI 代码页解码，中文字面量会直接变乱码，因此这里必须保留 BOM
    （PowerShell 7 同样兼容）。运行期再把控制台输出编码切到 UTF-8，见下面的 try 块。

.PARAMETER RepoRoot
    仓库根目录。默认取本脚本所在目录的上两级（<repo>\workflows\windows）。

.PARAMETER PythonExe
    python.exe 的绝对路径。默认依次尝试 <repo>\.venv、<repo>\venv、py -3 的解析结果、
    PATH 中的 python.exe；随后自动换成同目录的 pythonw.exe。

.PARAMETER DryRun
    只打印将要注册的任务与完整命令行，不做任何修改。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\workflows\windows\install_tasks.ps1 -DryRun

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\workflows\windows\install_tasks.ps1 -RepoRoot C:\ShadowPM
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$PythonExe,
    [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# 控制台输出编码：Windows PowerShell 5.1 默认按 OEM 代码页（中文系统 cp936）写屏，
# 中文摘要会乱码。这里只切本进程，不改系统设置。
try {
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $OutputEncoding = $utf8
    [Console]::OutputEncoding = $utf8
} catch {
    # 输出被重定向到文件，或宿主不支持改代码页时忽略。
}

$Weekdays = @('Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday')

function Quote-Arg {
    param([string]$Value)
    # 按 Windows 命令行规则逐个加引号：内部引号转义为 \"，结尾反斜杠加倍，
    # 含空格或中文的路径既不会被拆开，也不会把收尾引号吃掉。
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $trailing = [regex]::Match($escaped, '\\+$')
    if ($trailing.Success) {
        $escaped = $escaped + $trailing.Value
    }
    return '"' + $escaped + '"'
}

function Resolve-PythonExe {
    param([string]$Requested, [string]$Root)
    if ($Requested) {
        if (-not (Test-Path -LiteralPath $Requested)) {
            throw ('-PythonExe 指向的文件不存在：' + $Requested)
        }
        return (Resolve-Path -LiteralPath $Requested).Path
    }
    $candidates = @(
        (Join-Path $Root '.venv\Scripts\python.exe'),
        (Join-Path $Root 'venv\Scripts\python.exe')
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) { return $candidate }
    }
    $launcher = Get-Command -Name 'py.exe' -ErrorAction SilentlyContinue
    if ($null -ne $launcher) {
        $resolved = @(& $launcher.Source '-3' '-c' 'import sys; print(sys.executable)' 2>$null)
        if ($LASTEXITCODE -eq 0 -and $resolved.Count -gt 0 -and (Test-Path -LiteralPath $resolved[0])) {
            return $resolved[0]
        }
    }
    $python = Get-Command -Name 'python.exe' -ErrorAction SilentlyContinue
    if ($null -ne $python) { return $python.Source }
    throw '未找到 Python：请安装 Python 3.11+ 并勾选 Add python.exe to PATH，或用 -PythonExe 指定绝对路径'
}

function Resolve-WindowlessExe {
    param([string]$Python)
    # 任务里用 pythonw.exe 启动：没有控制台窗口，日志靠外层 cmd 重定向。
    $sibling = Join-Path (Split-Path -Parent $Python) 'pythonw.exe'
    if (Test-Path -LiteralPath $sibling) { return $sibling }
    return $Python
}

function New-RedirectedCommand {
    param([string]$Python, [string[]]$CallArgs, [string]$LogFile)
    # 任务计划程序的「操作」没有 stdout 重定向选项，pythonw.exe 又没有控制台，
    # 所以外面套一层 cmd：/d 跳过 AutoRun 命令，/s 只剥掉最外层一对引号；
    # 中间的解释器与每个参数都已单独加引号，含空格的路径不会被拆开。
    $parts = @((Quote-Arg $Python), '-X utf8')
    foreach ($item in $CallArgs) {
        $parts += (Quote-Arg $item)
    }
    $parts += ('>> ' + (Quote-Arg $LogFile) + ' 2>&1')
    return ($parts -join ' ')
}

function New-BotSettings {
    # 常驻进程：允许电池供电启动、不因断电/空闲停止、错过触发就尽快补跑、
    # 失败 1 分钟后重启（任务计划把重启次数按上限截断，没有真正的「无限」）、
    # 执行时长上限设为「无」，否则默认 3 天会把长连接进程杀掉。
    return (New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit ([TimeSpan]::Zero) `
        -RestartInterval (New-TimeSpan -Minutes 1) `
        -RestartCount 999)
}

function New-DigestSettings {
    # 定时汇总：跑几分钟就结束，给个宽松上限防挂死即可。
    return (New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -StartWhenAvailable `
        -MultipleInstances IgnoreNew `
        -ExecutionTimeLimit (New-TimeSpan -Minutes 30))
}

function Remove-ExistingTask {
    param([string]$Name, [bool]$UseSchTasks)
    if ($UseSchTasks) {
        & schtasks.exe '/Query' '/TN' $Name 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            & schtasks.exe '/Delete' '/TN' $Name '/F' | Out-Null
            if ($LASTEXITCODE -ne 0) { throw ('删除同名旧任务失败：' + $Name) }
            Write-Host ('  已移除同名旧任务：' + $Name)
        }
        return
    }
    $existing = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Unregister-ScheduledTask -TaskName $Name -Confirm:$false -ErrorAction Stop
        Write-Host ('  已移除同名旧任务：' + $Name)
    }
}

function Register-ModernTask {
    param(
        [string]$Name,
        [string]$CommandLine,
        [string]$Root,
        [string]$TriggerKind,
        [string]$At,
        [object]$Settings,
        [object]$Principal
    )
    $cmdPath = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $argument = '/d /s /c "' + $CommandLine + '"'
    $action = New-ScheduledTaskAction -Execute $cmdPath -Argument $argument -WorkingDirectory $Root
    if ($TriggerKind -eq 'Logon') {
        $trigger = New-ScheduledTaskTrigger -AtLogOn -User $Principal.UserId
    } else {
        $start = [datetime]::Today.Add([TimeSpan]::Parse($At))
        $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek $Weekdays -At $start
    }
    Register-ScheduledTask -TaskName $Name -Action $action -Trigger $trigger `
        -Settings $Settings -Principal $Principal -Description 'ShadowPM 个人自动化常驻任务' `
        -ErrorAction Stop | Out-Null
}

function Register-SchtasksTask {
    param(
        [string]$Name,
        [string]$CommandLine,
        [string]$Root,
        [string]$TriggerKind,
        [string]$At,
        [string]$Wrapper
    )
    # 回退路径：schtasks 的 /TR 只认一层引号，硬塞带重定向的复杂命令行极易被拆错。
    # 于是先落地一个 .cmd 包装脚本到 logs\（该目录已被 .gitignore 忽略），
    # 任务只启动这个包装脚本，引号问题集中在一处解决。
    $wrapperDir = Join-Path $Root 'logs'
    if (-not (Test-Path -LiteralPath $wrapperDir)) {
        New-Item -ItemType Directory -Path $wrapperDir -Force | Out-Null
    }
    $wrapperPath = Join-Path $wrapperDir $Wrapper
    $lines = @(
        '@echo off',
        'rem ShadowPM 任务包装脚本，由 install_tasks.ps1 自动生成，可随时删除。',
        ('cd /d ' + (Quote-Arg $Root)),
        $CommandLine
    )
    # 注意编码：cmd.exe 按系统代码页读 .cmd，不能写成 UTF-8；
    # Windows PowerShell 用 Default（ANSI），PowerShell 7 去掉了该值，退回 OEM。
    try {
        Set-Content -LiteralPath $wrapperPath -Value $lines -Encoding Default -ErrorAction Stop
    } catch {
        Set-Content -LiteralPath $wrapperPath -Value $lines -Encoding OEM -ErrorAction Stop
    }

    if ($TriggerKind -eq 'Logon') {
        $arguments = @('/Create', '/TN', $Name, '/TR', $wrapperPath, '/SC', 'ONLOGON', '/RL', 'LIMITED', '/F')
    } else {
        $arguments = @('/Create', '/TN', $Name, '/TR', $wrapperPath, '/SC', 'WEEKLY',
            '/D', 'MON,TUE,WED,THU,FRI', '/ST', $At, '/RL', 'LIMITED', '/F')
    }
    & schtasks.exe @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw ('schtasks 注册失败，退出码 ' + $LASTEXITCODE + '（任务：' + $Name + '）')
    }
    Write-Host ('  已通过 schtasks 注册，包装脚本：' + $wrapperPath)
}

try {
    if (-not $RepoRoot) {
        # 本脚本位于 <repo>\workflows\windows，上两级即仓库根。
        $RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
    }
    $RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

    $feishuScript = Join-Path $RepoRoot 'scripts\feishu_bot.py'
    $digestScript = Join-Path $RepoRoot 'scripts\digest_push.py'
    foreach ($required in @($feishuScript, $digestScript)) {
        if (-not (Test-Path -LiteralPath $required)) {
            throw ('仓库不完整，缺少脚本：' + $required)
        }
    }

    $python = Resolve-PythonExe -Requested $PythonExe -Root $RepoRoot
    $windowless = Resolve-WindowlessExe -Python $python
    $logDir = Join-Path $RepoRoot 'logs'
    if (-not $DryRun -and -not (Test-Path -LiteralPath $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    }

    # --slot 必须显式传：digest_push.py 不带 --slot 时默认按 morning 跑。
    $tasks = @(
        @{
            Name        = 'ShadowPM Feishu Bot'
            TriggerKind = 'Logon'
            At          = ''
            Args        = @($feishuScript)
            Log         = (Join-Path $logDir 'feishu_bot.log')
            Wrapper     = 'run_feishu_bot.cmd'
        },
        @{
            Name        = 'ShadowPM Digest Morning'
            TriggerKind = 'Weekly'
            At          = '08:52'
            Args        = @($digestScript, '--slot', 'morning')
            Log         = (Join-Path $logDir 'digest_morning.log')
            Wrapper     = 'run_digest_morning.cmd'
        },
        @{
            Name        = 'ShadowPM Digest Evening'
            TriggerKind = 'Weekly'
            At          = '17:45'
            Args        = @($digestScript, '--slot', 'evening')
            Log         = (Join-Path $logDir 'digest_evening.log')
            Wrapper     = 'run_digest_evening.cmd'
        }
    )

    Write-Host ('仓库根：' + $RepoRoot)
    Write-Host ('解释器：' + $windowless)

    if ($DryRun) {
        Write-Host ''
        Write-Host '[干跑] 不会做任何修改。将要注册：'
        foreach ($task in $tasks) {
            $commandLine = New-RedirectedCommand -Python $windowless -CallArgs $task.Args -LogFile $task.Log
            Write-Host ''
            Write-Host ('任务 ' + $task.Name)
            if ($task.TriggerKind -eq 'Logon') {
                Write-Host '  触发器：登录时（仅当前用户登录后运行）'
            } else {
                Write-Host ('  触发器：周一至周五 ' + $task.At)
            }
            Write-Host ('  动作：cmd.exe /d /s /c "' + $commandLine + '"')
            Write-Host ('  工作目录：' + $RepoRoot)
        }
        Write-Host ''
        Write-Host '去掉 -DryRun 即正式注册。'
        exit 0
    }

    $currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $useSchTasks = $false
    $principal = $null
    $botSettings = $null
    $digestSettings = $null
    try {
        Import-Module -Name ScheduledTasks -ErrorAction Stop
        $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
        $botSettings = New-BotSettings
        $digestSettings = New-DigestSettings
    } catch {
        $useSchTasks = $true
        Write-Host ('提示：任务计划程序模块不可用（' + $_.Exception.Message + '），改走 schtasks.exe 回退路径。')
    }

    Write-Host ''
    foreach ($task in $tasks) {
        Write-Host ('注册 ' + $task.Name + ' ...')
        $commandLine = New-RedirectedCommand -Python $windowless -CallArgs $task.Args -LogFile $task.Log
        if (-not $useSchTasks) {
            try {
                Remove-ExistingTask -Name $task.Name -UseSchTasks $false
                if ($task.TriggerKind -eq 'Logon') {
                    Register-ModernTask -Name $task.Name -CommandLine $commandLine -Root $RepoRoot `
                        -TriggerKind $task.TriggerKind -At $task.At -Settings $botSettings -Principal $principal
                } else {
                    Register-ModernTask -Name $task.Name -CommandLine $commandLine -Root $RepoRoot `
                        -TriggerKind $task.TriggerKind -At $task.At -Settings $digestSettings -Principal $principal
                }
            } catch {
                Write-Host ('  Register-ScheduledTask 被拒绝（' + $_.Exception.Message + '），改用 schtasks 回退。')
                $useSchTasks = $true
            }
        }
        if ($useSchTasks) {
            Remove-ExistingTask -Name $task.Name -UseSchTasks $true
            Register-SchtasksTask -Name $task.Name -CommandLine $commandLine -Root $RepoRoot `
                -TriggerKind $task.TriggerKind -At $task.At -Wrapper $task.Wrapper
        }
    }

    Write-Host ''
    Write-Host '注册完成，共 3 个任务（当前用户，无需管理员）：'
    Write-Host '  ShadowPM Feishu Bot        登录时启动，失败 1 分钟重启，日志 logs\feishu_bot.log'
    Write-Host '  ShadowPM Digest Morning    周一至周五 08:52，日志 logs\digest_morning.log'
    Write-Host '  ShadowPM Digest Evening    周一至周五 17:45，日志 logs\digest_evening.log'
    if ($useSchTasks) {
        Write-Host ''
        Write-Host '注意：schtasks 回退路径设不了「执行时长上限」与「失败重启」。'
        Write-Host '若要常驻进程不被 3 天超时杀掉：任务计划程序 → 右键该任务 → 属性 →'
        Write-Host '「如果任务运行超过以下时间则停止」取消勾选；「失败后重新启动」按需设置。'
    }
    Write-Host ''
    Write-Host '常用命令：'
    Write-Host '  Get-ScheduledTask -TaskName "ShadowPM Feishu Bot" | Get-ScheduledTaskInfo'
    Write-Host '  Start-ScheduledTask -TaskName "ShadowPM Feishu Bot"'
    Write-Host '  Get-Content logs\feishu_bot.log -Tail 20 -Wait'
    Write-Host '  powershell -NoProfile -ExecutionPolicy Bypass -File workflows\windows\uninstall_tasks.ps1'
    exit 0
} catch {
    Write-Host ''
    Write-Host ('注册失败：' + $_.Exception.Message)
    Write-Host '未做任何隐藏修改；同名任务可能已被移除，修好问题后重跑本脚本即可。'
    exit 1
}
