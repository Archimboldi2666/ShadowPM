#Requires -Version 5.1
<#
.SYNOPSIS
    卸载 ShadowPM 注册的三个 Windows 任务计划程序条目（幂等，可反复执行）。

.DESCRIPTION
    逐个检查并删除：
      ShadowPM Feishu Bot
      ShadowPM Digest Morning
      ShadowPM Digest Evening
    不存在就跳过、不报错；同时清理 schtasks 回退路径生成的 logs\run_*.cmd 包装脚本。
    只动任务计划与这几个包装脚本，不删 .env、不删 kb\private、不删 logs 里的业务数据。

    编码：本文件保存为 UTF-8 with BOM。Windows PowerShell 5.1 对无 BOM 的 .ps1
    按系统 ANSI 代码页解码，中文会变乱码，因此必须保留 BOM；运行期再把控制台输出
    编码切到 UTF-8。

.PARAMETER DryRun
    只打印将要做什么，不实际删除。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\workflows\windows\uninstall_tasks.ps1 -DryRun

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\workflows\windows\uninstall_tasks.ps1
#>
[CmdletBinding()]
param(
    [switch]$DryRun
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# 控制台输出编码：只切本进程，避免中文摘要在 Windows PowerShell 5.1 里乱码。
try {
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $OutputEncoding = $utf8
    [Console]::OutputEncoding = $utf8
} catch {
    # 输出被重定向或宿主不支持改代码页时忽略。
}

$TaskNames = @(
    'ShadowPM Feishu Bot',
    'ShadowPM Digest Morning',
    'ShadowPM Digest Evening'
)
$WrapperNames = @(
    'run_feishu_bot.cmd',
    'run_digest_morning.cmd',
    'run_digest_evening.cmd'
)

try {
    $RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
    $hasModule = $null -ne (Get-Command -Name 'Get-ScheduledTask' -ErrorAction SilentlyContinue)

    $removed = 0
    $missing = 0
    $failed = 0
    $details = @()

    foreach ($name in $TaskNames) {
        if ($hasModule) {
            $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            $exists = $null -ne $task
        } else {
            & schtasks.exe '/Query' '/TN' $name 2>$null | Out-Null
            $exists = ($LASTEXITCODE -eq 0)
        }

        if (-not $exists) {
            $missing = $missing + 1
            $details += ('  [不存在] ' + $name)
            continue
        }
        if ($DryRun) {
            $details += ('  [将删除] ' + $name)
            continue
        }
        try {
            if ($hasModule) {
                Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction Stop
            } else {
                & schtasks.exe '/Delete' '/TN' $name '/F' | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw ('schtasks /Delete 退出码 ' + $LASTEXITCODE)
                }
            }
            $removed = $removed + 1
            $details += ('  [已删除] ' + $name)
        } catch {
            $failed = $failed + 1
            $details += ('  [失败]   ' + $name + '：' + $_.Exception.Message)
        }
    }

    # 清理 schtasks 回退路径留下的包装脚本（logs\ 已被 .gitignore 忽略）。
    foreach ($wrapper in $WrapperNames) {
        $wrapperPath = Join-Path $RepoRoot ('logs\' + $wrapper)
        if (-not (Test-Path -LiteralPath $wrapperPath)) { continue }
        if ($DryRun) {
            $details += ('  [将删除] logs\' + $wrapper)
            continue
        }
        try {
            Remove-Item -LiteralPath $wrapperPath -Force -ErrorAction Stop
            $details += ('  [已删除] logs\' + $wrapper)
        } catch {
            $failed = $failed + 1
            $details += ('  [失败]   logs\' + $wrapper + '：' + $_.Exception.Message)
        }
    }

    Write-Host ''
    Write-Host 'ShadowPM 任务计划卸载结果：'
    foreach ($line in $details) {
        Write-Host $line
    }
    Write-Host ('合计：删除 ' + $removed + ' 个任务，未安装 ' + $missing + ' 个，失败 ' + $failed + ' 个')
    if ($DryRun) {
        Write-Host '（干跑模式：以上只是将要执行的动作，实际未改动任何东西）'
    }
    Write-Host ''
    Write-Host '核对：Get-ScheduledTask | Where-Object TaskName -like "ShadowPM*"'
    Write-Host '日志与运行数据保留在 logs\，需要时手工删除。'

    if ($failed -gt 0) {
        Write-Host ''
        Write-Host '有任务删除失败：若提示拒绝访问，多半是任务由管理员注册或正在运行，'
        Write-Host '先在任务计划程序里结束它，或用管理员身份重跑本脚本。'
        exit 1
    }
    exit 0
} catch {
    Write-Host ('卸载过程出错：' + $_.Exception.Message)
    exit 1
}
