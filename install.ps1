[CmdletBinding()]
param(
    [switch]$EnableRecovery,
    [switch]$NoStart,
    [switch]$ValidateOnly
)

$ErrorActionPreference = 'Stop'
$TaskName = 'CampusNetGuard'
$KeeperName = 'CampusNetGuardKeeper'
$Root = $PSScriptRoot
$Venv = Join-Path $Root '.venv'
. (Join-Path $Root 'runtime.ps1')
$Runtime = Get-CampusNetRuntime -Root $Root
$Python = $Runtime.Cli
$Main = Join-Path $Root 'main.py'
$Launcher = Join-Path $Root 'launch.ps1'
$KeeperScript = Join-Path $Root 'keeper.ps1'
$Required = @($Launcher, $KeeperScript)
if (-not $Runtime.Packaged) { $Required += $Main }
if (@($Required | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) }).Count) {
    throw 'The CampusNetGuard launch files are missing.'
}

if (-not $Runtime.Packaged -and -not $ValidateOnly -and -not (Test-Path -LiteralPath $Python -PathType Leaf)) {
    $launcher = Get-Command py -ErrorAction SilentlyContinue
    if ($launcher) {
        & $launcher.Source -3 -m venv $Venv
    } else {
        & (Get-Command python -ErrorAction Stop).Source -m venv $Venv
    }
    if ($LASTEXITCODE -ne 0) { throw 'Virtual environment creation failed.' }
}

if (-not $Runtime.Packaged -and -not $ValidateOnly) {
    & $Python -B -c 'import pystray; from PIL import Image'
    if ($LASTEXITCODE -ne 0) {
        & $Python -m pip install --disable-pip-version-check -r (Join-Path $Root 'requirements.txt')
        if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed.' }
    }
    & $Python -B -m pip check
    if ($LASTEXITCODE -ne 0) { throw 'Dependency validation failed.' }
}
$Prefix = $Runtime.Prefix
& $Runtime.Cli @Prefix --package-check
if ($LASTEXITCODE -ne 0) { throw 'CampusNetGuard runtime validation failed.' }
if ($ValidateOnly) { return }
# Validate the existing settings before changing or restarting scheduled tasks.
& $Runtime.Cli @Prefix --status | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'CampusNetGuard configuration validation failed.' }

$User = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$PowerShell = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
$Arg = '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $Launcher + '"'
if (-not $EnableRecovery) { $Arg += ' -Observe' }
$Action = New-ScheduledTaskAction -Execute $PowerShell -Argument $Arg -WorkingDirectory $Root
$Trigger = New-ScheduledTaskTrigger -AtLogOn -User $User
$Trigger.Delay = 'PT15S'
$Principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
$Options = @{
    StartWhenAvailable = $true
    AllowStartIfOnBatteries = $true
    DontStopIfGoingOnBatteries = $true
    MultipleInstances = 'IgnoreNew'
    RestartCount = 3
    RestartInterval = (New-TimeSpan -Minutes 1)
    ExecutionTimeLimit = ([TimeSpan]::Zero)
}
$Settings = New-ScheduledTaskSettingsSet @Options

$OldTask = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
$OldKeeper = Get-ScheduledTask -TaskName $KeeperName -TaskPath '\' -ErrorAction SilentlyContinue
foreach ($Existing in @($OldTask, $OldKeeper)) {
    if ($Existing -and $Existing.Actions[0].WorkingDirectory -ne $Root) { throw 'Existing task belongs to a different installation.' }
}
$TaskParams = @{
    TaskName = $TaskName; TaskPath = '\'; Action = $Action; Trigger = $Trigger; Principal = $Principal
    Settings = $Settings; Description = 'CampusNetGuard WLAN monitor'; Force = $true; ErrorAction = 'Stop'
}
$KeeperAction = New-ScheduledTaskAction -Execute $PowerShell -WorkingDirectory $Root -Argument (
    '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $KeeperScript + '"'
)
$KeeperParams = $TaskParams.Clone()
$KeeperParams.TaskName = $KeeperName
$KeeperParams.Action = $KeeperAction
$KeeperParams.Description = 'CampusNetGuard independent launcher monitor'
$DataDir = Join-Path $env:ProgramData 'CampusNetGuard'
[void][IO.Directory]::CreateDirectory($DataDir)
$Maintenance = Join-Path $DataDir 'maintenance.flag'
$StateFile = Join-Path $DataDir 'state.json'
[IO.File]::WriteAllText($Maintenance, 'upgrade')
function Get-ExistingWorker {
    if (-not (Test-Path -LiteralPath $StateFile)) { return $null }
    $Last = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
    if (-not $Last.pid) { return $null }
    $Worker = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$Last.pid)"
    if ((Test-CampusNetWorker -Runtime $Runtime -Process $Worker) -and $Worker.CommandLine -match '--launch-token\s') {
        return [pscustomobject]@{ Process = $Worker; Busy = $Last.in_repair -eq $true }
    }
}
try {
    $Deadline = (Get-Date).AddSeconds(60)
    $Worker = Get-ExistingWorker
    while ($Worker -and $Worker.Busy) {
        if ((Get-Date) -ge $Deadline) { throw 'An active network repair is still running. Upgrade deferred.' }
        Start-Sleep -Seconds 1
        $Worker = Get-ExistingWorker
    }
    Register-ScheduledTask @TaskParams | Out-Null
    Register-ScheduledTask @KeeperParams | Out-Null
    foreach ($Existing in @($OldKeeper, $OldTask)) {
        if ($Existing -and $Existing.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $Existing.TaskName -TaskPath '\' -ErrorAction Stop
            $Deadline = (Get-Date).AddSeconds(10)
            while ((Get-ScheduledTask -TaskName $Existing.TaskName -TaskPath '\').State -eq 'Running') {
                if ((Get-Date) -ge $Deadline) { throw 'Prior task instance is still running.' }
                Start-Sleep -Milliseconds 250
            }
        }
    }
    $Worker = Get-ExistingWorker
    if ($Worker) { Stop-Process -Id $Worker.Process.ProcessId -Force -ErrorAction Stop }
} finally {
    Remove-Item -LiteralPath $Maintenance -Force
}
if (-not $NoStart) { Start-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop }
$Task = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
[pscustomobject]@{
    Name = $Task.TaskName
    State = $Task.State
    Mode = $(if ($EnableRecovery) { 'Automatic' } else { 'Observe' })
    RunLevel = $Task.Principal.RunLevel
    RestartCount = $Task.Settings.RestartCount
    RestartInterval = $Task.Settings.RestartInterval
    LoginDelay = $Task.Triggers[0].Delay
    Keeper = $KeeperName
}

