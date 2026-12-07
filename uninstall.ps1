[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$PurgeData,
    [switch]$RemoveLegacyCredential
)

$ErrorActionPreference = 'Stop'
$TaskName = 'CampusNetGuard'
$Keeper = Join-Path $PSScriptRoot 'keeper.ps1'
$Main = Join-Path $PSScriptRoot 'main.py'
$Launcher = Join-Path $PSScriptRoot 'launch.ps1'
$Python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
$DataDir = Join-Path $env:ProgramData 'CampusNetGuard'
$Task = Get-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction SilentlyContinue
$KeeperTask = Get-ScheduledTask -TaskName 'CampusNetGuardKeeper' -TaskPath '\' -ErrorAction SilentlyContinue

if ($KeeperTask) {
    if ($KeeperTask.Actions[0].WorkingDirectory -ne $PSScriptRoot -or -not $KeeperTask.Actions[0].Arguments.Contains('"' + $Keeper + '"')) {
        throw 'The keeper task points to a different installation.'
    }
    if ($PSCmdlet.ShouldProcess('\CampusNetGuardKeeper', 'Disable and unregister the keeper task')) {
        Disable-ScheduledTask -TaskName 'CampusNetGuardKeeper' -TaskPath '\' -ErrorAction Stop | Out-Null
        if ($KeeperTask.State -eq 'Running') {
            Stop-ScheduledTask -TaskName 'CampusNetGuardKeeper' -TaskPath '\' -ErrorAction Stop
        }
        Unregister-ScheduledTask -TaskName 'CampusNetGuardKeeper' -TaskPath '\' -Confirm:$false -ErrorAction Stop
    }
}

if ($Task) {
    $Action = $Task.Actions[0]
    if (
        $Action.WorkingDirectory -ne $PSScriptRoot -or
        (-not $Action.Arguments.Contains('"' + $Main + '"') -and -not $Action.Arguments.Contains('"' + $Launcher + '"'))
    ) {
        throw 'The task action points to a different installation.'
    }
    if ($PSCmdlet.ShouldProcess("\$TaskName", 'Stop and unregister the scheduled task')) {
        if ($Task.State -eq 'Running') {
            Stop-ScheduledTask -TaskName $TaskName -TaskPath '\' -ErrorAction Stop
        }
        Unregister-ScheduledTask -TaskName $TaskName -TaskPath '\' -Confirm:$false -ErrorAction Stop
    }
}

# Match this checkout only when a manually started background process is present.
$escapedMain = [regex]::Escape($Main)
$entryPattern = '(?:^|\s)(?:"' + $escapedMain + '"|' + $escapedMain + ')(?=\s|$)'
$Processes = Get-CimInstance Win32_Process -Filter "Name='pythonw.exe'" |
    Where-Object { $_.CommandLine -and $_.CommandLine -match $entryPattern }
foreach ($Process in $Processes) {
    if ($PSCmdlet.ShouldProcess("PID $($Process.ProcessId)", 'Stop this CampusNetGuard background process')) {
        Stop-Process -Id $Process.ProcessId -ErrorAction Stop
    }
}

if ($RemoveLegacyCredential -and $PSCmdlet.ShouldProcess('Windows Credential Manager', 'Remove the legacy web portal credential')) {
    if (-not (Test-Path -LiteralPath $Python -PathType Leaf)) { throw 'The project Python executable is missing.' }
    & $Python -B $Main --clear-cred
    if ($LASTEXITCODE -ne 0) { throw 'Legacy credential removal failed.' }
}

if ($PurgeData -and (Test-Path -LiteralPath $DataDir -PathType Container)) {
    $Expected = [IO.Path]::GetFullPath($DataDir)
    $Item = Get-Item -LiteralPath $Expected -Force
    if ($Item.FullName -ne $Expected -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'The application data path could not be verified.'
    }
    if ($PSCmdlet.ShouldProcess($Expected, 'Delete the CampusNetGuard settings and evidence')) {
        Remove-Item -LiteralPath $Expected -Recurse -Force -ErrorAction Stop
    }
}

