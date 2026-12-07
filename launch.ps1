[CmdletBinding()]
param([switch]$Observe)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'runtime.ps1')
$Runtime = Get-CampusNetRuntime -Root $PSScriptRoot
$PrefixArgs = @($Runtime.Prefix | ForEach-Object { '"' + $_ + '"' })
$DataDir = Join-Path $env:ProgramData 'CampusNetGuard'
$Stopped = Join-Path $DataDir 'stopped.flag'
if (Test-Path -LiteralPath $Stopped) { Remove-Item -LiteralPath $Stopped -Force }
$Scheduler = New-Object -ComObject Schedule.Service
$Scheduler.Connect()
$TaskFolder = $Scheduler.GetFolder('\')
$Failures = 0
while ($Failures -lt 3) {
    $RunId = [Guid]::NewGuid().ToString('N')
    $ExitMarker = Join-Path $DataDir "exit-$RunId.marker"
    $ChildArguments = ($PrefixArgs + @('--launch-token', $RunId, '--supervisor-pid', $PID)) -join ' '
    if ($Observe) { $ChildArguments += ' --observe' }
    $Started = Get-Date
    $Child = Start-Process -FilePath $Runtime.Background -ArgumentList $ChildArguments -WorkingDirectory $PSScriptRoot -WindowStyle Hidden -PassThru
    while (-not $Child.WaitForExit(4000)) {
        if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'maintenance.flag'))) {
            try {
                $Keeper = $TaskFolder.GetTask('CampusNetGuardKeeper')
                if ($Keeper.State -eq 3) { $null = $Keeper.Run($null) }
            } catch {
                # A temporary Task Scheduler error must not exit a healthy worker.
            }
        }
    }
    if (Test-Path -LiteralPath $ExitMarker -PathType Leaf) {
        Remove-Item -LiteralPath $ExitMarker -Force -ErrorAction Stop
        [IO.File]::WriteAllText($Stopped, 'intentional')
        exit 0
    }
    if ($Child.ExitCode -eq 3) { exit 0 }
    if ($Child.ExitCode -eq 78) {
        [IO.File]::WriteAllText($Stopped, 'Invalid or unreadable config.json. Correct it and start the scheduled task.')
        exit 0
    }
    if (((Get-Date) - $Started).TotalMinutes -ge 10) { $Failures = 0 }
    $Failures++
    if ($Failures -lt 3) { Start-Sleep -Seconds (5 * $Failures) }
}
[IO.File]::WriteAllText($Stopped, 'Three rapid exits. Inspect guard.log, then start the scheduled task.')
exit 0

