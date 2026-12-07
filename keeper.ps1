$ErrorActionPreference = 'Stop'
$DataDir = Join-Path $env:ProgramData 'CampusNetGuard'
$Service = New-Object -ComObject Schedule.Service
$Service.Connect()
$Folder = $Service.GetFolder('\')
while ($true) {
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'maintenance.flag')) -and
        -not (Test-Path -LiteralPath (Join-Path $DataDir 'stopped.flag'))) {
        $MainTask = $Folder.GetTask('CampusNetGuard')
        if ($MainTask.State -eq 3) {
            $null = $MainTask.Run($null)
        }
    }
    Start-Sleep -Seconds 4
}

