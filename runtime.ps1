function Get-CampusNetRuntime {
    param([Parameter(Mandatory)][string]$Root)

    $binary = Join-Path $Root 'CampusNetGuard.exe'
    if (Test-Path -LiteralPath $binary -PathType Leaf) {
        return [pscustomobject]@{ Cli = $binary; Background = $binary; Prefix = @(); Packaged = $true }
    }
    return [pscustomobject]@{
        Cli = Join-Path $Root '.venv\Scripts\python.exe'
        Background = Join-Path $Root '.venv\Scripts\pythonw.exe'
        Prefix = @('-B', (Join-Path $Root 'main.py'))
        Packaged = $false
    }
}

function Test-CampusNetWorker {
    param([Parameter(Mandatory)]$Runtime, $Process)
    if (-not $Process) { return $false }
    if ($Runtime.Packaged) {
        return $Process.ExecutablePath -eq $Runtime.Background
    }
    $entry = $Runtime.Prefix[1]
    $pattern = '(?:^|\s)"?' + [regex]::Escape($entry) + '"?(?=\s|$)'
    return $Process.Name -eq 'pythonw.exe' -and [bool]($Process.CommandLine -match $pattern)
}
