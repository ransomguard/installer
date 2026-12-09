$ErrorActionPreference = 'Stop'
$filter = 'Anti_Ransom_FsFilter'
function Get-DriverState {
    (Get-CimInstance Win32_SystemDriver -Filter "Name='Anti_Ransom_FsFilter'" -ErrorAction Stop).State
}
function Test-CInstance {
    $lines = & fltmc.exe instances -v C:
    if ($LASTEXITCODE -ne 0) {
        $lines | Out-Host
        throw "Cannot query instances on C: (exit $LASTEXITCODE)"
    }
    $matchesFound = @($lines | Where-Object { $_ -match '^\s*Anti_Ransom_FsFilter\s+' })
    $matchesFound | Out-Host
    return ($matchesFound.Count -gt 0)
}
try {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Right-click CHECK.CMD and run as administrator.'
    }
    Write-Host "Computer: $env:COMPUTERNAME   Time: $(Get-Date -Format s)"
    $state = Get-DriverState
    if (-not $state) { throw 'Installed driver not found.' }
    Write-Host "Initial driver state: $state"
    if ($state -ne 'Running') {
        & fltmc.exe load $filter
        if ($LASTEXITCODE -ne 0) { throw "Filter load failed (exit $LASTEXITCODE)" }
    }
    if (-not (Test-CInstance)) {
        Write-Host 'Attaching filter to C:'
        & fltmc.exe attach $filter C:
        if ($LASTEXITCODE -ne 0) { throw "Filter attach failed (exit $LASTEXITCODE)" }
    }
    $state = Get-DriverState
    Write-Host "Final driver state: $state"
    $attached = Test-CInstance
    if ($state -ne 'Running' -or -not $attached) { throw 'Final verification failed.' }
    Write-Host 'PASS - driver running and attached to C:'
} catch {
    Write-Host "FAIL - $_"
    exit 1
}
