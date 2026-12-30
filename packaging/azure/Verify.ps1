$ErrorActionPreference='Stop'
$root="$env:ProgramFiles\WinLock"
$setup="$env:ProgramFiles\WinLockAzure\WinLock-Setup.exe"
$control="$root\control.exe"
$limit=[datetime]::UtcNow.AddMinutes(4)
while (Get-ScheduledTask -TaskName WinLockFirstBoot -ErrorAction SilentlyContinue) {
    if ([datetime]::UtcNow -gt $limit) { Get-ScheduledTaskInfo WinLockFirstBoot; throw 'First boot incomplete' }
    Start-Sleep 5
}
if (!(Test-Path "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\WinLock.lnk")) {throw 'Shortcut missing'}
if (!(Test-Path "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe")) {throw 'WebView2 missing'}
if ((Start-Process -FilePath $setup -ArgumentList 'verify' -Wait -PassThru).ExitCode -ne 0) {throw 'Setup verification failed'}
$version = & $control version
if ($LASTEXITCODE -or $version -ne "0.32.9") { throw 'Version mismatch' }
$service = Get-CimInstance Win32_Service -Filter "Name='WinLock'"
if ($service.State -ne 'Running' -or $service.StartName -ne 'NT AUTHORITY\LocalService') {
    throw 'Expected WinLock running as LocalService'
}
function Read-WinLockSample {
    $report = & $control export | ConvertFrom-Json
    if ($LASTEXITCODE -or !$report.Latest.Host -or $report.Latest.Sequence -lt 1) {
        throw 'No valid observation'
    }
    return $report.Latest
}
$first = Read-WinLockSample
$deadline = [datetime]::UtcNow.AddSeconds(150)
do {
    Start-Sleep -Seconds 2
    $next = Read-WinLockSample
    if ([datetime]::UtcNow -gt $deadline) { throw 'No new observation within 150 seconds' }
} until ($next.Sequence -gt $first.Sequence -and [datetime]$next.At -gt [datetime]$first.At)
if (!$next.Processes.Count -or @($next.Drivers.PSObject.Properties).Count -lt 1 -or !$next.Cursor -or
    $null -eq $next.Network -or $next.Files.PSObject.Properties.Name.Count -lt 3) {
    throw 'Incomplete process, driver, event, network or file inventory'
}
$audit = & $control audit | ConvertFrom-Json
if ($LASTEXITCODE -or $audit.Count -lt 2) { throw 'Evidence audit failed' }
Write-Output "PASS WinLock $version package, service and evidence sequences $($first.Sequence) to $($next.Sequence)"
