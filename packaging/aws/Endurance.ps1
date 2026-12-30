$ErrorActionPreference='Stop'
$root="$env:ProgramFiles\WinLock"
$control="$root\control.exe"
$guide="$env:ProgramFiles\WinLockEC2\Set-WinLockAudit.ps1"
$state="$root\secrets\audit-settings.json"
if (Test-Path $state) {throw 'Unexpected audit backup'}
$stats=[ordered]@{Checks=0;MaxWorkingMB=0;MaxPrivateMB=0;MaxHandles=0;MaxAge=0;First=0;Last=0;Subscribed=0;Issues=0}
try {
    & $guide -Action Enable -Approve
    if (!(Test-Path $state)) {throw 'Audit not enabled'}
    Start-Sleep 45
    $watch=[Diagnostics.Stopwatch]::StartNew()
    $lastProgress=0
    $start=$null
    while ($true) {
        $svc=Get-CimInstance Win32_Service -Filter "Name='WinLock'"
        if ($svc.State -ne 'Running' -or $svc.StartName -ne 'NT AUTHORITY\LocalService') {throw 'Unexpected service state'}
        $p=Get-Process -Id $svc.ProcessId
        if (!$start) {$start=$p.StartTime}
        if ($p.StartTime -ne $start) {throw 'Service restarted'}
        $sample=(& $control export | ConvertFrom-Json).Latest
        if ($LASTEXITCODE -or !$sample.Sequence -or !$sample.Processes.Count) {throw 'No valid inventory'}
        $age=([datetime]::UtcNow-([datetimeoffset]$sample.At).UtcDateTime).TotalSeconds
        if ($age -lt -5 -or $age -gt 150) {throw 'Stale evidence'}
        if ($sample.Sequence -lt $stats.Last) {throw 'Sequence regression'}
        if ($sample.Sequence -gt $stats.Last) {$lastProgress=$watch.Elapsed.TotalSeconds}
        if ($watch.Elapsed.TotalSeconds-$lastProgress -gt 150) {throw 'Stalled collection'}
        if (!$stats.First) {$stats.First=$sample.Sequence}
        $stats.Last=$sample.Sequence
        $stats.Checks++
        if ($sample.Activity.Security -eq 'Subscribed') {$stats.Subscribed++}
        if ($sample.Activity.Dropped -or $sample.Activity.Gaps) {throw 'Reported activity loss'}
        if (@($sample.Issues | Where-Object {$_}).Count) {$stats.Issues++}
        $stats.MaxWorkingMB=[math]::Max([double]$stats.MaxWorkingMB,[math]::Round($p.WorkingSet64/1MB,1))
        $stats.MaxPrivateMB=[math]::Max([double]$stats.MaxPrivateMB,[math]::Round($p.PrivateMemorySize64/1MB,1))
        $stats.MaxHandles=[math]::Max([int]$stats.MaxHandles,$p.HandleCount)
        $stats.MaxAge=[math]::Max([double]$stats.MaxAge,[math]::Round($age,1))
        if ($stats.Checks%10 -eq 1 -or $watch.Elapsed.TotalSeconds -ge 7200) {
            $audit=& $control audit | ConvertFrom-Json
            if ($LASTEXITCODE -or $audit.Count -lt 2) {throw 'Evidence audit failed'}
            $stats.Elapsed=[int]$watch.Elapsed.TotalSeconds
            $stats | ConvertTo-Json -Compress | Tee-Object -FilePath "$env:ProgramFiles\WinLockEC2\lab-status.json"
        }
        if ($watch.Elapsed.TotalSeconds -ge 7200) {break}
        Start-Sleep 60
    }
    if ($stats.Checks -lt 110 -or $stats.Subscribed -lt ($stats.Checks-1) -or $stats.Last -le $stats.First) {throw 'Insufficient coverage'}
} finally {
    if (Test-Path $state) {& $guide -Action Restore -Approve}
}
if ((Test-Path $state) -or (Get-Service WinLock).Status -ne 'Running') {throw 'Audit restoration failed'}
Write-Output 'PASS two hours and audit restoration'
