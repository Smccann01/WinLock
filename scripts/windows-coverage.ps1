#Requires -Version 5.1
#Requires -RunAsAdministrator
# Disposable Windows lab only. No production policy changes or live response.
param([Parameter(Mandatory=$true)][string]$ConfirmLab)
$ErrorActionPreference='Stop'
if ($ConfirmLab -cne $env:COMPUTERNAME -or $env:WINLOCK_LAB_STACK -notmatch '^winlock-lab-coverage-[0-9]{14}$') {throw 'Confirm the disposable lab'}
Set-Location C:\WinLockLab
$root=Join-Path $env:ProgramFiles 'WinLock'
$ctl=Join-Path $root 'control.exe'
$state=Join-Path $root 'secrets\audit-settings.json'
$csv=Join-Path $PWD 'coverage.csv'
if ((Test-Path $state) -or (Test-Path "$root\secrets\live.json") -or (Test-Path $csv)) {throw 'Expected fresh observation-only lab'}
.\Qualify.ps1 -Stage Signatures
function Get-Baseline {
    $xml=[xml](& wevtutil.exe gl Security /f:xml)
    if ($LASTEXITCODE -or !$xml.channel.channelAccess) {throw 'Missing Security ACL'}
    $mode=[int](Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WinLock').ServiceSidType
    $policy=foreach ($id in '922B','922C','9226') {
        $lines=& auditpol.exe /get "/subcategory:{0CCE$id-69AE-11D9-BED3-505054503030}" /r
        if ($LASTEXITCODE -or !$lines) {throw 'Missing audit policy'}
        $lines
    }
    return @($mode,$xml.channel.channelAccess,($policy -join '|')) -join ';'
}
function Test-Workload {
    $env:WINLOCK_SMOKE='1'
    $env:WINLOCK_REQUIRE_AUDIT='1'
    $lines=& .\dashboard.test.exe '-test.v' '-test.run=^TestNativeActivity$' '-test.timeout=45s'
    $code=$LASTEXITCODE
    $lines
    if ($code -or !($lines -match '^--- PASS: TestNativeActivity ') -or !($lines -match 'Captured 4 of 4')) {throw 'Incomplete monitored workload'}
}
$baseline=Get-Baseline
$prior=$null
$last=0
$advanced=0
$failures=0
$checks=0
$workloads=0
try {
    .\Set-WinLockAudit.ps1 -Action Enable -Approve
    'Seconds,UTC,PID,Sequence,AgeSec,WorkingSet,Private,Handles,CPUms,DBBytes,Issues,Read,Subscription,Directory,Gaps,Dropped' | Set-Content $csv -Encoding ascii
    $clock=[Diagnostics.Stopwatch]::StartNew()
    Write-Output "Start $([datetime]::UtcNow.ToString('o'))"
    for ($i=0;$i -le 120;$i++) {
        $delay=$i*60000-$clock.ElapsedMilliseconds
        if ($delay -gt 0) {Start-Sleep -Milliseconds $delay}
        try {
            $svc=Get-CimInstance Win32_Service -Filter "Name='WinLock'"
            if ($svc.State -ne 'Running' -or $svc.StartName -ne 'NT AUTHORITY\LocalService') {throw 'Service unavailable or identity changed'}
            $proc=Get-Process -Id $svc.ProcessId
            $s=(& $ctl export | ConvertFrom-Json).Latest
            if ($LASTEXITCODE -or !$s.Sequence) {throw 'Missing service observation'}
            $now=[datetime]::UtcNow
            $elapsed=[math]::Round($clock.Elapsed.TotalSeconds,2)
            $age=[math]::Round(($now-([datetimeoffset]$s.At).UtcDateTime).TotalSeconds,2)
            if (!$prior) {$prior=$proc.StartTime}
            if ($s.Sequence -gt $last) {$advanced=$elapsed}
            $a=$s.Activity
            $issues=@($s.Issues | Where-Object {$_}).Count
            $row=@($elapsed,$now.ToString('HH:mm:ss'),$proc.Id,$s.Sequence,$age,$proc.WorkingSet64,$proc.PrivateMemorySize64,$proc.Handles,[math]::Round($proc.CPU*1000),(Get-Item "$root\data\observe.db").Length,$issues,$s.SecurityRead,$a.Security,$a.Directory,[int]$a.Gaps,[int]$a.Dropped) -join ','
            Add-Content $csv $row -Encoding ascii
            if ($i%15 -eq 0) {Write-Output $row}
            if ($proc.StartTime -ne $prior -or $age -gt 150 -or $age -lt -5 -or $s.Sequence -lt $last -or $elapsed-$advanced -gt 150 -or $elapsed-$i*60 -gt 45) {throw 'Process, timing or sequence fault'}
            $last=$s.Sequence
            if ($s.SecurityRead -ne 'Available' -or $a.Security -ne 'Subscribed' -or $a.Directory -ne 'Watching' -or $a.Gaps -or $a.Dropped -or $issues) {throw "Coverage fault $row"}
            if ($i%30 -eq 0) {
                $audit=& $ctl audit | ConvertFrom-Json
                if ($LASTEXITCODE -or !$audit.Count) {throw 'Audit failed'}
                Write-Output "Audit $i count $($audit.Count)"
                Test-Workload
                $workloads++
            }
            $checks++
        } catch {
            $failures++
            "Check $i failed $($_.Exception.Message)" | Tee-Object -FilePath coverage-errors.log -Append
            if ($failures -ge 3) {throw 'Three failed checks, stopping for review'}
        }
    }
    "End $([datetime]::UtcNow.ToString('o')) elapsed $($clock.Elapsed.TotalSeconds) checks $checks workloads $workloads failures $failures"
    if ($failures -or $clock.Elapsed.TotalSeconds -lt 7200 -or $checks -ne 121 -or $workloads -ne 5) {throw 'Coverage endurance failed'}
} finally {
    if (Test-Path $state) {.\Set-WinLockAudit.ps1 -Action Restore -Approve}
    if ((Test-Path $state) -or (Get-Baseline) -cne $baseline -or (Get-Service WinLock).Status -ne 'Running') {throw 'Audit restoration mismatch'}
    'Verified original channel ACL, service SID mode, all three audit categories and running service'
}
'PASS two hours of audited service coverage'
