# Disposable lab only. Run through scripts/soak.py in the isolated soak stack.
$ErrorActionPreference='Stop'
if ($env:WINLOCK_SOAK_STACK -notmatch '^winlock-lab-soak-[0-9]{14}$') { throw 'Missing soak stack' }
Set-Location C:\WinLockLab
$root=Join-Path $env:ProgramFiles 'WinLock'
$control=Join-Path $root 'control.exe'
$report=Join-Path $PWD 'soak-summary.json'
$preview=$env:WINLOCK_SHORT_RUN -eq 'yes'
if (!$preview -and (Test-Path $report)) {throw 'Soak already started'}
if ($preview) {$report=Join-Path $PWD 'short-summary.json'}
Import-Module AWS.Tools.CloudFormation
$null=Get-Command Send-CFNResourceSignal
function Send-Checkpoint($name) {
    for ($tryNumber=1;$tryNumber -le 3;$tryNumber++) {
        try {
            Send-CFNResourceSignal -StackName $env:WINLOCK_SOAK_STACK -LogicalResourceId $name -Status SUCCESS -UniqueId 'WinLock' -Region us-east-1 | Out-Null
            return
        } catch {
            if ($tryNumber -eq 3) {throw}
            Start-Sleep 15
        }
    }
}
function Verify-History {
    $history=& $control audit | ConvertFrom-Json
    if ($LASTEXITCODE -or $history.Count -lt 1) {throw 'Evidence verification failed'}
    return $history.Count
}
function Invoke-Workload {
    $env:WINLOCK_SMOKE='1'
    $env:WINLOCK_REQUIRE_AUDIT='1'
    $env:WINLOCK_SNAPSHOT_SMOKE='1'
    $result=& .\dashboard.test.exe '-test.run' 'TestNativeActivity|TestDesktopSnapshot' '-test.timeout' 45s
    if ($LASTEXITCODE -or $result -notcontains 'PASS') {throw 'Strict activity or dashboard check failed'}
}
function Read-Metrics {
    $service=Get-CimInstance Win32_Service -Filter "Name='WinLock'"
    if ($service.State -ne 'Running' -or $service.StartName -ne 'NT AUTHORITY\LocalService') {throw 'Unexpected service state'}
    $agent=Get-Process -Id $service.ProcessId
    $sample=(& $control export | ConvertFrom-Json).Latest
    if ($LASTEXITCODE -or !$sample.Sequence) {throw 'Observation unavailable'}
    $age=([datetime]::UtcNow-([datetimeoffset]$sample.At).UtcDateTime).TotalSeconds
    if ($age -lt -5 -or $age -gt 150) {throw 'Invalid observation time'}
    return [ordered]@{
        Sequence=[long]$sample.Sequence
        Started=$agent.StartTime.ToUniversalTime().ToString('o')
        CPUSeconds=[math]::Round($agent.CPU,3)
        WorkingBytes=$agent.WorkingSet64
        PrivateBytes=$agent.PrivateMemorySize64
        Handles=$agent.HandleCount
        DatabaseBytes=(Get-Item "$root\data\observe.db").Length
        Issues=@($sample.Issues | Where-Object {$_}).Count
        Dropped=$sample.Activity.Dropped
        Gaps=$sample.Activity.Gaps
        Subscribed=($sample.Activity.Security -eq 'Subscribed')
    }
}
$clock=[Diagnostics.Stopwatch]::StartNew()
$limit=if ($preview) {70} else {86400}
$period=if ($preview) {35} else {60}
$r=[ordered]@{
    Version=(& $control version)
    InstallerSHA256=(Get-FileHash .\WinLock-Setup.exe).Hash
    StartUTC=[datetime]::UtcNow.ToString('o')
    State='Running'
    Checks=0
    Workloads=0
    WarningSamples=0
    MaximumWorkingBytes=0
    MaximumPrivateBytes=0
    MaximumHandles=0
    First=$null
    Last=$null
    Checkpoints=0
}
function Save-Summary {
    $r.ElapsedSeconds=[int]$clock.Elapsed.TotalSeconds
    $r.UpdatedUTC=[datetime]::UtcNow.ToString('o')
    $r | ConvertTo-Json -Depth 4 -Compress | Set-Content -Encoding UTF8 "$report.tmp"
    Move-Item "$report.tmp" $report -Force
}
try {
    $nextHour=0
    $lastSequence=0
    do {
        $elapsed=$clock.Elapsed.TotalSeconds
        $m=Read-Metrics
        if (!$r.First) {$r.First=$m; $advanced=$elapsed}
        if ($m.Started -ne $r.First.Started) {throw 'Unexpected service restart'}
        if ($m.Sequence -lt $lastSequence) {throw 'Sequence regressed'}
        if ($m.Sequence -gt $lastSequence) {
            $advanced=$elapsed
            if ($m.Issues -or $m.Gaps -or $m.Dropped -or !$m.Subscribed) {$r.WarningSamples++}
        } elseif ($elapsed-$advanced -gt 150) {throw 'Collection stalled'}
        $lastSequence=$m.Sequence
        $r.Last=$m
        $r.Checks++
        foreach ($key in 'WorkingBytes','PrivateBytes','Handles') {
            if ($m[$key] -gt $r["Maximum$key"]) {$r["Maximum$key"]=$m[$key]}
        }
        if (!$preview -and $r.Checkpoints -eq 0 -and $elapsed -ge 28800) {Send-Checkpoint 'Deadline';$r.Checkpoints++}
        if (!$preview -and $r.Checkpoints -eq 1 -and $elapsed -ge 57600) {Send-Checkpoint 'SecondWindow';$r.Checkpoints++}
        if ($elapsed -ge $nextHour) {
            $r.HistoryCount=Verify-History
            Invoke-Workload
            $r.Workloads++
            $nextHour+=3600
            Write-Output "Check $($r.Checks) sequence $lastSequence CPU seconds $($m.CPUSeconds) working bytes $($m.WorkingBytes) warnings $($r.WarningSamples)"
        }
        Save-Summary
        if ($elapsed -ge $limit) {break}
        Start-Sleep -Milliseconds ([math]::Max(1,[int](1000*([math]::Min($limit,$elapsed+$period)-$clock.Elapsed.TotalSeconds))))
    } while ($true)
    if ($r.Last.Sequence -le $r.First.Sequence) {throw 'No new observations'}
    $r.HistoryCount=Verify-History
    $r.State=if ($r.WarningSamples) {'Review'} else {'Passed'}
} catch {
    $r.State='Failed'
    $r.Failure=$_.Exception.Message
    throw
} finally {
    Save-Summary
    Get-Content $report -Raw
    if (!$preview) {shutdown.exe /s /t 180 /c 'End of disposable WinLock test'}
}
