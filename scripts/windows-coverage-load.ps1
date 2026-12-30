#Requires -Version 5.1
#Requires -RunAsAdministrator
# Companion to windows-coverage.ps1 on the isolated routed lab only.
param([Parameter(Mandatory=$true)][string]$ConfirmLab)
$ErrorActionPreference='Stop'
if ($ConfirmLab -cne $env:COMPUTERNAME -or $env:WINLOCK_LAB_STACK -notmatch '^winlock-lab-coverage-[0-9]{14}$') {throw 'Unconfirmed disposable lab'}
Set-Location C:\WinLockLab
$root=Join-Path $env:ProgramFiles 'WinLock'
$ctl=Join-Path $root 'control.exe'
$first=Import-Csv coverage.csv | Select-Object -First 1
if (!$first -or !$first.PID -or !(Test-Path "$root\secrets\audit-settings.json")) {throw 'No audited run'}
$before=[Diagnostics.Stopwatch]::StartNew()
function Get-Minute {
    $tail=Get-Content coverage.csv -Tail 1
    if ($tail -notmatch '^[0-9.]+,') {throw 'No coverage sample'}
    if ((Get-Process -Name agent).Id -ne [int]$first.PID) {throw 'Agent restarted'}
    if ((Get-Item coverage.csv).LastWriteTimeUtc -lt [datetime]::UtcNow.AddSeconds(-150)) {throw 'Coverage stopped'}
    return [int][math]::Floor([double]$tail.Split(',')[0]/60)
}
while ((Get-Minute) -lt 30) {
    if ($before.Elapsed.TotalMinutes -gt 31) {throw 'Monitor late'}
    Start-Sleep 5
}
$reads=0
$exports=0
$last=0
$burst=$false
$matched=$false
$started=[datetime]::UtcNow
while (($minute=Get-Minute) -lt 90) {
    if ([datetime]::UtcNow -gt $started.AddMinutes(63)) {throw 'Load deadline'}
    $a=& $ctl audit | ConvertFrom-Json
    if ($LASTEXITCODE -or !$a.Count -or $a.Count -lt $last) {throw 'Audit read failed'}
    $last=$a.Count
    $reads++
    if ($reads%5 -eq 1 -or ($burst -and !$matched)) {
        $s=(& $ctl export | ConvertFrom-Json).Latest
        if ($LASTEXITCODE -or $s.Sequence -lt $last) {throw 'Export inconsistent'}
        $exports++
        if ($burst -and !$matched -and $s.Sequence -gt $burstSequence) {
            $seen=@($s.Activity.Events | Where-Object {$_.Detail -like '*Dest 10.214.0.74:9444*'}).Count
            $proc=@($s.Activity.Events | Where-Object {$_.Detail -like '*whoami.exe*'}).Count
            $security=@($s.Events | Where-Object {$_.Source -eq 'Process' -and $_.Detail -like '*whoami.exe*'}).Count
            "Sequence $($s.Sequence) activity $($s.Activity.Events.Count) TCP $seen process $proc polled $security"
            if ($seen -lt 150 -or $proc -lt 110 -or $security -lt 110 -or $s.Activity.Dropped -or $s.SecurityRead -ne 'Available') {throw 'Missing burst evidence'}
            $matched=$true
        }
    }
    if (!$burst -and $minute -ge 40) {
        $burstSequence=(& $ctl export|ConvertFrom-Json).Latest.Sequence
        if (!$burstSequence) {throw 'No pre-burst observation'}
        for ($i=0;$i -lt 55;$i++) {
            & "$env:SystemRoot\System32\whoami.exe" | Out-Null
            if ($LASTEXITCODE) {throw 'Workload failed'}
        }
        for ($i=0;$i -lt 150;$i++) {
            $c=[Net.Sockets.TcpClient]::new()
            try {
                if (!$c.ConnectAsync('10.214.0.74',9444).Wait(2000) -or !$c.Connected) {throw 'Fixture unavailable'}
            } finally {$c.Dispose()}
            Start-Sleep -Milliseconds 40
        }
        $burst=$true
    }
    Start-Sleep -Seconds 2
}
if (!$matched -or $reads -lt 600 -or $exports -lt 120) {throw 'Insufficient load'}
"PASS $reads audits, $exports exports, $started through $([datetime]::UtcNow.ToString('o')), agent $($first.PID)"
