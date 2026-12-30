#Requires -Version 5.1
#Requires -RunAsAdministrator
# Only for an isolated routed fixture with 203.0.113.42:9443 assigned
# to a controlled listener. The operator supplies independent recovery.
param([Parameter(Mandatory=$true)][ValidateSet('Shield','Scalpel','ArmOnce')][string]$Mode,
      [Parameter(Mandatory=$true)][string]$ConfirmDisposableHost,
      [switch]$ArmBeforeEvidence, [switch]$WaitForRollback)
$ErrorActionPreference='Stop'
if ($ConfirmDisposableHost -cne $env:COMPUTERNAME) {throw 'Confirm the exact disposable computer name'}
$root=Join-Path $env:ProgramFiles 'WinLock'
$ctl=Join-Path $root 'control.exe'
$client=Join-Path $PSScriptRoot 'Training.exe'
$second=Join-Path $PSScriptRoot 'Other.exe'
$setup=Join-Path $PSScriptRoot 'WinLock-Setup.exe'
$policyPath=Join-Path $root 'secrets\live.json'
$settings=Get-Content -LiteralPath (Join-Path $root 'secrets\response.json') -Raw | ConvertFrom-Json
$policy=if ($settings.manualPolicy) {$settings.manualPolicy} else {Get-Content -LiteralPath $policyPath -Raw | ConvertFrom-Json}
if ($settings.manualPolicy -and $WaitForRollback -and $settings.maxSeconds -lt 45) {throw 'The 40-second endurance check requires a longer saved lease'}
$expected=if ($Mode -eq 'ArmOnce') {'Scalpel'} else {$Mode}
if ($policy.Scope -cne $expected -or $policy.Destination -cne '203.0.113.42:9443' -or
    $policy.Application -cne $client -or $policy.Machine -ne $env:COMPUTERNAME -or
    $policy.AllowOnce -ne ($Mode -eq 'ArmOnce')) {throw 'Trial policy does not match test'}
if ($policy.SHA256 -ne '6c1c92a5c6b2e99b17e8347fb30500274f9d237bc3c5d5475192c06f37aa977a' -or (Get-FileHash $client).Hash -ne $policy.SHA256 -or
    (Get-FileHash $second).Hash -ne $policy.SHA256) {throw 'Unexpected lab clients'}
& (Join-Path $PSScriptRoot 'Qualify.ps1') -Stage Signatures
function Probe([string]$exe,[string]$result){
    & $exe $result
    if ($LASTEXITCODE) {throw "Unexpected result $exe $result"}
}
function Confirm-Recovery {
    $tcp=[Net.Sockets.TcpClient]::new()
    try {
        if (!$tcp.ConnectAsync('10.214.0.74',9444).Wait(2000) -or !$tcp.Connected) {throw 'Recovery unreachable'}
    } finally {$tcp.Dispose()}
    'PASS independent TCP path'
}
function Read-State {
    $s=& $ctl live status | ConvertFrom-Json
    if ($LASTEXITCODE -or !$s) {throw 'Missing controller state'}
    return $s
}
Confirm-Recovery
$before=Read-State
if ($before.Paused -or $before.CheckRequired) {throw 'Not eligible for a lab run'}
Probe $client allowed
Probe $second allowed
function Start-Hold {
    Start-Process -FilePath $client -ArgumentList 'hold' -PassThru -RedirectStandardError "$PSScriptRoot\hold-error.txt"
}
$hold=$null
$shadow=$null
$worker=$null
try {
    if ($ArmBeforeEvidence -and $Mode -ne 'ArmOnce') {throw 'ArmOnce policy required'}
    if ($Mode -eq 'ArmOnce' -and !$ArmBeforeEvidence) {
        $shadow=Start-Process -FilePath $ctl -ArgumentList 'live','shadow' -PassThru -RedirectStandardOutput "$PSScriptRoot\shadow.txt"
        Start-Sleep -Seconds 3
        if ($shadow.HasExited -or !(Select-String -Quiet -Path "$PSScriptRoot\shadow.txt" -Pattern ' abstain ')) {throw 'No shadow abstention'}
    }
    if (!$ArmBeforeEvidence) {
        $hold=Start-Hold
        $end=[datetime]::UtcNow.AddSeconds(180)
        do {
            if ($hold.HasExited -or [datetime]::UtcNow -gt $end) {& $ctl live preview; throw 'No current evidence pair'}
            Start-Sleep -Seconds 8
            try {$ErrorActionPreference='Continue'; $preview=& $ctl live preview 2>$null} finally {$ErrorActionPreference='Stop'}
        } while ($LASTEXITCODE)
        if ($preview[0] -notmatch '^[0-9a-f]{64}$') {throw 'Missing live preview'}
        $preview[1]
        $argsForWorker=@('live','apply',$preview[0])
        if ($shadow) {
            Start-Sleep -Seconds 6
            Get-Content "$PSScriptRoot\shadow.txt"
            if ($shadow.HasExited -or !(Select-String -Quiet -Path "$PSScriptRoot\shadow.txt" -Pattern ' eligible ')) {throw 'Shadow missed eligible pair'}
            $shadow.Kill()
            $shadow.WaitForExit()
            $state=Read-State
            if ($state.CheckRequired -or $state.Receipt.ID -ne $before.Receipt.ID) {throw 'Unexpected receipt during shadow'}
            Probe $client allowed
            Probe $second allowed
            'PASS shadow observation without enforcement'
        }
    }
    if ($Mode -eq 'ArmOnce') {
        $key=& $ctl live policy
        if ($LASTEXITCODE -or $key -notmatch '^[0-9a-f]{64}$'){throw 'Missing arm identity'}
        $argsForWorker=@('live','arm-once',$key)
    }
    $start=[Diagnostics.Stopwatch]::StartNew()
    $worker=Start-Process -FilePath $ctl -ArgumentList $argsForWorker -PassThru -RedirectStandardError "$PSScriptRoot\worker-error.txt" -RedirectStandardOutput "$PSScriptRoot\worker-output.txt"
    $null=$worker.Handle
    $limit=20
    if ($ArmBeforeEvidence) {
        Start-Sleep -Seconds 6
        $state=Read-State
        if ($worker.HasExited -or $state.CheckRequired -or $state.Receipt.ID -ne $before.Receipt.ID) {throw 'Unexpected early action'}
        Probe $client allowed
        $hold=Start-Hold
        $limit=180
    }
    do {
        Start-Sleep -Milliseconds 250
        $s=Read-State
        if ($worker.HasExited -or $start.Elapsed.TotalSeconds -gt $limit) {Get-Content "$PSScriptRoot\worker-error.txt"; throw 'No live filter'}
    } until ($s.CheckRequired -and $s.Receipt.ID -ne $before.Receipt.ID -and $s.Receipt.Effect -like 'filter installed*')
    Confirm-Recovery
    Probe $client denied
    if ($Mode -eq 'Shield') {Probe $second denied} else {Probe $second allowed}
    $stopLimit=12000
    if ($ArmBeforeEvidence -or $WaitForRollback) {
        $monitor=[Diagnostics.Stopwatch]::StartNew()
        $nextProbe=10
        while (!$worker.WaitForExit(2000) -and $monitor.Elapsed.TotalSeconds -lt 58) {
            if ($nextProbe -le 40 -and $monitor.Elapsed.TotalSeconds -ge $nextProbe) {
                Confirm-Recovery
                Probe $client denied
                if ($Mode -eq 'Shield') {Probe $second denied} else {Probe $second allowed}
                "PASS continued restriction at $nextProbe seconds"
                $nextProbe+=10
            }
            $rows=@(netstat.exe -ano | Where-Object {$_ -match '203[.]0[.]113[.]42:9443' -and $_ -match " $($hold.Id)\s*$"})
            "At $($monitor.Elapsed.TotalSeconds) seconds holding PID $($hold.Id), exited $($hold.HasExited), sockets $rows"
        }
        "Rollback observed after $($monitor.Elapsed.TotalSeconds) seconds"
        if ($nextProbe -le 40) {throw 'Filter ended before the 40-second check'}
        $stopLimit=7000
    } else {
        & $ctl live release
        if ($LASTEXITCODE) {throw 'Release request rejected'}
    }
    if (!$worker.WaitForExit($stopLimit)) {throw 'Worker did not stop'}
    $worker.WaitForExit()
    "Controller exit $($worker.ExitCode)"
    if ($null -eq $worker.ExitCode -or $worker.ExitCode -ne 0) {Get-Content "$PSScriptRoot\worker-error.txt"; throw 'Controller exit verification failed'}
    if ($Mode -eq 'ArmOnce') {
        $trace=Get-Content "$PSScriptRoot\worker-output.txt"
        $trace
        if (!($trace -match ' eligible ') -or ($ArmBeforeEvidence -and !($trace -match ' abstain '))) {throw 'Missing arming evidence'}
    }
    $final=Read-State
    if ($final.CheckRequired -or !$final.Receipt.Verified -or $final.Receipt.ID -ne $s.Receipt.ID) {throw 'Receipt mismatch'}
    Probe $client allowed
    Probe $second allowed
    Confirm-Recovery
    "PASS $Mode release $($final.Receipt.ID) elapsed $($start.Elapsed.TotalSeconds) seconds"
} finally {
    if ($shadow -and !$shadow.HasExited) {$shadow.Kill();$shadow.WaitForExit()}
    if ($worker -and !$worker.HasExited) {& $ctl live pause;[void]$worker.WaitForExit(12000)}
    if ($hold -and !$hold.HasExited) {$hold.Kill();$hold.WaitForExit()}

}
