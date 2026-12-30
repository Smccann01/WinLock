# Run only inside the disposable Windows lab via Systems Manager.
$ErrorActionPreference = 'Stop'
Set-Location C:\WinLockLab
$root = Join-Path $env:ProgramFiles 'WinLock'
$control = Join-Path $root 'control.exe'
function Check-ProcessResult([string]$name) {
    if ($LASTEXITCODE) { throw "$name failed with $LASTEXITCODE" }
}
switch ($env:WINLOCK_TEST_STAGE) {
    'unit' {
        $failed = @()
        foreach ($file in Get-ChildItem *.test.exe) {
            Write-Output $file.Name
            & $file.FullName '-test.timeout' 90s
            if ($LASTEXITCODE) { $failed += $file.Name }
        }
        if ($failed) { throw "Failed tests $failed" }
    }
    'install' {
        if ((Test-Path $root) -or (Get-Service WinLock -ErrorAction SilentlyContinue)) { throw 'Expected a clean host' }
        .\baseline.exe install
        Check-ProcessResult 'baseline'
        .\WinLock-Setup.exe install
        Check-ProcessResult 'upgrade'
        .\WinLock-Setup.exe verify
        Check-ProcessResult 'verify'
        & $control version
        Get-CimInstance Win32_Service -Filter "Name='WinLock'" | Select-Object State,StartName,StartMode
    }
    'incidents' {
        $env:WINLOCK_INBOX_DRILL = '1'
        try {
            .\dashboard.test.exe '-test.v' '-test.timeout' 420s '-test.run' '^TestNativeIncidentWorkflow$'
            Check-ProcessResult 'overnight incident workflow'
        } finally {
            Remove-Item Env:WINLOCK_INBOX_DRILL
        }
    }
    'management' {
        $env:WINLOCK_SERVICE_DRILL = '1'
        try {
            .\dashboard.test.exe '-test.v' '-test.timeout' 150s '-test.run' '^Test(NativeManagedService|WindowsAdminRead|FileWatchLifecycle)$'
            Check-ProcessResult 'administrator inventory, file watch and service drill'
        } finally {
            Remove-Item Env:WINLOCK_SERVICE_DRILL
        }
        if ((Get-Service WinLockLab -ErrorAction SilentlyContinue) -or (Test-Path "$root\WinLockLab.exe")) { throw 'Lab service cleanup incomplete' }
    }
    'review' {
        $env:WINLOCK_REVIEW_SMOKE = '1'
        .\dashboard.test.exe '-test.v' '-test.timeout' 240s '-test.run' '^TestNative(Review|MonitoringControls)$'
        Check-ProcessResult 'review'
    }
    'audit' {
        # Only opt in on the disposable lab VM and restore the original flags.
        .\Set-WinLockAudit.ps1 -Action Status
        .\Set-WinLockAudit.ps1 -Action AccessOnly -Approve
        try {
            $saved=Get-Content "$root\secrets\audit-settings.json" -Raw | ConvertFrom-Json
            if ($saved.Enable.Count) {throw 'AccessOnly requested audit policy changes'}
        } finally { .\Set-WinLockAudit.ps1 -Action Restore -Approve }
        .\Set-WinLockAudit.ps1 -Action Enable -Approve
        try {
            $env:WINLOCK_SMOKE = '1'
            $env:WINLOCK_SNAPSHOT_SMOKE = '1'
            $env:WINLOCK_REQUIRE_AUDIT = '1'
            .\activity.test.exe '-test.v' '-test.run' '^TestSecuritySubscription$'
            Check-ProcessResult 'Security log subscription'
            .\dashboard.test.exe '-test.v' '-test.run' '^(TestServicePipe|TestNativeActivity|TestDesktopSnapshot)$'
            Check-ProcessResult 'strict observation'
        } finally {
            .\Set-WinLockAudit.ps1 -Action Restore -Approve
            .\Set-WinLockAudit.ps1 -Action Status
        }
    }
    'observe' {
        $env:WINLOCK_SMOKE = '1'
        $env:WINLOCK_SNAPSHOT_SMOKE = '1'
        .\dashboard.test.exe '-test.v' '-test.run' 'TestServicePipe|TestNativeActivity|TestDesktopSnapshot'
        Check-ProcessResult 'observation'
    }
    'reboot' {
        if ($env:WINLOCK_TEST_RUN -notmatch '^[0-9a-f]{32}$') { throw 'Missing run ID' }
        $marker = Join-Path $PWD "reboot-$env:WINLOCK_TEST_RUN.json"
        $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
        if (!(Test-Path $marker)) {
            $sample = (& $control export | ConvertFrom-Json).Latest
            if (!$sample.Sequence) { throw 'Missing pre-reboot sample' }
            $env:WINLOCK_RECOVERY_DRILL='pause'
            .\dashboard.test.exe '-test.v' '-test.run' '^TestNativeRecoveryReboot$'
            Check-ProcessResult 'recovery pause'
            @{boot=$boot.Ticks;sequence=$sample.Sequence} | ConvertTo-Json | Set-Content $marker
            # Systems Manager reboots the instance and re-enters this command.
            exit 3010
        }
        $old = Get-Content $marker -Raw | ConvertFrom-Json
        if ($boot.Ticks -le $old.boot) { throw 'Boot time did not change' }
        $deadline = [datetime]::UtcNow.AddSeconds(100)
        do {
            Start-Sleep 3
            $sample = (& $control export | ConvertFrom-Json).Latest
            if ($sample.Sequence -gt $old.sequence -and ([datetimeoffset]$sample.At).UtcDateTime -ge $boot) { break }
            if ([datetime]::UtcNow -gt $deadline) { throw 'No new sample after reboot' }
        } while ($true)
        if ((Get-Service WinLock).Status -ne 'Running') { throw 'Service did not recover' }
        $env:WINLOCK_RECOVERY_DRILL='verify'
        .\dashboard.test.exe '-test.v' '-test.run' '^TestNativeRecoveryReboot$'
        Check-ProcessResult 'recovery verify'
        Write-Output "Reboot confirmed, sequence $($old.sequence) to $($sample.Sequence)"
    }
    'delivery' {
        .\receiver.exe -init 127.0.0.1:19447
        Check-ProcessResult 'init'
        .\receiver.exe -invite ci.invite -label winlab
        Check-ProcessResult 'invite'
        $receiver = Start-Process .\receiver.exe -ArgumentList '-serve' -PassThru
        try {
            Start-Sleep 2
            & $control enroll ci.invite
            Check-ProcessResult 'enroll'
            'metrics-v1' | Set-Content -Encoding ascii "$root\secrets\pilot.enabled"
            Restart-Service WinLock
            $env:WINLOCK_SMOKE = '1'
            $env:WINLOCK_FLEET_DB = Join-Path $PWD 'winlock-state\fleet.db'
            .\dashboard.test.exe '-test.v' '-test.run' TestNativeDelivery
            Check-ProcessResult 'delivery'
        } finally { Stop-Process -Id $receiver.Id -ErrorAction SilentlyContinue }
    }
    'firewall' {
        $env:WINLOCK_WFP_DRILL = '1'
        .\control.test.exe '-test.timeout' 240s '-test.v' '-test.run' '^Test(WFPRollback|LiveScopes|WatchdogRelease)$'
        Check-ProcessResult 'loopback firewall'
    }
    'rollback' {
        $identity = "$root\secrets\device.json"
        $enrolled = Test-Path -LiteralPath $identity
        if ($enrolled) { $saved = (Get-FileHash $identity).Hash }
        $prior = & $control audit | ConvertFrom-Json
        if ($LASTEXITCODE -or $prior.Count -lt 2) { throw 'Missing pre-rollback history' }
        foreach ($action in 'rollback','install') {
            .\WinLock-Setup.exe $action
            Check-ProcessResult $action
            .\WinLock-Setup.exe verify
            Check-ProcessResult 'verify'
            & $control version
            if ((Test-Path -LiteralPath $identity) -ne $enrolled) { throw 'Enrollment changed' }
            if ($enrolled -and (Get-FileHash $identity).Hash -ne $saved) { throw 'Identity changed' }
            $audit = & $control audit | ConvertFrom-Json
            if ($LASTEXITCODE -or $audit.Count -lt $prior.Count -or $audit.First -ne $prior.First) { throw 'History lost' }
            Write-Output "Enrollment unchanged (enrolled=$enrolled), audit passed with $($audit.Count) samples"
        }
    }
    'remove' {
        .\WinLock-Setup.exe remove
        Check-ProcessResult 'remove'
        if ((Get-Service WinLock -ErrorAction SilentlyContinue) -or (Test-Path "$root\agent.exe") -or !(Test-Path "$root\data\observe.db")) { throw 'Uninstall validation failed' }
        Write-Output 'Service and agent removed, evidence retained'
    }
    default { throw 'Unknown test stage' }
}
