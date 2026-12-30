#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet('Guide','Status','AccessOnly','Enable','Restore')][string]$Action='Guide',
    [switch]$Approve
)
$ErrorActionPreference='Stop'
if (![Environment]::Is64BitProcess) {throw 'Use elevated 64-bit PowerShell.'}
$root=Join-Path $env:ProgramFiles 'WinLock'
$state=Join-Path $root 'secrets\audit-settings.json'
$sys=Join-Path $env:SystemRoot 'System32'
$reg='HKLM:\SYSTEM\CurrentControlSet\Services\WinLock'
$service=Get-ItemProperty $reg
if ($service.ImagePath.Trim('"') -ne "$root\agent.exe" -or $service.ObjectName -ne 'NT AUTHORITY\LocalService') {throw 'Unexpected WinLock service configuration.'}
if ($Action -ne 'Restore' -and (Get-Service WinLock).Status -ne 'Running') {throw 'Start the installed WinLock service first.'}
foreach ($path in $root,"$root\secrets",$state) {
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Unexpected linked path.'}
}
$sid=([Security.Principal.NTAccount]'NT SERVICE\WinLock').Translate([Security.Principal.SecurityIdentifier])
$categories=[ordered]@{
    'Process creation'='{0CCE922B-69AE-11D9-BED3-505054503030}'
    'Process termination'='{0CCE922C-69AE-11D9-BED3-505054503030}'
    'Filtering platform connection'='{0CCE9226-69AE-11D9-BED3-505054503030}'
}
function Get-Channel {
    $xml=[xml](& "$sys\wevtutil.exe" gl Security /f:xml)
    if ($LASTEXITCODE -or !$xml.channel.channelAccess) {throw 'Cannot read Security channel permissions.'}
    return $xml.channel.channelAccess
}
function Read-Policy($id) {
    # The backup format includes the numeric flag mask even on localized hosts.
    $tmp=Join-Path "$root\secrets" ([guid]::NewGuid().ToString()+'.csv')
    try {
        & "$sys\auditpol.exe" /backup "/file:$tmp" | Out-Null
        if ($LASTEXITCODE) {throw 'Cannot inspect audit settings.'}
        $rows=Get-Content -LiteralPath $tmp
    } finally {
        if (Test-Path $tmp) {Remove-Item -LiteralPath $tmp}
    }
    $line=@($rows | Where-Object {$_ -match [regex]::Escape($id)})
    if ($LASTEXITCODE -or $line.Count -ne 1 -or $line[0] -notmatch ',\s*"?([0-3])"?\s*$') {throw "Cannot determine audit policy for $id"}
    return [int]$Matches[1]
}
function Set-Success($id,$value) {
    & "$sys\auditpol.exe" /set "/subcategory:$id" "/success:$value"
    if ($LASTEXITCODE -or ((Read-Policy $id) -band 1) -ne [int]($value -eq 'enable')) {throw "Policy did not apply for $id"}
}
function Set-Channel($acl) {
    & "$sys\wevtutil.exe" sl Security "/ca:$acl"
    if ($LASTEXITCODE) {throw 'Security channel update failed.'}
}
function Set-ServiceSid($mode) {
    & "$sys\sc.exe" sidtype WinLock $mode
    if ($LASTEXITCODE) {throw 'Service identity change failed.'}
}
function Test-ServiceCoverage([long]$previous,[datetime]$since) {
    $end=[datetime]::UtcNow.AddSeconds(100)
    do {
        Start-Sleep -Seconds 3
        $report=& "$root\control.exe" export 2>$null
        if ($LASTEXITCODE) {continue}
        $sample=($report | ConvertFrom-Json).Latest
        if ($sample.Sequence -gt $previous -and ([datetimeoffset]$sample.At).UtcDateTime -ge $since -and $sample.SecurityRead -eq 'Available' -and $sample.Activity.Security -eq 'Subscribed') {
            Write-Output "Service sample $($sample.Sequence) verified Security log read and live subscription. Directory status $($sample.Activity.Directory)."
            return
        }
    } while ([datetime]::UtcNow -lt $end)
    throw 'Fresh service evidence did not verify Security log access and subscription. Check channel policy and service status.'
}
function Restore-Settings {
    $saved=Get-Content -LiteralPath $state -Raw | ConvertFrom-Json
    $current=Get-Channel
    if ($saved.Version -ne 1 -or $saved.Sid -ne $sid.Value) {throw 'Unrecognized audit backup.'}
    if ($current -ne $saved.Before -and $current -ne $saved.After) {throw 'Security channel permissions changed independently. Review the backup before restoring.'}
    foreach ($id in $saved.Enable) {
        if ($id -notin $categories.Values) {throw 'Unknown audit category.'}
        if ((Read-Policy $id) -band 1) {Set-Success $id 'disable'}
    }
    if ($current -ne $saved.Before) {Set-Channel $saved.Before}
    if ($saved.AddSid -and (Get-ItemProperty $reg).ServiceSidType -eq 1) {Set-ServiceSid 'none'}
    if ((Get-Channel) -ne $saved.Before) {throw 'Security log restoration could not be verified. Keep the backup.'}
    if ($saved.AddSid -and (Get-ItemProperty $reg).ServiceSidType) {throw 'Service SID restoration could not be verified.'}
    Restart-Service WinLock
    Remove-Item -LiteralPath $state
    Write-Output 'Restored the saved audit settings and restarted WinLock.'
}
$locked=[IO.File]::Open("$root\secrets\response.lock",'Open','ReadWrite','None')
try {
    $hasBackup=Test-Path -LiteralPath $state
    $old=Get-Channel
    $acl=[Security.AccessControl.RawSecurityDescriptor]::new($old)
    $hasAce=@($acl.DiscretionaryAcl | Where-Object {$_.SecurityIdentifier -eq $sid -and $_.AceType -eq 'AccessAllowed' -and ($_.AccessMask -band 1)}).Count -gt 0
    $enable=@()
    Write-Output "WinLock Security log setup. Saved settings present = $hasBackup"
    Write-Output "Service SID enabled = $([bool]$service.ServiceSidType). Explicit log read permission = $hasAce"
    foreach ($label in $categories.Keys) {
        $id=$categories[$label]
        $active=[bool]((Read-Policy $id) -band 1)
        Write-Output "$label success auditing = $active"
        if (!$active) {$enable+=$id}
    }
    if ($Action -eq 'Status') {return}
    if ($Action -eq 'Guide') {
        $Action=if ($hasBackup) {'Restore'} else {'Enable'}
    }
    if ($Action -eq 'Restore' -and !$hasBackup) {throw 'No audit settings to restore.'}
    if ($Action -in 'Enable','AccessOnly' -and $hasBackup) {throw 'Already configured. Restore first to preserve the original settings.'}
    if ($Action -eq 'AccessOnly') {
        $enable=@()
        Write-Output 'AccessOnly grants the WinLock service read access to Security events, including potentially sensitive records. It leaves system audit categories unchanged.'
    } elseif ($Action -eq 'Enable') {
        Write-Output 'Enable grants the WinLock service read access to the Security log and enables the three success categories system-wide. Windows may log sensitive process and network details and generate more events. Existing failure auditing is unchanged.'
    } else {
        Write-Output 'Restore removes changes recorded by this guide, including success auditing that was originally off.'
    }
    Write-Output 'This restarts WinLock and briefly pauses observation. Consult your administrator on policy-managed devices.'
    if (!$Approve -and (Read-Host "Type $Action to continue or press Enter to cancel") -cne $Action) {Write-Output 'Cancelled.';return}
    if ($Action -eq 'Restore') {Restore-Settings;return}
    $baseline=& "$root\control.exe" export
    if ($LASTEXITCODE) {throw 'Cannot read service baseline.'}
    $previous=($baseline | ConvertFrom-Json).Latest.Sequence
    if (!$previous) {throw 'Wait for the first service observation.'}
    if (!$hasAce) {
        $ace=[Security.AccessControl.CommonAce]::new(0,0,1,$sid,$false,$null)
        $acl.DiscretionaryAcl.InsertAce($acl.DiscretionaryAcl.Count,$ace)
    }
    $after=if ($hasAce) {$old} else {$acl.GetSddlForm([Security.AccessControl.AccessControlSections]::All)}
    $saved=@{Version=1;Before=$old;After=$after;Sid=$sid.Value;AddSid=(!$service.ServiceSidType);Enable=$enable}
    $saved | ConvertTo-Json | Set-Content -LiteralPath $state -Encoding UTF8
    try {
        if ($saved.AddSid) {Set-ServiceSid 'unrestricted'}
        if (!$hasAce) {Set-Channel $after}
        foreach ($id in $enable) {Set-Success $id 'enable'}
        Restart-Service WinLock
        Test-ServiceCoverage $previous ([datetime]::UtcNow)
        Write-Output 'Enabled. Check Activity after the next sample. Run this guide again to restore before uninstalling.'
    } catch {
        $failure=$_
        Restore-Settings
        throw $failure
    }
} finally { $locked.Dispose() }
