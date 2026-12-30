#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('Before','Installed','Monitoring','Rebooted','Removed')][string]$Stage)
$ErrorActionPreference='Stop'
$os=Get-CimInstance Win32_OperatingSystem
if ($os.ProductType -ne 1 -or $os.Caption -notmatch 'Windows 11' -or [int]$os.BuildNumber -lt 22000 -or
    $env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -or (Get-CimInstance Win32_Processor | Where-Object Architecture -ne 9)) {
    throw 'Use native 64-bit Windows PowerShell on Windows 11 x64.'
}
$family='StevenMcCann.WinLockControlCenter_38me16k2e6kdt'
$name='StevenMcCann.WinLockControlCenter'
$package=Join-Path $PSScriptRoot 'WinLock-Control-Center-1.32.9.0-x64-UNSIGNED.msix'
if((Get-FileHash -LiteralPath $package).Hash -ne '94089160ddb2d7297595ffcd5694fcbb06236f096d53383e47a84c7ca9e58a53'){throw 'Wrong unsigned input'}
$pkg=@(Get-AppxPackage -Name $name)
$svc=Get-CimInstance Win32_Service -Filter "Name='WinLockStoreObserver'"
$root=Join-Path $env:ProgramData $family
$result=[ordered]@{Stage=$Stage;UTC=[datetime]::UtcNow.ToString('o');WindowsBuild=$os.BuildNumber;BootUTC=$os.LastBootUpTime.ToUniversalTime().ToString('o');Version='1.32.9.0';DataPresent=(Test-Path -LiteralPath $root)}
$aliasPath=Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\WinLockStoreCtl.exe'
if ($Stage -in 'Before','Removed'){
    if ($pkg.Count -or $svc -or (Get-AppxPackage -AllUsers -Name $name) -or (Test-Path -LiteralPath $aliasPath)){throw 'Package, alias or service still present'}
    if ($Stage -eq 'Before' -and ($result.DataPresent -or (Get-Service -Name WinLock -ErrorAction SilentlyContinue))){throw 'Use a clean test machine'}
    if ($Stage -eq 'Removed'){& "$PSScriptRoot\Test-WinLockStore.ps1" -AfterRemoval | Out-Host}
} else {
    if ($pkg.Count -ne 1 -or $pkg[0].PackageFamilyName -ne $family -or $pkg[0].Version -ne '1.32.9.0' -or $pkg[0].Status -ne 'Ok'){throw 'Package registration mismatch'}
    $p=$pkg[0]
    $result.Signature=[string]$p.SignatureKind
    $agent=Join-Path $p.InstallLocation 'agent.exe'
    if (!$svc -or $svc.StartName -ne 'NT AUTHORITY\LocalService' -or $svc.StartMode -ne 'Manual' -or $svc.PathName.Trim('"') -ne $agent){throw 'Unexpected service registration'}
    if (!(Test-Path -LiteralPath $aliasPath)){throw 'Missing execution alias'}
    $manifest=Join-Path $p.InstallLocation 'manifest.json'
    if ((Get-FileHash -LiteralPath $manifest).Hash -ne '0ef9b468784859e153f815b9d15420def9da78d12c9af551085a0a466a032179'){throw 'Unexpected application manifest'}
    $files=(Get-Content -LiteralPath $manifest -Raw|ConvertFrom-Json).Files
    foreach($f in $files.PSObject.Properties){
        if ((Get-FileHash -LiteralPath (Join-Path $p.InstallLocation $f.Name)).Hash -ne $f.Value){throw "Mismatch in $($f.Name)"}
    }
    $result.Service=$svc.State
    if ($Stage -eq 'Monitoring'){
        & "$PSScriptRoot\Test-WinLockStore.ps1" | Out-Host
        function Read-Sample {
            $report=& (Join-Path $p.InstallLocation 'control.exe') export | ConvertFrom-Json
            if ($LASTEXITCODE -or !$report.Latest.Sequence){throw 'Missing service sample'}
            $report.Latest
        }
        $a=Read-Sample
        Start-Sleep -Seconds 75
        $b=Read-Sample
        $age=([datetime]::UtcNow-([datetimeoffset]$b.At).UtcDateTime).TotalSeconds
        if ($b.Sequence -le $a.Sequence -or $age -lt -5 -or $age -gt 120 -or (Get-Service WinLockStoreObserver).Status -ne 'Running'){throw 'No fresh observation'}
        $result.SequenceStart=$a.Sequence
        $result.SequenceEnd=$b.Sequence
        $result.SecurityRead=$b.SecurityRead
        $result.IssueCount=@($b.Issues|Where-Object {$_}).Count
        $result.Gaps=$b.Activity.Gaps
        $result.Dropped=$b.Activity.Dropped
    } elseif ($svc.State -ne 'Stopped') {throw 'Expected a stopped observer before approval'}
    if ($Stage -eq 'Rebooted' -and !(Test-Path -LiteralPath "$root\data\observe.db")){throw 'Missing retained database'}
}
$result.Check='PASS'
[pscustomobject]$result | ConvertTo-Json
