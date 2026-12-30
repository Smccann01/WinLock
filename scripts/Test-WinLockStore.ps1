# Read-only checks for the installed private test build. No setup or policy changes.
[CmdletBinding()]
param([switch]$AfterRemoval, [switch]$Server2025)
$ErrorActionPreference = 'Stop'
$os = Get-CimInstance Win32_OperatingSystem
if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {throw 'Use 64-bit Windows PowerShell on x64.'}
if ($Server2025) {
    if ($os.ProductType -ne 3 -or $os.Caption -notlike '*Windows Server 2025*') {throw 'Expected a Windows Server 2025 member or standalone server.'}
} elseif ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000) {
    throw 'Run on Windows 11 x64 or explicitly select -Server2025 for the server lab.'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Use an elevated Windows PowerShell session for the test user.'
}
$family = 'StevenMcCann.WinLockControlCenter_38me16k2e6kdt'
$root = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $family
$pkg = @(Get-AppxPackage -Name StevenMcCann.WinLockControlCenter)
$service = Get-CimInstance Win32_Service -Filter "Name='WinLockStoreObserver'"
if ($AfterRemoval) {
    if ($pkg.Count -or $service) {throw 'Package or service still registered. Check for other installed users.'}
    "PASS removal for test account and service. Retained machine data present = $(Test-Path -LiteralPath $root)"
    return
}
if ($pkg.Count -ne 1 -or $pkg[0].PackageFamilyName -ne $family -or $pkg[0].Status -ne 'Ok') {throw 'Unexpected package registration'}
$p = $pkg[0]
if ($p.Version -notlike '1.32.9.*') {throw 'Unexpected package version'}
"Package version $($p.Version), signature kind $($p.SignatureKind)"
if (!$service -or $service.StartName -ne 'NT AUTHORITY\LocalService' -or $service.StartMode -ne 'Manual') {throw 'Unexpected observer configuration'}
$agent = Join-Path $p.InstallLocation 'agent.exe'
if ($service.PathName -notin @($agent, ('"' + $agent + '"'))) {throw 'Service binary does not match package'}
if ($service.State -ne 'Running') {throw 'Start observation from the dashboard first'}
$manifest = Get-Content -LiteralPath (Join-Path $p.InstallLocation 'manifest.json') -Raw | ConvertFrom-Json
foreach ($name in @('agent.exe','dashboard.exe','control.exe','policy.json','canary.txt')) {
    if ((Get-FileHash -LiteralPath (Join-Path $p.InstallLocation $name)).Hash -ne $manifest.Files.$name) {throw "Hash mismatch for $name"}
}
foreach ($dir in @($root,(Join-Path $root 'data'),(Join-Path $root 'secrets'),(Join-Path $root 'releases'))) {
    $item = Get-Item -LiteralPath $dir -Force
    if (!$item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Unsafe state path'}
    $acl = Get-Acl -LiteralPath $dir
    if (!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-32-544') {throw 'Unexpected state owner or inheritance'}
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-19','S-1-5-32-544')) {throw 'Unexpected state access'}
    }
}
if (!(Test-Path -LiteralPath (Join-Path $root 'data\observe.db') -PathType Leaf)) {throw 'Missing observation database'}
if ((Get-Content -Raw -LiteralPath (Join-Path $root 'policy.json') | ConvertFrom-Json).mode -ne 'OBSERVE') {throw 'Unexpected policy'}
'PASS package, service, file hashes, directory checks, database presence and observation policy. Check live dashboard samples separately.'
