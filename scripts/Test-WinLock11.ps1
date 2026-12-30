#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$InstallAndTest)
$ErrorActionPreference='Stop'
function Assert-Client($os,$architecture,$interactive) {
    if ($os.ProductType -ne 1 -or [int]$os.BuildNumber -lt 22000 -or
        $os.Caption -notmatch '\bWindows 11\b' -or $architecture -ne 'AMD64') {
        throw 'Requires an x64 Windows 11 client using native 64-bit PowerShell.'
    }
    if (!$interactive) {throw 'Run from the signed-in desktop, outside session zero.'}
}
function Assert-Binary($path,$digest) {
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $digest) {throw "Wrong file hash for $path"}
    $sig=Get-AuthenticodeSignature -LiteralPath $path
    if ($sig.Status -ne 'Valid' -or !$sig.TimeStamperCertificate -or
        $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -ne 'Steven McCann') {
        throw "Publisher, timestamp or trust check failed for $path"
    }
}
function Invoke-Setup($action) {
    $proc=Start-Process -FilePath $setup -ArgumentList $action -Wait -PassThru
    if ($proc.ExitCode -ne 0) {throw "Setup $action failed with code $($proc.ExitCode)"}
}
function Read-LaunchResults($lines) {
    $times=@()
    $states=@()
    foreach($line in $lines){
        if ("$line" -match '^Launch (\d+) window=\d+ ms ready=(\d+) ms fresh=True\b'){
            if ([int]$Matches[1] -ne $times.Count+1){throw 'Out of sequence launches'}
            $times+=[int]$Matches[2]
        }
        if ("$line" -match '^PASS dashboard rendered local view for this endpoint \((Partial data|Connected)\)'){
            $states+=$Matches[1]
        }
    }
    if ($times.Count -ne 5 -or $states.Count -ne 5 -or
        !($lines -match '^PASS Investigations collected inventory')) {throw 'Incomplete desktop results'}
    return [ordered]@{ReadyMs=$times;Coverage=$states;Review=($states -contains 'Partial data' -or ($times|Measure-Object -Maximum).Maximum -gt 60000)}
}
$zip=Join-Path $PSScriptRoot 'WinLock-windows-amd64.zip'
$sha='b0aa74b28e3fa349a94cbd5121e83737d98a234a6c34d876d12ad3605cf233bd'
$root=Join-Path $env:ProgramFiles 'WinLock'
$run=Join-Path $PSScriptRoot ('Results-'+[guid]::NewGuid())
[void](New-Item -Type Directory -Path $run)
$result=[ordered]@{Version='0.32.9';StartedUtc=[datetime]::UtcNow.ToString('o');Status='Failed';Removal='No installation attempted'}
$installed=$false
try {
    $os=Get-CimInstance Win32_OperatingSystem
    $result.OS=$os.Caption
    $result.Build=$os.BuildNumber
    Assert-Client $os $env:PROCESSOR_ARCHITECTURE ([Environment]::UserInteractive -and [Environment]::Is64BitProcess -and [Diagnostics.Process]::GetCurrentProcess().SessionId -gt 0)
    if ((Test-Path -LiteralPath $root) -or (Get-Service WinLock -ErrorAction SilentlyContinue)){throw 'Existing installation or evidence. Use a clean disposable Windows 11 machine.'}
    $result.ZipSHA256=(Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
    if($result.ZipSHA256 -ne $sha){throw 'Unexpected 0.32.9 archive'}
    $dir=Join-Path $run 'release'
    Expand-Archive -LiteralPath $zip -DestinationPath $dir
    $inv=Get-Content -LiteralPath (Join-Path $dir 'inventory-windows.json') -Raw | ConvertFrom-Json
    if($inv.version -ne '0.32.9' -or !$inv.authenticode){throw 'Wrong inventory'}
    $setup=Join-Path $dir 'WinLock-Setup.exe'
    Assert-Binary $setup $inv.binaries.'WinLock-Setup.exe'.sha256
    Invoke-Setup 'verify-package'
    $result.PackageVerified=$true
    if(!$InstallAndTest){$result.Status='Preflight only';return}
    $result.Removal='Check for partial installation'
    Invoke-Setup 'install'
    $installed=$true
    foreach ($name in 'agent.exe','control.exe','dashboard.exe'){
        Assert-Binary (Join-Path $root $name) $inv.binaries.$name.sha256
    }
    $result.InstalledSignaturesVerified=$true
    $checker=Join-Path $dir 'Test-WinLock.ps1'
    & $checker -LaunchCount 5 3>&1 | ForEach-Object {
        "$_" | Out-File (Join-Path $run 'desktop.log') -Append -Encoding utf8
        Write-Host $_
    }
    $result.Desktop=Read-LaunchResults (Get-Content (Join-Path $run 'desktop.log'))
    $result.Status=if($result.Desktop.Review){'Review required'}else{'Desktop smoke passed'}
} catch {
    $result.Error=$_.Exception.Message
    throw
} finally {
    try {
        if($installed){
            $result.Removal='Failed'
            Invoke-Setup 'remove'
            if((Get-Service WinLock -ErrorAction SilentlyContinue) -or (Test-Path "$root\agent.exe") -or !(Test-Path "$root\data\observe.db")){
                throw 'Review service removal or evidence retention'
            }
            $result.Removal='Removed, evidence retained'
        }
    } catch {
        $result.Status='Failed'
        $result.CleanupError=$_.Exception.Message
        throw
    } finally {
        $result.EndedUtc=[datetime]::UtcNow.ToString('o')
        $result|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $run 'result.json') -Encoding UTF8
        Write-Host "$($result.Status) - $run"
    }
}
