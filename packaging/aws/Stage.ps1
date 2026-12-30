# This script runs via Systems Manager on an empty Amazon Windows Server 2025 builder.
$ErrorActionPreference='Stop'
$dir="$env:ProgramFiles\WinLockEC2"
if ((Test-Path "$env:ProgramFiles\WinLock") -or (Get-Service WinLock -ErrorAction SilentlyContinue)) {throw 'Dirty source'}
if (!(Test-Path $dir)) {New-Item -Type Directory $dir | Out-Null}
if ((Get-Item $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unsafe source'}
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' |Out-Null
if ($LASTEXITCODE) {throw 'ACL setup failed'}
$zip=Join-Path $dir 'lab.zip'
Read-S3Object -BucketName '__BUCKET__' -Key lab.zip -File $zip -Region us-east-1 | Out-Null
if ((Get-FileHash $zip).Hash -ne '__HASH__') { throw 'Unexpected package' }
Expand-Archive $zip -DestinationPath $dir -Force
Remove-Item -LiteralPath $zip
$env:WLStageOnly='1'
& "$dir\FirstBoot.ps1"
if (Test-Path "$env:ProgramFiles\WinLock") {throw 'Unexpected machine state'}
$launch="$env:ProgramFiles\Amazon\EC2Launch\EC2Launch.exe"
& $launch version
& $launch validate
if ($LASTEXITCODE) {throw 'EC2Launch invalid'}
$config=Get-Content "$env:ProgramData\Amazon\EC2Launch\config\agent-config.yml" -Raw
foreach ($pattern in 'setAdminAccount','type:\s*random','startSsm','activateWindows') {
    if ($config -notmatch $pattern) {throw "EC2Launch missing $pattern"}
}
if ((Get-Service AmazonSSMAgent).Status -ne 'Running') {throw 'SSM unavailable'}
if (!(Test-Path "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe")) {throw 'WebView2 missing'}
if ((Get-ExecutionPolicy) -notin 'RemoteSigned','Unrestricted','Bypass') {throw 'Check boot script policy'}
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -File "C:\Program Files\WinLockEC2\FirstBoot.ps1"'
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 2)
Register-ScheduledTask -TaskName WinLockFirstBoot -Action $action -Trigger (New-ScheduledTaskTrigger -AtStartup) -User SYSTEM -RunLevel Highest -Settings $settings -Force|Out-Null
Write-Output 'PASS staged'
