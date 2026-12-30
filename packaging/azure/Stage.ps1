$ErrorActionPreference='Stop'
$dir="$env:ProgramFiles\WinLockAzure"
if ((Test-Path "$env:ProgramFiles\WinLock") -or (Get-Service WinLock -ErrorAction SilentlyContinue)) {throw 'Dirty source'}
if (!(Test-Path $dir)) {New-Item -Type Directory $dir | Out-Null}
if ((Get-Item $dir).Attributes -band [IO.FileAttributes]::ReparsePoint) {throw 'Unsafe source'}
icacls $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' |Out-Null
if ($LASTEXITCODE) {throw 'ACL setup failed'}
$setup="$dir\WinLock-Setup.exe"
try { (New-Object Net.WebClient).DownloadFile('__URL__',$setup) } catch {throw 'Private transfer failed'}
[IO.File]::WriteAllBytes("$dir\FirstBoot.ps1",[Convert]::FromBase64String('__BOOT__'))
$env:WLStageOnly='1'
& "$dir\FirstBoot.ps1"
if (Test-Path "$env:ProgramFiles\WinLock") {throw 'Unexpected machine state'}
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '-NoProfile -NonInteractive -File "C:\Program Files\WinLockAzure\FirstBoot.ps1"'
$trigger=New-ScheduledTaskTrigger -AtStartup
$settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 2)
Register-ScheduledTask -TaskName WinLockFirstBoot -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest -Settings $settings -Force|Out-Null
Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber
Get-ExecutionPolicy
Get-ChildItem "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application" -ErrorAction SilentlyContinue|Select-Object -ExpandProperty Name
Write-Output 'PASS staged'
