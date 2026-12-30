$ErrorActionPreference='Stop'
if ((Test-Path "$env:ProgramFiles\WinLock") -or !(Get-ScheduledTask WinLockFirstBoot)) {throw 'Dirty or incomplete image'}
if (!(Test-Path "${env:ProgramFiles(x86)}\Microsoft\EdgeWebView\Application\*\msedgewebview2.exe")) {throw 'WebView2 missing'}
if ((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\cdrom).Start -eq 4) {throw 'CD-ROM disabled'}
if ((Get-ExecutionPolicy) -notin 'RemoteSigned','Unrestricted','Bypass') {throw 'Check boot script policy'}
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument @'
-NoProfile -NonInteractive -Command "Unregister-ScheduledTask -TaskName WLGeneralize -Confirm:$false -ErrorAction Stop; if (Test-Path C:\Windows\Panther) {Remove-Item C:\Windows\Panther -Recurse -Force -ErrorAction Stop}; C:\Windows\System32\Sysprep\Sysprep.exe /generalize /oobe /shutdown /quiet"
'@
Register-ScheduledTask -TaskName WLGeneralize -Action $action -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2)) -User SYSTEM -RunLevel Highest -Force | Out-Null
Write-Output 'PASS seal scheduled'
