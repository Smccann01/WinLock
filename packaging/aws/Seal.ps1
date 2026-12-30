$ErrorActionPreference='Stop'
if ((Test-Path "$env:ProgramFiles\WinLock") -or !(Get-ScheduledTask WinLockFirstBoot)) {throw 'Unexpected image state'}
$cmd=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument @'
-NoProfile -NonInteractive -Command "Unregister-ScheduledTask -TaskName WinLockSeal -Confirm:$false -ErrorAction Stop; Stop-Service AmazonSSMAgent -Force -ErrorAction Stop; & 'C:\Program Files\Amazon\EC2Launch\EC2Launch.exe' sysprep --shutdown"
'@
Register-ScheduledTask -TaskName WinLockSeal -Action $cmd -Trigger (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1)) -User SYSTEM -RunLevel Highest -Force | Out-Null
Write-Output 'PASS seal scheduled'
