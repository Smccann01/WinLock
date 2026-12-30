$ErrorActionPreference='Stop'
$dir="$env:ProgramFiles\WinLockEC2"
if (!(Get-Process explorer -ErrorAction SilentlyContinue)) {throw 'No desktop session'}
$action=New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument @'
-NoProfile -NonInteractive -Command "$ErrorActionPreference='Stop'; Set-Location 'C:\Program Files\WinLockEC2'; try { & .\Test-WinLock.ps1 -LaunchCount 2 *> desktop.log; 'PASS interactive' | Add-Content desktop.log } catch { $_ | Out-String | Add-Content desktop.log; exit 1 }"
'@
$principal=New-ScheduledTaskPrincipal -UserId 'Administrator' -LogonType Interactive -RunLevel Highest
$task='WinLockLabDesktop'
Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force|Out-Null
try {
    $log="$dir\desktop.log"
    if (Test-Path $log) {Remove-Item $log}
    Start-ScheduledTask -TaskName $task
    $end=[datetime]::UtcNow.AddMinutes(10)
    do {
        Start-Sleep 5
        if ([datetime]::UtcNow -ge $end) {throw 'Desktop timeout'}
    } while ((Get-ScheduledTask $task).State -eq 'Running')
    Get-Content $log
    if ((Get-ScheduledTaskInfo $task).LastTaskResult -ne 0 -or !(Select-String -Path $log -SimpleMatch 'PASS interactive')) {throw 'Desktop validation failed'}
} finally {Unregister-ScheduledTask $task -Confirm:$false}
