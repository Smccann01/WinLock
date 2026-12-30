#Requires -Version 5.1
$ErrorActionPreference='Stop'
$root = Join-Path $env:ProgramFiles 'WinLock'
$setup = Join-Path $PSScriptRoot 'WinLock-Setup.exe'
function Check-File($Path,$Digest) {
    if ((Get-FileHash -LiteralPath $Path).Hash -ne $Digest) { throw "Hash mismatch $Path" }
    if ((Get-AuthenticodeSignature -LiteralPath $Path).Status -ne 'Valid') { throw "Signature invalid $Path" }
}
function Setup-Run($Action) {
    $result = Start-Process -FilePath $setup -ArgumentList $Action -Wait -PassThru
    if ($result.ExitCode -ne 0) { throw "Setup failed $Action" }
}
Check-File $setup '37a9fb14d065efb4a2b0b66681632ffcd9c8313d3b3cd797d82c65a0d72faaca'
Setup-Run 'verify-package'
if ($env:WLStageOnly -eq '1') { return }
if (!(Test-Path $root)) { Setup-Run 'install' }
Setup-Run 'verify'
Check-File "$root\agent.exe" '5817fa570b7131ea194e558c72006b031c51654c349346a1a4a4deb43c708e7c'
Check-File "$root\dashboard.exe" 'ea711e57093e221b030c8f40b07e8fa4d71e99f64680709dd46e38f79deb580c'
Check-File "$root\control.exe" 'ccfc10a801170083b35e1e9ed55e218177e8eeac41c38b81c64f9eeba4118600'
$svc = Get-CimInstance Win32_Service -Filter "Name='WinLock'"
if ($svc.State -ne 'Running' -or $svc.StartName -ne 'NT AUTHORITY\LocalService') { throw 'Service not ready' }
$link=(New-Object -ComObject WScript.Shell).CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\WinLock.lnk")
$link.TargetPath="$root\dashboard.exe"
$link.WorkingDirectory=$root
$link.Save()
Unregister-ScheduledTask -TaskName WinLockFirstBoot -Confirm:$false
