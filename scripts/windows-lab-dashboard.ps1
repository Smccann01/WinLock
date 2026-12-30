# Run in an elevated interactive session, after the lab transfer and install.
# Systems Manager Run Command uses session zero and cannot render WebView2.
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
if ([Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
    throw 'Use an interactive Windows desktop'
}
Set-Location C:\WinLockLab
& .\Test-WinLock.ps1
