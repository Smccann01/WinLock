# WinLock Control Center on Windows 11

Private validation for MSIX 1.32.9.0 x64 • Store product 9N4GML7BNWGC

Use a licensed, disposable Windows 11 x64 PC or VM with WebView2, an administrator account and a clean snapshot. Use the same account for installation and the checks. Keep normal Windows security policies enabled. Never install this test copy on a production PC. The kit contains no signing keys. The application has passed a Server 2025 lab run. Windows 11 results are pending.

## 1. Establish a clean baseline

Extract this ZIP to a new local folder. Review the scripts and open 64-bit Windows PowerShell 5.1 as administrator there. If script policy prevents execution, use your organization's approved signing process. Keep the original MSIX in the folder for every phase. Each check prints a short JSON result on success and stops on a failed check.

```powershell
.\Check-Windows11.ps1 -Stage Before > 01-before.json
```

## 2. Install one of the following builds

For a Microsoft-signed test distribution, use the approved Store link and record the displayed price, account entitlement and installation result. Do not purchase without authorization. Skip the local signing steps. A private sideload only tests Windows functionality.

For a disposable offline test, install the [Windows SDK signing tools](https://developer.microsoft.com/windows/downloads/windows-sdk/). Review [Microsoft's certificate instructions](https://learn.microsoft.com/en-us/windows/msix/package/create-certificate-package-signing) and [SignTool instructions](https://learn.microsoft.com/en-us/windows/msix/package/sign-app-package-using-signtool). Only proceed with authorization to add temporary machine trust. These commands sign a copy and delete the nonexportable test key. Keep the public certificate for cleanup. If any command fails, stop and revert the snapshot.

```powershell
$ErrorActionPreference='Stop'
$tool=Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\10.*\x64\signtool.exe" | Sort-Object FullName -Descending | Select-Object -First 1
if (!$tool -or (Get-AuthenticodeSignature $tool.FullName).Status -ne 'Valid'){throw 'Check Windows SDK installation'}
$inputFile='.\WinLock-Control-Center-1.32.9.0-x64-UNSIGNED.msix'
if ((Get-FileHash $inputFile).Hash -ne '94089160ddb2d7297595ffcd5694fcbb06236f096d53383e47a84c7ca9e58a53'){throw 'Unexpected MSIX'}
if ((Test-Path .\lab.msix) -or (Test-Path .\lab.cer)){throw 'Use a fresh folder'}
Copy-Item $inputFile .\lab.msix
$cert=New-SelfSignedCertificate -Type Custom -Subject 'CN=3EE2D38F-5FDD-4F14-A4C6-7C8F99F97A27' -FriendlyName 'WinLock disposable lab only' -KeyUsage DigitalSignature -KeyExportPolicy NonExportable -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(2) -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3','2.5.29.19={text}')
try {
    Export-Certificate -Cert $cert -FilePath .\lab.cer
    & $tool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint .\lab.msix
    if ($LASTEXITCODE){throw 'Signing failed'}
} finally {
    Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey
}
Import-Certificate -FilePath .\lab.cer -CertStoreLocation Cert:\LocalMachine\TrustedPeople
$sig=Get-AuthenticodeSignature .\lab.msix
if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint){throw 'Signature mismatch'}
Add-AppxPackage -Path (Resolve-Path .\lab.msix).Path
```

## 3. Check launch, consent and persistence

1. Run the Installed check before opening WinLock. Use the Start menu, decline elevation if prompted and verify the observer remains stopped. Reopen, approve elevation and decline monitoring. Repeat the Installed check. Record any missing prompts.
2. Open WinLock again, approve monitoring, wait 75 seconds and run Monitoring. It takes another 75 seconds. Review the coverage fields even if the result says PASS. A fresh sample alone cannot prove complete event coverage. Capture the dashboard, Admin and Shadow Defense with nonsensitive lab data. Do not upload screenshots containing hostnames, account names or IP addresses.
3. Close WinLock and restart Windows. Before opening WinLock, run Rebooted. Compare BootUTC with the first run. Relaunch, approve and repeat Monitoring. Confirm the sequence advanced beyond the last result before reboot. Confirm old cases and history remain visible. Check a counts-only export locally. Leave enforcement disabled on this PC.

```powershell
.\Check-Windows11.ps1 -Stage Installed > 02-installed.json
# After declining monitoring
.\Check-Windows11.ps1 -Stage Installed > 03-declined.json
# After approving and waiting for the first sample
.\Check-Windows11.ps1 -Stage Monitoring > 04-running.json
# After a real Windows restart, before reopening the app
.\Check-Windows11.ps1 -Stage Rebooted > 05-rebooted.json
# After approving monitoring again
.\Check-Windows11.ps1 -Stage Monitoring > 06-resumed.json
```

## 4. Remove and verify

Use Windows Settings to uninstall WinLock Control Center. Run the final check. Protected machine data can remain. For the local signing route only, remove the exact lab certificate as shown. Revert the clean snapshot after preserving the reviewed JSON files and test notes outside the VM.

```powershell
.\Check-Windows11.ps1 -Stage Removed > 07-removed.json
# Local signing route only
$lab=[Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path .\lab.cer).Path)
if ($lab.Thumbprint -ne (Get-AuthenticodeSignature .\lab.msix).SignerCertificate.Thumbprint){throw 'Check lab certificate'}
$path="Cert:\LocalMachine\TrustedPeople\$($lab.Thumbprint)"
Remove-Item -LiteralPath $path
if(Test-Path -LiteralPath $path){throw 'Certificate remains'}
```

Log untested items explicitly. The script does not verify standard-user prompts, accessibility, Store purchase, account switching, refund, upgrade, coexistence or response behavior. Conduct those checks separately under an approved test plan. Never run concurrent response controllers.
