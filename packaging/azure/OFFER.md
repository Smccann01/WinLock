# WinLock for Windows Server 2025

Private submission worksheet · WinLock 0.32.9 · Windows x64 Gen 2

## Marketplace listing draft

Investigate unexpected processes, network listeners and sign-ins on a newly deployed Windows Server 2025 VM. WinLock collects observations on the VM. Use the local dashboard to review incidents, inspect supporting activity and decide whether a response is appropriate.

Review startup entries, services, scheduled tasks, accounts and sessions. Follow evidence through the incident timeline and export a report for an authorized responder. Use Shadow Defense to review proposed responses before allowing a change. Security log visibility depends on Windows auditing and permissions.

WinLock monitors the VM deployed from this image. It does not install on other servers in your subscription. An Exchange membership is optional. No hosted exchange service or managed response team is included.

## Proposed pay-as-you-go plan

Use per-vCPU-size pricing. Check the **total per VM-hour** in Partner Center before submitting. These examples exclude Windows, Azure compute, networking, storage and taxes.

| vCPUs | USD per VM-hour | 730 hours |
|---:|---:|---:|
| 2 | 0.03 | 21.90 |
| 4 | 0.05 | 36.50 |
| 8 | 0.08 | 58.40 |

Confirm rates and supported sizes for all remaining rows before enabling public availability. Only the 2-vCPU configuration is in the current test scope. Keep pricing and product identity independent of the desktop Store submission.

## Getting started

1. Deploy a new VM on an isolated network with outbound HTTPS for Windows certificate validation and updates. Use an established private administrative connection such as Azure Bastion. Avoid public RDP exposure.
2. Allow several minutes for the first startup task to verify the installer and start WinLock. In elevated Windows PowerShell run the following commands.

       Get-Service WinLock
       & "$env:ProgramFiles\WinLock\control.exe" version
       & "$env:ProgramFiles\WinLock\control.exe" audit

3. Expect a running service and version 0.32.9. Open WinLock from Start and confirm fresh observations. Review Shadow Defense before changing policy. Protect exported data as sensitive system inventory.
4. If startup fails, inspect Get-ScheduledTaskInfo WinLockFirstBoot, Windows certificate trust and outbound connectivity. The task unregisters after success. Keep a separate recovery connection before taking any network action.
5. Preserve evidence before removing a VM. Deallocate unused VMs in Azure and check for disks and network resources that continue to incur charges.

[User manual](https://tech-academy.online/winlock/user-manual) · [Administrator recovery](https://tech-academy.online/winlock/administrator-recovery) · [Privacy](https://tech-academy.online/winlock/privacy)

## Publisher release checks

- Confirm Entra work login, verified business details, commercial publisher enrollment, payout, tax, customer terms, support contacts, markets and prices.
- Verify signatures on Windows, a clean generalized source, automatic first boot, LocalService, advancing evidence, successful audit, reboot persistence, shortcut and WebView2 runtime. Preserve only a passing private image.
- Test the interactive dashboard separately, update Windows and check image security and Marketplace certification requirements before public submission. Review and grant Partner Center gallery access only when authorized. Run a private preview and verify billing before release.
