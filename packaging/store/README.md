# WinLock Control Center • Windows test candidate

Store ID 9N4GML7BNWGC · MSIX 1.32.9.0 · desktop pilot 0.32.9 · x64

This unsigned package is for engineering review. A test-signed copy ran on Windows Server 2025 Datacenter. Windows 11 validation and Microsoft certification are pending. See Server-2025-validation.md in the Windows test kit for the lab scope and results. Do not run the EXEs extracted from the archive. They require the package identity. The 1 in the package version meets the Store requirement for a nonzero major version. It does not indicate production readiness.

## How this edition works

The Start menu opens the dashboard. It checks its package family and location, requests administrator access for the protected service interface, and prepares machine-wide state under %ProgramData%\StevenMcCann.WinLockControlCenter_38me16k2e6kdt. It checks the protected directories and seeds policy.json and canary.txt only when missing. Package files stay separate. Controller actions use the package location and check hashes against the packaged manifest.

The package declares WinLockStoreObserver as a manual LocalService service. Approve monitoring when prompted or start it in Admin. Closing the dashboard leaves the service running. After a restart, open the dashboard and start monitoring again. The existing Academy service has a different name, pipe and data location. Do not assume that two active response controllers can safely operate on the same machine. Never enable simultaneous enforcement.

The dashboard checks that the server process on its named pipe is the registered running service. Monitoring starts in OBSERVE mode. A purchase does not turn on automatic blocking. Shadow Defense, policy previews, time-limited response and Arm once retain their original prerequisites and authorization steps. HoneyMesh Exchange is optional. The Store draft sets the purchase price. There is no additional in-app purchase or custom receipt validation in this build.

## Windows Server 2025 lab checks

Use an elevated 64-bit Windows PowerShell session under the installing account. Run `./Test-WinLockStore.ps1 -Server2025` after approving monitoring and waiting for a sample. After removal, run `./Test-WinLockStore.ps1 -Server2025 -AfterRemoval`. These read-only checks do not configure log access or test network restrictions. Avoid applying the Academy audit helper to the Store package because the service identity and paths differ.

## Windows 11 x64 test procedure

1. Use a clean, disposable Windows 11 x64 desktop with WebView2, a snapshot, a test administrator and independent console access. Check the unsigned input SHA-256 against the supplied checksum. Use an approved test-signing process on a copy or a Microsoft-signed private flight. The matching publisher and package identity must be retained. Keep normal Windows security checks enabled. A sideload cannot verify Store purchase behavior.
2. Install the authorized package. Verify the Start menu launches the dashboard directly. Cancel elevation and check that no privileged operation ran. Reopen, approve elevation and decline monitoring. Confirm the service stays stopped. Start observation and wait up to 75 seconds for the first sample.
3. From elevated Windows PowerShell for the same user, review and run Test-WinLockStore.ps1 in the kit. The script inspects package registration, service path and account, file hashes, directory permissions, database presence and policy. It makes no system changes. Run it only after the service starts. Record any difference after Microsoft signing, including hash changes.
4. Verify increasing observation timestamps, service stop and restart, case review, redacted export, shadow evaluation and recovery history. Confirm standard users cannot read the database, secrets or pipe. Verify the separate Academy instance on a second snapshot. Test unexpected preexisting directories and invalid configuration in a disposable lab only. An unsafe state directory should block launch.
5. Confirm the Windows app execution alias resolves to this package. In an elevated terminal run WinLockStoreCtl.exe version and WinLockStoreCtl.exe live status. Verify independent recovery before any authorized lab-only response trial. Keep live response disabled during routine install tests. No dedicated audit changes are installed by the package.
6. Validate reboot, upgrade and rollback with retained evidence. Before removal, cancel pending authorizations, verify no active response and preserve required records. Uninstall through Windows Settings, then run Test-WinLockStore.ps1 -AfterRemoval. Confirm the service and alias are gone. Protected ProgramData may remain. Do not delete retained evidence automatically. Revert the lab snapshot.
7. Independently validate private Store acquisition, price, account changes, clean reinstall and refund behavior. Verify supported operating systems, privacy, support, screenshots, age ratings and capability approval before public submission.

## Rebuild from the workspace

Install the UI dependencies from the lockfile with npm --prefix ui ci if needed. With Go, Node, Python 3 and Microsoft's makemsix available, run bash scripts/store-build.sh from the project root. Set MAKEMSIX to the tool path if it is outside PATH. The command prints its private staging directory. Pass that directory to bash scripts/store-ui-tests.sh to run the ten Chromium fixture suites. The build uses the winlockstore tag and its own UI bundle. No Academy release is repacked.

[Package version rules](https://learn.microsoft.com/en-us/windows/apps/publish/package-version-numbering) · [Service manifest](https://learn.microsoft.com/en-us/uwp/schemas/appxpackage/uapmanifestschema/element-desktop6-service) · [Restricted capabilities](https://learn.microsoft.com/en-us/windows/apps/package-and-deploy/app-capability-declarations)
