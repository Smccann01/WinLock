# Phase 20 · Install, upgrade and recover

Development candidates may be unsigned or signed for a private lab. Check the artifact and release record. Check the actual installer signature before using any public build. Use an isolated Windows x64 VM with WebView2 and a backup of the device state. WinLock remains free and starts in OBSERVE mode. Setup does not enroll devices, enable enforcement, initiate billing or start the Ubuntu receiver.

## Windows

Use **WinLock-Setup.exe** directly or extract the Windows ZIP for the guide, inventory and command wrapper. Compare the installer SHA-256 against a separately trusted release record before execution. Internal hashes detect damaged payloads. A replacement unsigned installer could replace its own checks too.

Close the dashboard and controller. Finish any pending response verification first. Double-click the installer and confirm the elevation and installation prompts. Allow up to 75 seconds for the first sample after service startup. Accept the offer to open WinLock, or run **%ProgramFiles%\WinLock\dashboard.exe** and approve elevation.

For scripted use, run the executable from outside the installation directory in an elevated Command Prompt. Choose the appropriate operation.

| Command | Behavior |
|---|---|
| `WinLock-Setup.exe verify-package` | Check the embedded manifest and all five payload files without installing. |
| `WinLock-Setup.exe install` | Install or upgrade to a strictly newer numeric version. |
| `WinLock-Setup.exe verify` | Check the current release cache, service registration identity and installed executables. |
| `WinLock-Setup.exe rollback` | Switch to the previous saved release and retain the one just replaced. |
| `WinLock-Setup.exe recover` | Restore the last committed version after interruption, finish a first installation or resume removal. |
| `WinLock-Setup.exe remove` | Stop and delete the service, executables and managed rollback files. Keep local records and configuration. |

Run `"%ProgramFiles%\WinLock\control.exe" version` to see the installed release. Run the controller's `audit` command to check the evidence journal separately. Close any program holding an executable open if replacement fails. If the installer reports an interrupted transaction, run **recover** before trying another upgrade.

### What changes

- Schema 1 tracks the current, previous and pending release IDs in **releases\state.json**. An existing pilot with the expected service path, account and files is recorded as 0.0.0. Verify those existing binaries independently before adopting them. The installer cannot authenticate legacy files.
- The installer verifies a cached copy before stopping the service. It disables automatic startup during replacement and starts the candidate under LocalService. It checks the service process ID against the named pipe and requires a sample before enabling automatic startup. On upgrade failure it attempts to restore the previous version. Check the result before relying on monitoring.
- Policy, canary, audit records, telemetry identity, membership keys, offline feeds and SQLite files are retained. Binary rollback does not rewind evidence or migrate databases backward. The investigation case database is separate from the release cache entries. Future incompatible storage changes require a separate migration and recovery test.
- Setup takes the local response lock and refuses an unresolved firewall receipt. Follow [response recovery](RESPONSE.md) first. Removing WinLock leaves sensitive state on disk, including subscription credentials. Manage any paid subscription before decommissioning. Uninstall does not cancel billing.

## Ubuntu x64

Extract the portable archive into a private directory, or install the local package with `sudo apt install ./winlock-tools_0.32.2_amd64.deb`. The Debian package installs four commands in /usr/bin and documentation under /usr/share/doc/winlock-tools. It creates no system service. Run `winlock-fixture -response-demo` or `winlock-fixture -demo` as a regular user. For the archive prefix commands with `./`.

Use the same private working directory when returning to a persistent fleet. Shut down the console and receiver and back up their state before upgrading. Keep the prior package for rollback. The tools store application state outside their binaries. Removing the Debian package leaves operator-created data in place.

## Build and verify

Use Go matching go.mod, Node and npm, Python 3.11 or later, dpkg-deb, Git and Chrome for the UI tests. Set **VERSION** to a new major.minor.patch for each release. Run from the checkout.

```sh
make check package
sha256sum -c bin/SOURCE.sha256 --quiet
sha256sum -c bin/REVISION
(cd bin && sha256sum -c SHA256SUMS)
```

The inventory files list Go modules from built executables and production frontend dependencies from the npm lockfile. Artifact checksums and source hashes identify the build. Neither provides publisher authentication. Keep signing credentials outside the checkout.

### Windows signing preparation

On a trusted Windows signing host with the Windows SDK, configure WINLOCK_CERT_SHA1 to select the publisher certificate in the current user's store and WINLOCK_TIMESTAMP_URL for the provider's HTTPS timestamp service. Set WINLOCK_SIGNTOOL to the trusted SignTool executable path. Run `npm --prefix ui ci`, `npm --prefix ui run build` and `python scripts/release.py --windows-only --sign` from a clean checkout. The script uses [Microsoft SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) with SHA-256 for file and timestamp digests, verifies each signed executable, then packages the signed payload and signs and verifies the installer. Check **bin/SHA256SUMS.windows** from the same run. Use only successful builds. The normal Ubuntu build and Windows test workflow are unsigned.

### Release gates

The Ubuntu tests use a simulated service and real temporary files. The Windows workflow builds an artificial lower version from the same source, checks a damaged installer, installs the baseline, enrolls it on loopback, upgrades, rolls back, upgrades again, audits history and removes the service. Confirm these results on Windows, then test a real prior version, interruption and reboot, ACLs, service removal, filter cleanup, absence of unexpected listeners and publisher signatures in a disposable VM before distribution.

## Validate the Windows desktop

On a disposable Windows x64 desktop with WebView2, extract the verified ZIP, install WinLock and close any dashboard windows. Open an elevated interactive 64-bit PowerShell in the extracted folder and run `.\Test-WinLock.ps1`. The script compares the installer and installed executables with the bundled inventory, checks the service account, waits up to 150 seconds for a second observation, audits history and opens the installed dashboard. It uses Windows UI Automation to check the endpoint name, OBSERVE mode, refresh control and live status. It navigates all five inventory tabs, checks service state and release integrity in Admin, runs a local review and opens Cases, Recovery and Monitoring before closing the window it launched. No enrollment or firewall test is required.

A partial-data warning means the window rendered but one or more collectors reported issues. Review those warnings before deployment. A locked desktop or unavailable accessibility tree can prevent UI verification. The script does not establish publisher identity. Verify the release checksum from a trusted source first.

## Microsoft Artifact Signing on Ubuntu

With a reviewed publisher launcher and an authenticated publisher session, use `python3 scripts/release.py --windows-only --publisher /absolute/path/to/windows-publisher`. The publisher signs the three first-party binaries before the manifest is generated and signs the installer after embedding them. The release builder checks the returned digests, invokes the publisher verifier again and retains each timestamped signature receipt under bin/signed-VERSION/receipts. The unsigned build stays separate. Never publish an incomplete staging folder. Verify the signed installer on Windows before distribution. The ZIP's PowerShell helpers are separate files and are outside the EXE signatures.
