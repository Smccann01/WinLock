# WinLock 0.32.9 · Windows 11 desktop validation

**Pending native execution.** Run this kit on a clean, disposable Windows 11 x64 desktop with WebView2, a working trust store and an interactive Administrator session. Take a VM snapshot first. The runner refuses existing WinLock installations and retained evidence. Keep the desktop unlocked throughout. Use a trusted local directory with access restricted to the test administrator. Follow the machine's PowerShell policy.

The kit contains the original signed release archive and a separate unsigned PowerShell test runner. Only the four Windows executables carry publisher signatures. The expected inner ZIP SHA-256 is
`b0aa74b28e3fa349a94cbd5121e83737d98a234a6c34d876d12ad3605cf233bd`.

## Run

Extract the outer kit only. Open elevated 64-bit Windows PowerShell in the extracted directory. The first command checks the OS, package, setup signature and embedded payload. The second repeats preflight, installs the application and removes it after testing.

~~~powershell
.\Test-WinLock11.ps1
.\Test-WinLock11.ps1 -InstallAndTest
~~~

Each invocation creates a separate Results folder. Collect the full run's **result.json** and **desktop.log**. Keep the logs private. The script leaves the evidence database, extracted files and test profiles on the guest. Revert the disposable VM after collecting results. If setup failed partway, check the reported error and revert the VM. Never use an everyday PC as the disposable target.

## Interpret results

- **Preflight only** means installation and UI checks have not run.
- **Desktop smoke passed** requires valid signed binaries, running LocalService service, advancing evidence, five fresh launches within 60 seconds each, inventory navigation, Help, Admin and Investigations checks and verified removal.
- **Review required** flags at least one slow launch or partial coverage. Inspect the warnings and record the affected collectors. The runner leaves Windows audit policy unchanged.
- **Failed** means a required step or cleanup failed. A missing or interrupted result also leaves validation open.

## Separate manual and lab checks

Use a separate disposable snapshot with the same signed build installed for these checks. Record build, edition, scale, runtime version and observations for each run.

1. As a standard user, verify read-only navigation and decline elevation. Check that no new policy or authorization appears.
2. Check the navigation rail, keyboard focus, scrolling, F1, F6 and Escape at native 100%, 150% and 200% scaling. Repeat with Narrator and a contrast theme.
3. Cancel a summary save, save to a new file and attempt an existing name. Verify the prior file remains unchanged and the summary contains only the format marker and six counts.
4. Use the isolated routed lab and an independent recovery path for live defense checks. Verify the second client, denied and allowed connections, filter removal and rollback receipts. Keep the two-hour endurance record specific to the tested build.

The desktop script does not enable Security auditing, authorize a response, install filters, exercise endurance or publish anything.
