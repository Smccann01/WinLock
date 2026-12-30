# WinLock • Endpoint observation and response lab

[Current release plan through 1.0](WINLOCK-RELEASE-PLAN.md) · [Control Center 2.0 plan](docs/CONTROL-CENTER-2-PLAN.md) · [HoneyMesh pilot roadmap](docs/PILOT-ROADMAP.md)

## Development candidate 0.32.9

WinLock 0.32.9 adds bounded retries when Windows temporarily prevents saving a reservation, observer status or recovery receipt. The original deadline stays in effect. Persistent errors still stop the write. See the [Windows qualification record](docs/CONTROL-CENTER-ACCEPTANCE.md) for results by build.

The Windows pilot adds [keyboard navigation, in-app help and a counts-only export](docs/DESKTOP-HELP.md). It includes [Arm once](docs/ARM-ONCE.md) for an explicitly authorized Scalpel pilot. Use [Shadow Defense](docs/SHADOW.md) for evaluating a saved policy against live observations and reviewing false positives and misses. The desktop connects [file incidents to manual response](docs/RESPONSE.md#incident-response) using the saved Shield or Scalpel [policy](docs/POLICY-EDITOR.md). See [Using the new desktop](docs/ADMIN.md#using-the-new-desktop) and [Windows acceptance checks](docs/CONTROL-CENTER-ACCEPTANCE.md). Use only in a disposable test VM.

**Windows lab candidate only.** [Live Defense and recovery](docs/RESPONSE.md#live-defense-pilot) are separate from Protect rehearsals. Manual changes require elevation. No automatic response starts on installation.
[Four network response simulations, file bursts and program attribution](docs/CONTROL-CENTER.md). The signed 0.25.0 release remains separate. The earlier signed 0.32.2 candidate [passed two hours on Windows Server 2025](bin/WinLock-0.32.2-qualification.md). Ordinary application ownership, Windows 11 and unattended operation remain unqualified.

[Windows quick start](docs/QUICK-START.md) · Install, launch, check coverage and save a report.

Use **Investigate** for [Windows inventory comparisons, local incident cases, sign-in review and recovery playbooks](docs/WINDOWS-INVESTIGATIONS.md). Additional scans default to manual.

Open the installed Windows dashboard as administrator and choose **Admin**. The [Control center guide](docs/ADMIN.md) covers service management, integrity checks, approval, local response and recovery.

[Optional Security log setup and recovery](docs/AUDIT-SETUP.md). The Windows app remains free. The installer leaves audit permissions and policy unchanged.

[Run the Phase 21 rehearsal or review seven days of live telemetry](docs/PILOT.md). From this checkout run `./bin/winlock-pilot demo --out rehearsal` and open rehearsal/report.html. The quick loopback test uses temporary synthetic identities.

[Installation, upgrade, rollback and signing guide](docs/RELEASE.md). The Windows installer is self-contained. Ubuntu users can choose the portable archive or Debian package. Confirm the signature and qualification status for the exact build before rollout.

## Activity and investigations

[Try the Ubuntu case workflow and Windows activity replay](docs/INVESTIGATIONS.md). The desktop dashboard shows process, TCP and file activity with collector health. The Ubuntu console can keep private cases across restarts, including assignments, notes, disposition history and redacted exports. Local features are free.

## Authenticated telemetry pilot

[Run the Ubuntu receiver demo or enroll a Windows VM](docs/TELEMETRY.md). Run `./bin/winlock-fixture -demo` from the built checkout or `./winlock-fixture -demo` from the extracted Ubuntu archive. The receiver panel supports enrolled summaries without manual transfer. With peer metadata enabled, the console can correlate enrolled summaries with HoneyMesh events without report imports.

## Start on Ubuntu

Open **bin/WinLock-Lab.html** in Chrome or Firefox. This single file contains the React dashboard and two simulated HoneyMesh nodes and three simulated Windows endpoints. The Go engine processes Windows replay data through SQLite. It needs no Windows installation, web server or network connection. It never monitors the Ubuntu machine.

1. Click the **25s apart** match from EDGE-01 to ATLAS-07. It opens the matching TCP connection. Choose Findings, expand **HoneyMesh peer match** and note the PID. Find the corresponding process and TCP peer using the Processes and Network tabs.
2. Click Play to restart the 12-minute scenario. Pause at 14:05 UTC to examine a burst of failed sign-ins. At 14:11 inspect the changed canary and new image.
3. Switch to NOVA-02 for a driver registration change or ORBIT-11 for a comparison with no findings.
4. Add an analyst note and export a JSON report. Notes are kept in memory by snapshot until export. Export before changing datasets or closing the page.
5. **Import reports** accepts Windows JSON exports and HoneyMesh /api/events JSON arrays together for offline comparison, up to 30 files and 32 MiB combined. Select files together to replace the current dataset. Synthetic exports are marked and rejected as live input. Source identity is unverified. Treat reports as sensitive and untrusted.

## Unified console on Ubuntu x64

Two independent integrations are available. The Ubuntu console reads the HoneyMesh dashboard API. The Windows agent optionally reads the HoneyMesh Exchange machine API. Their credentials are different. Neither is configured by default.

Create a private report folder and put the WinLock JSON exports in it. This directory must contain only the reports intended for the operator. Point the console at your own HoneyMesh dashboard origin without a trailing slash. Use HTTPS or an explicit loopback HTTP address and port. Replace the example origin below. Omit the -honey argument and the token prompt for a reports-only console.

```bash
mkdir -p -m 700 "$HOME/WinLock-reports"
read -rsp "HoneyMesh dashboard token: " HM_ADMIN_TOKEN
echo
HM_ADMIN_TOKEN="$HM_ADMIN_TOKEN" ./bin/winlock-console -reports "$HOME/WinLock-reports" -honey https://honey.example.org
unset HM_ADMIN_TOKEN
```

Open the private URL printed in the terminal. The console listens on 127.0.0.1 with a random port and access path. Keep that URL private and stop the process with Ctrl+C when done. The Go server presents X-Honey-Token to GET /api/events. The token may have administrator privileges. The server sends only timestamp, attacker IP, node, service and type from the HoneyMesh response to the browser. It never submits a ban or exports packet payloads. The offline HTML also accepts a raw HoneyMesh event array from a local JSON file, which may itself contain sensitive payloads.

The browser refreshes every 15 seconds. The bridge rereads up to 30 local reports within 32 MiB and requests up to 500 recent Linux events. Full Windows report delivery remains file-based. For optional outbound telemetry from enrolled agents, see the separate receiver panel. The console does not fetch from remote Windows PCs. A match links the closest Linux event within five minutes on either side of the Windows sample to the same remote TCP IP, grouped by report and PID. A shared address is an investigation lead. NAT, shared hosting and clock differences affect interpretation. Overview export saves matches, Linux event metadata and report names/timestamps. Select a Windows endpoint to export its full snapshot and analyst note.

## Free Windows app and optional HoneyMesh Exchange

WinLock runs locally for free without signup. [HoneyMesh Exchange](https://honeymesh.io/subscribe) membership costs $5 USD per Windows device per month. No Linux purchase is required. Hosted enrollment is staged for release. Until the Exchange operator enables Windows enrollment and checkout, the app stays usable locally.

1. Open **HoneyMesh Exchange** in the installed Windows dashboard. **Subscription details** opens the public plan page. Start **Subscribe** on the device you intend to enroll so the checkout is linked to its key.
2. Complete Stripe Checkout in the browser. Select **Activate** on that same installation after the Exchange processes payment. The next successful agent sample shows the connection and reviewed community bans. Use **Manage billing** on the same installation for subscription changes.
3. To propose a ban, enter a public IP restricted locally by WinLock within the last five minutes. Select **Preview**, verify the IP and select **Confirm and share ban**. This submits a 60-second proposal with a hashed audit reference and fixed classification fields. Raw logs and process details stay local. Imported reports and correlation results alone cannot be submitted. Approved community bans are advisory and never trigger automatic restrictions.

Protect the installation's secrets directory. Keep membership.key for billing access. Removing hosted.json stops hosted feed use on the next sample and allows any configured private or offline feed to resume. Deleting files or uninstalling does not cancel billing. When a hosted credential exists, a failed paid-seat check disables hosted data for that cycle without switching sources. Local monitoring continues.

## Optional private signed Exchange pulls on Windows

Use an already enrolled node dedicated to WinLock with authorized sharing. The installer creates a restricted secrets directory. In that directory create **%ProgramFiles%\WinLock\secrets\exchange.json** with these keys, using real values only on the endpoint. The credential file is plaintext. Check the ACL after provisioning and never include credentials in the reports folder or a support bundle.

```json
{"Origin":"https://exchange.example.org","NodeID":"dedicated-node-id","Secret":"provisioned-node-secret"}
```

The agent checks this file every sample. It reads signed GET /api/hm/config and GET /api/hm/attack-snapshot?trustThreshold=80 over HTTPS with redirects disabled. Sharing must be enabled, license status active and kill switch explicitly false. The client verifies response HMAC, timestamp and body digest. It accepts complete snapshots with at most 2,500 records, using only approved IPs with confidence 80–100. Remaining lifetime is limited to 300 seconds from the snapshot time. A new complete snapshot replaces the previous set. A failed pull produces an issue and zero live matches for that cycle. The private integration is read-only.

**Do not put credentials in the installation root.** The separate root exchange.json is only for unsigned offline indicators. The credential file takes precedence. With no hosted credential, removing both files disables feed matching on the next sample.

## Scope of the ten increments

| Phase | Working increment | Remaining scope |
|---|---|---|
| 2 · Visibility | TCP ownership, selected Security events, process snapshots, three file fingerprints | Continuous ETW and broader directory monitoring |
| 3 · Intelligence | Bounded per-host image and peer history, five-minute sign-in correlation, joint image and feed finding | Maintenance windows and role-aware learning |
| 4 · Enforcement | Separate Windows CLI for a timed single-IP WFP rule | Native validation, policy automation and recovery-access-aware isolation |
| 5 · Recovery | Backup, restore and verify the WinLock policy | OS configuration repair and user-file recovery |
| 6 · Collective defense | Signed Exchange snapshots and offline mergedFeed reader | Hosted rollout and live moderation qualification |
| 7 · Kernel visibility | Driver registration inventory and drift rules | No kernel driver. Evaluate missed activity before introducing one |
| 8 · Fleet | Ubuntu console with live Linux event reads and Windows report correlation | Remote administration and policy distribution |
| 9 · Replay | Portable five-host incident lab | Replay custom raw event streams |
| 10 · Evidence | Whole-journal verification, report export and analyst notes | External trust anchor and signed reports |
| 11 · Validation | Ubuntu browser checks, Windows workflow and release checksums | Run Windows checks and sign the installer |

The service accepts only version 1 OBSERVE policies. It never applies restrictions by itself. DEFEND and LOCKDOWN are unavailable. Development candidates are unsigned. Check the publisher signature on distributed builds. Use a disposable Windows x64 VM until native testing is complete.

## Windows test installation

On a disposable x64 VM with WebView2, close the dashboard and run **WinLock-Setup.exe**. The optional ZIP includes install.cmd for elevated command-line use. Setup installs to %ProgramFiles%\WinLock, registers the automatic LocalService agent and checks for a sample. Use [release recovery](docs/RELEASE.md) after an interrupted upgrade.

Run the following in the elevated Command Prompt after the first sample, allowing up to a minute.

```bat
cd /d "%ProgramFiles%\WinLock"
sc.exe query WinLock
dashboard.exe
control.exe audit
control.exe export > "%USERPROFILE%\WinLock-report.json"
```

Use a new filename to preserve earlier exports. Command Prompt redirection preserves UTF-8. Compare inventory and event IDs with Task Manager and Event Viewer. Open an application for two minutes. Close and reopen the dashboard to verify the service kept sampling. Check that a standard user cannot access the named pipe or database. Stop the service and check the dashboard reports disconnection within 20 seconds. Restart it and check history continuity.

Security events require enabled audit categories and permission to read the Security log. LocalService can lack access. The installer leaves existing audit settings and log permissions unchanged. Collection errors appear as partial data. An empty audit stream does not establish that nothing happened.

To troubleshoot startup, stop WinLock and run agent.exe from an elevated console. Use Ctrl+C to exit before restarting. To remove the managed service and programs, run `WinLock-Setup.exe remove` from an elevated Command Prompt. Credentials, configuration and evidence remain on disk.

## Response and rollback

[Phase 19 setup and rollback drill](docs/RESPONSE.md) covers protected networks, a separate recovery service, cancellation and post-reboot checks. Run `./bin/winlock-fixture -response-demo` on Ubuntu to simulate the lifecycle with local TCP checks.

- **Preview** with `control.exe restrict IP` on an isolated Windows VM. Configure `secrets\response.json` first. Use one eligible IP from a recent sample that still has an established TCP connection.
- **Apply** only from an elevated console with independent recovery access. Add `--approve` for a 60-second restriction on new outbound connections to that IP. Loss of the configured recovery path or Ctrl+C requests early cleanup. Use `control.exe verify-rollback` after interruption or reboot. Native Windows validation remains pending.
- **Repair policy** with `control.exe repair-policy --approve` while the service is stopped. The tool backs up an invalid policy alongside the executable, writes the default OBSERVE policy and validates it. A valid policy is left alone. Review any backup before restoring it manually. Restart the service and check the dashboard. Approved actions are logged to response.jsonl. A forced exit can omit the final entry.

## Data and limits

- Each minute the agent samples running images and parents via Toolhelp, TCP endpoints via netstat, and up to 100 System records. The filtered Security query reads 100 records and retries once with up to 512 if the prior record is missing. The retry replaces the first result to avoid double counting. A burst of 512 or more matching records can still produce a gap. Security IDs include 4624, 4625, 4688, 4689, 4720, 4732 and 4740. Audit fields include usernames, addresses and process paths. Event messages and command lines are omitted. Short-lived activity, PID reuse, audit gaps and busy logs can cause misses. A missing cursor raises a warning.
- The first three successful inventories warm the baseline. Image names and peer addresses are retained up to 4,096 each. Novelty and simultaneous events are review signals. Neither proves malicious activity. The login burst rule counts at least five observed failures across the host over five minutes. Findings describe the current sample. New findings enter Activity. The chart uses the latest 200 timeline events, so high volumes can truncate it.
- File checks cover the hosts file, policy.json and canary.txt up to 8 MiB each. Changes compare successive readable samples. Driver evidence comes from service registry keys, not loaded-memory inspection or signature verification. Inaccessible keys can affect drift results.
- For optional HoneyMesh matching place a fresh, independently verified Exchange export in exchange.json beside agent.exe. Example input is `{"mergedFeed":[{"attackerIp":"203.0.113.42","confidence":96,"ttl":300,"status":"active"}]}`. Only non-private unicast peers with confidence 80–100 and approved, active or omitted status qualify. Positive TTLs are capped at 300 seconds from file modification time. Copying with a new timestamp can revive old entries. This offline file has no built-in authentication. It never triggers automatic enforcement.
- The local pipe permits administrator reads and full access for SYSTEM and LocalService. The dashboard refreshes every 15 seconds. SQLite keeps 1,440 samples in data/observe.db. Each JSON payload has a SHA-256 checksum. The audit command checks all retained rows and internal sequence gaps and prints an aggregate digest. A writer could recompute checksums or truncate history. There is no encryption or signature. Restrict access to reports and logs as well as the database.

## Reproduce on Ubuntu

Use Go as pinned in go.mod, Node 22 with npm, GNU Make and zip. Run from the repository root.

```sh
make lab       # regenerate the standalone replay
make check     # portable tests, Windows vet, Chrome replay, reports and receiver tests
make package   # rebuild the lab, cross-compile Windows x64 and create ZIP + SHA256SUMS
cd bin && sha256sum -c SHA256SUMS
```

The browser test uses /usr/bin/google-chrome or CHROME_PATH. The GitHub Actions workflow in .github/workflows/windows.yml builds on a hosted Windows runner and checks installation, collection, pipe reads, export, audit and service restart. It deliberately leaves WFP enforcement and interactive WebView2 checks for a disposable VM. No remote is needed for the Ubuntu tests.
