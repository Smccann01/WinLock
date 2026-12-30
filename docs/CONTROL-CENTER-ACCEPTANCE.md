# Control Center · Windows acceptance record

**Development only.** The signed 0.32.2 endurance run used a closed desktop and a cooperative client. Keep those results separate. Record the exact ZIP hash and signature status for each 0.32.8 test.

## December 19, 2026 · Server 2025 desktop

These results apply to one disposable Windows Server 2025 Datacenter x64 machine, build 26100, WebView2 158.0.4370.61 and a private routed listener. The interactive tests used an elevated Administrator desktop at 96 DPI. Each version has its own Windows archive and signatures.

| Check | Signed 0.32.8 | Signed 0.32.9 |
|---|---|---|
| ZIP SHA-256 | `0423dc84964cd949f196c1b913eff33e70150c9dcfcf4b6c7b04569c08556913` | `b0aa74b28e3fa349a94cbd5121e83737d98a234a6c34d876d12ad3605cf233bd` |
| Native setup | Upgrade from signed 0.32.2 | Upgrade, rollback to 0.32.8 and reinstall with history retained |
| Five fresh desktop processes | 2.807–3.546 s after checker correction | 2.835–3.779 s |
| Keyboard and Help | Arrows, Home, F6, nested F1, Escape and focus return passed | Same checks passed |
| Redacted summary | Cancel and save passed, six counts and a format marker | Same checks passed |
| Manual restriction and recovery | Three Shield and three Scalpel releases, including timed recovery for each | One manual release per scope |
| Arm once | Six completed trials, three on each side of eligibility. One additional reservation write failed before filtering | One eligible trial passed with manual release after automatic intervention |
| Two-hour service run | 121 scheduled checks passed. Strict poll cadence failed once | No two-hour run |

The original desktop checker expected a retired label. A separate test revision with SHA-256 `0afd0e2ad731dd3b331350cd0376d21634e64fab9109fc7cc7408220f9da9699` changed the PowerShell checker only. The five launches measure repeated fresh processes after WebView2 initialization. The first 0.32.8 startup took about 145 seconds and needs separate cold-start investigation.

### Coverage and scope

The 0.32.8 service ran from 07:21:34 to 09:21:35 UTC with intermittent desktop use. The agent process stayed the same. All 121 checks reported available Security log access, active subscription, directory watching, zero issues, zero gaps and zero dropped events. Five monitored workloads passed. The concurrent hour included 1,615 audit reads, 341 exports, 150 TCP events and 110 observed process events. The largest working set was 72,638,464 bytes.

One poll at 07:26:37 saw sequence 8 again at age 66.62 seconds. The next saw 10. This failed the additional one-increment-per-poll check. The 150-second freshness limit held. Full database audits passed through 124 records, including contiguous IDs and payload checksums. Investigate timing before claiming uniform one-minute freshness.

The private route used 203.0.113.42 on TCP port 9443 and a separate recovery endpoint. The client cooperated with identity collection. A second executable path used identical bytes. Fresh connections from both were denied under Shield. Only the selected path was denied under Scalpel. Each completed intervention had a distinct receipt, restored both clients and passed an independent check for absent filter and sublayer. A declined Shield prompt left controller state and connectivity unchanged. Shadow stopped after desktop reopen without changing the prior receipt. Five successful one-shot trials occurred during the service run and the sixth followed it. The 21-minute reservation cooldown was respected.

Restoring default audit settings produced a visible partial-data warning. An initial post-run task expected Connected and stopped before approval. A later 0.32.9 attempt with partial coverage found no eligible pair in the test window. With temporary auditing enabled, the manual trials passed. Treat partial coverage as a reason to investigate data availability before relying on a response.

### Reservation failure and follow-up

Windows denied replacement of live-arm.json in one 0.32.8 attempt. The controller stopped before installing a filter. Isolated Windows tests reproduced denial with a file held open. The identity of the reader in the live failure is unknown. Version 0.32.9 retries only the same staged file replacement for a total backoff of at most 510 ms. It does not reissue the defense action. Three runs each of transient lock, persistent lock and retry-bound tests passed on Windows. A persistent lock preserved both files.

On the signed 0.32.9 build, the last authorized reservation was recorded at 09:49:15 UTC, more than 21 minutes after its predecessor. A probe from the selected path was denied at 09:49:17. The second path connected. Both paths connected after manual release at 09:49:20 and the independent check confirmed removal. A single successful integration trial does not establish the failure rate under contention. The final audit checked 158 samples. Windows confirmed restoration of the original channel ACL, service SID mode and all three audit categories. Uninstall removed the service and agent while leaving the evidence database on the disposable guest.

The remaining checklist includes Windows 11, standard users, Narrator, native 150% and 200% scaling, overwrite handling, ordinary applications, cancellation races, recovery faults and a full endurance run on the patched build. Keep both builds private. Continuous unattended protection and endpoint isolation remain unqualified.

## Local checks

Run `make check` and `go test -race ./...` from the project root. The desktop fixtures use Chromium and simulated native bindings. The controller session tests cover simultaneous observers, a stale heartbeat, malformed data, cooldown and expiry. The desktop suite exercises navigation, incomplete status, pending one-shot, paused recovery, delayed reads, unavailable service, identity evidence and a simulated release. The layout suite runs at 1440 × 1000, 1180 × 800, 800 × 560 and 640 × 448. These are viewport dimensions. The native window normally has an 800 × 560 minimum.

## Windows acceptance checklist

Use the exact signed candidate on an approved disposable machine with an independent console. Record the build hash, account type, OS build, scaling and results. Stop a trial on any unexplained loss of management access or unresolved receipt.

| Scenario | Evidence needed for a pass |
|---|---|
| Installed desktop | Five cold WebView2 launches. Verify service state, computer name and UTC time. Confirm keyboard navigation, focus return, scrolling at 100%, 150% and 200% and readable high contrast. |
| Read-only startup | Compare policy files, approval history and filtering state before and after navigation. A standard account cannot change host settings. The administrator view does not grant consent on launch. |
| Session visibility | In a separate authorized lab console start shadow, then test one-shot separately. Check heartbeat and SID against that console. Interrupt during the wait. Observe stale or ended state and remaining cooldown. A stale record cannot imply either current authority or successful recovery. |
| Policy editor | Open the native picker. Refuse linked or replaced executables, management peers, changed settings, expired previews, active sessions and an unreachable listener. Decline the Windows prompt. Verify no policy or filter changes after each refusal. Interrupt a staged save and check the prior settings. Save both scopes in separate runs, reload and compare values, check one-shot permission is disabled and verify the selected time limit with fresh TCP probes. Repeat with an older two-file configuration. |
| Live recovery | On approved test destinations, exercise a live response and a separate manual response. Confirm correct release routing, reopening while another controller runs, failed recovery, delayed checks, verified removal and restored traffic. Confirm dashboard closure cannot silently renew consent. |
| Collection fault | Stop the agent in a separate fault run. Verify that stale observations cannot authorize a new response and the independent recovery path remains usable. Recheck service failure reporting after recovery. |
| Identity | Use unmodified standard-user clients. Include two executables, concurrent instances, PID reuse, inaccessible images, replaced binaries and shared peers. Match process start, path, digest and destination independently. Record unknown ownership explicitly. |
| Qualification | Repeat the full two-hour protocol including minute 71 with the desktop open. Measure dashboard and controller polling overhead, audit and export contention, retained records and gaps. Restore settings and verify cleanup. |

Record any skipped scenario as open. Do not substitute a browser fixture for an installed Windows result.

## Increment 5 · Manual response

Local checks use Go tests and Chromium with simulated Windows bindings. The fixture exercises the review flow. It cannot establish native filtering or recovery.

**Pending on signed Windows builds**

- Start in the installed elevated dashboard. Check a matching unresolved incident and the standalone Live Defense path. Verify the Windows prompt defaults to No. Decline, let a preview expire, change the incident during approval, advance the service sample and try a repeated click. Verify refusals create no filters and a successful submission executes only once.
- Run three consecutive approved routed trials per scope through the desktop. Record build hash, operator, incident revision, decision, evidence sequences, duration, timestamps and receipt. Use fresh TCP connections to the observed and alternate ports. Verify denial on the target and continued access to an unrelated peer and the recovery listener.
- Check a second program at a different path against the same destination. Expect access under Scalpel and denial under Shield. Record existing sessions separately. Confirm independent console access throughout.
- Exercise early release and timed expiry for each scope. Verify connectivity returns, the matching receipt is verified and independent inspection finds no remaining filters. Check that an unresolved receipt prevents another response. Preserve redacted evidence and report any failure before qualification.

## Increment 6 · Shadow Defense

Local SQLite tests cover duplicate starts, consecutive duplicate suppression, reopening, stale heartbeats, expired writes, concurrent label corrections, stop and rate denominators. Chromium uses simulated bindings for the desktop lifecycle. The fixture's labels are synthetic.

**Pending on signed Windows builds**

1. Record baseline filter inventory, independent console access and connectivity to the target, alternate port, unrelated peer and recovery listener. Disable separate trials. Start a timed desktop observer, close the dashboard, reopen and confirm the same session, owner, scope and deadline.
2. Exercise known eligible and ineligible cases. Compare decisions with the independent timeline and ground truth. Verify zero new filters, no consumed approvals and uninterrupted fresh connections throughout. Record the denominators and missing outcomes.
3. Confirm acknowledged stop, automatic expiry, policy expiry, controller interruption and stale heartbeat handling separately. Check that a stopped observer never resumes on restart. Repeat at scaled desktop sizes and verify labels persist across restart.

## Increment 7 · Arm once

Local tests cover single-use review, policy and operator binding, cancellation versus dispatch, expiration, cooldown, fingerprint reuse, desktop reopen and matching cleanup. Chromium uses simulated bindings. The Windows worker and WebView2 require separate native evidence.

**Pending on signed Windows builds**

1. Verify the installed desktop rejects Shield, a manual-only policy, missing authorization, changed executable, insufficient policy lifetime, unavailable recovery, stale consent and a different operator. Decline the Windows prompt. Confirm zero reservations and filters after refusal.
2. Complete three trials with eligibility already present and three with evidence arriving after reservation. Respect cooldown and require distinct authorized fingerprints. Record the build, session ID, operator, decision, timing and receipt. Confirm at most one intervention and no renewal after restart.
3. Cancel during the wait and at the dispatch boundary. Require explicit controller acknowledgement before reporting cancellation. Check the release path when dispatch wins. Separately test desktop exit, controller exit, expiry, reboot, pause and recovery failure. Check no replay and no early rearm.
4. Verify fresh connection denial for the selected program, continued access by the control client, unrelated traffic and independent management. Check release, filter absence and restored connectivity independently. Preserve redacted evidence and halt qualification on any unresolved outcome.

## Increment 8 · Accessibility and release preparation

Local Chromium fixtures exercise keyboard entry, section traversal, F6, nested F1 help, Escape and return focus. Forced colors and reduced CSS viewports exercise reflow. Go tests check that extra fields cannot enter the summary and that missing counts remain distinct from zero.

**Open on signed Windows**

- Run Test-WinLock.ps1 with five fresh launches on an interactive desktop. Record WebView2 and Windows versions, display scaling, startup times and signature results. Check Help and the two pilot sections without granting authority.
- Repeat at native 100%, 150% and 200% with Narrator and a contrast theme. Check the names, selected section, dialog boundaries, keyboard focus, scroll reachability and status messages. Confirm an active approval remains accessible and independent recovery is available.
- Save a summary, cancel another save, try an existing filename and inspect the JSON for only the six counts. Verify a private full report retains its evidence. Confirm no data leaves the machine.
- Preserve a separate signed desktop endurance record. Check upgrades, standard-user denial, decline and approval, repair, rollback, uninstall and routed recovery. Keep distribution on hold until each applicable gate is resolved.
