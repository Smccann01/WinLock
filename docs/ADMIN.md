# WinLock 0.32.9 · Windows control center

[0.32.9 inventory, Windows consoles, custom watches and alert replay](CONTROL-CENTER.md)
 
[Live Defense pilot, policy format and recovery](RESPONSE.md#live-defense-pilot)

Install the pilot in a disposable Windows x64 VM with WebView2 and an independent console. Open the installed **%ProgramFiles%\WinLock\dashboard.exe** as administrator. Select **Admin** beside Refresh. The button remains available when the service is offline. No subscription or network account is required.

## Using the new desktop

Use **Help** or **F1** on the dashboard or in the control center to open [the local guide](DESKTOP-HELP.md). The guide keeps a copy of the current counts while you review them. **Save redacted summary** saves only six counts. Use **Export report** for private investigation evidence. Review the selected export before sharing anything.

For an unresolved executable change, open **File incidents → Check incident eligibility**. Review the evidence and scope before entering a reason. Windows asks separately for approval. See [Incident response](RESPONSE.md#incident-response) for prerequisites, refusal conditions and recovery.

**Overview** shows three separate questions. Is the service collecting evidence? Has a controller recently reported activity? Did cleanup succeed for the last recorded response? **Connected** means the dashboard received a sample. A policy can be configured while there is no active restriction. Ordinary local monitoring remains free.

1. On the left, use **Workspace** to collapse or restore the shortcuts. Open **File incidents**, **Defense**, **System**, **Recovery & history** or **Decision settings**. The **Admin** button still opens the full list. Use the close button or Escape to return to the dashboard when an operation is not in progress.
2. Check the host and observation time. Select **Refresh** if the data appears old. Check audit access, file watching, subscriptions and gaps before drawing conclusions. A standard-user window may show controller status as unavailable. Use the installed, elevated dashboard for response work.
3. Open **Processes** and expand an image, or open **Network** and expand its identity evidence. Compare the PID, process start time, path and on-disk SHA-256 with the endpoint and decision timestamps. An IP decision can relate to a different instance. A filename alone does not establish ownership.
4. Under **File incidents**, select an item and expand **Investigate current evidence**. This compares the incident path with the latest recorded executable paths. Expand **Evidence timeline** to see the earlier changes. A process observed now may have had no involvement in the earlier change. Closing the evidence disclosure leaves the selected incident in place.
5. Use [Edit policy](POLICY-EDITOR.md) to configure a manual Shield or Scalpel policy. Open **Defense** to inspect a configured live policy. **Protect** runs rehearsals. Use [Shadow Defense](SHADOW.md) for timed observation and operator review. [Arm once](ARM-ONCE.md) can authorize a single automatic intervention for an explicitly enabled Scalpel pilot. It can act immediately. A pending authorization can survive closing the desktop. Check its status before leaving the machine.

### Reading the recovery strip

| What you see | What to do |
|---|---|
| Controller status unknown or session uncertain | Refresh and check the independent console. Never infer a successful release from missing data. |
| One-shot controller observed | Check the operator, heartbeat and deadline under Authorization. The recorded cooldown can continue after the controller exits. Closing the dashboard does not cancel another controller. |
| Recovery check required | Check the target and scope. Use **Release live** for a live policy or **Release early** for a manual block started here. **Pause live** requests release and stops new live responses. It does not release the separate manual block. |
| Countdown expired | Use **Recovery → Verify rollback**. Keep the original recovery endpoint and settings available. An expired timer does not confirm filter removal. |
| Cleanup verified | The receipt records successful cleanup. Check traffic separately to establish whether denial occurred. |

A controller publishes a local session record while evaluating evidence. A heartbeat more than 15 seconds old makes session reporting uncertain until refreshed or expired. A status snapshot expires after 20 seconds. Refreshing does not approve a response. An interrupted controller can leave a stale record. Retain it for diagnosis and check the recovery receipt independently.

## Changes from 0.22.0

| Task | AntiSploit Sentinel reference | WinLock 0.22.0 | Windows 0.25.0 pilot |
|---|---|---|---|
| Inspect the host | Service, process, network and other collectors | Dashboard with activity and findings | Adds WinLock service state, policy and last rollback receipt |
| Manage monitoring | Continuous observation and control center | Windows service managed separately | Start, stop and restart the installed WinLock service |
| Detect changes | Guard baselines for chosen files, listeners and service startup | Installer verification and agent findings | Compare the installed agent, dashboard and controller with the local release manifest |
| Review evidence | Local cases and recorded actions | Command-line history audit | Audit history and view recent administrator actions |
| Authorize changes | Target review, note and expiring approval | Local command-line approval | Recorded reason, native Windows confirmation and two-minute approval window |
| Respond to a peer | Review one connected peer | Temporary Windows filtering through control.exe | Select, preview, retype, approve, release early and verify rollback |
| Recover | Case-based recovery | Policy repair and rollback commands | Restore OBSERVE policy and recheck the last filter receipt |

The comparison uses the AntiSploit Sentinel README, capability registry and response policy. The Windows pilot focuses on local administration. Custom listener baselines, Sentinel missions, broader service inventories, SSH session closure and adapter isolation are outside this release.

## Routine checks

1. Select **Refresh status**. A running service can still have missing events. Check the main dashboard for current samples and [audit coverage](AUDIT-SETUP.md).
2. Check the release version. The local comparison detects drift against the setup cache. It cannot authenticate the publisher or detect replacement of the entire trusted baseline. A mismatch disables changes. Recover using independently verified setup media.
3. Select **Audit history** to check stored sample digests and sequence continuity. The result includes record count, dates and a combined hash. **Recent admin actions** shows up to 24 entries from the end of the restricted secrets/admin.jsonl file. It contains timestamps, Windows operator SIDs, actions, targets, notes and outcomes. This local log can be modified by administrators. Keep it private.

## Changes and recovery

- Record a short reason without secrets, select the action and review the Windows confirmation. Decline to cancel. Stopping interrupts observation. Start resumes it. Restart can leave monitoring stopped if startup fails. Refresh status and start again after resolving any error. Allow up to 75 seconds for the next observation.
- **Repair policy** backs up an existing invalid policy and restores OBSERVE. It does not change Windows audit settings. Check status again after repair.
- **Temporary outbound block** requires the isolated environment and protected network configuration in the [response guide](RESPONSE.md). Keep an independent console available. Select an established peer, review the proposed action, retype the address and record the recovery path in the reason. The controller rechecks its safeguards. The rule affects new outbound connections to that one IP across all apps for up to a nominal 60 seconds. It does not terminate existing sessions. Use **Release early** to request cleanup. Wait for rollback verification. If interrupted, reopen Admin and use **Verify rollback**. Never infer successful cleanup from a timer or a closed window.
- A pending recovery check or installation can prevent changes. Follow the [recovery instructions](RESPONSE.md) before proceeding. The response controller also keeps response.jsonl and secrets/last-response.json.

## Windows qualification before rollout

Run Test-WinLock.ps1 from the extracted ZIP on an interactive test desktop to check the panel without changing service state. Separately test decline and expiry, stop and start while offline, restart, history audit, policy recovery and the controlled response drills. Confirm that standard users cannot make changes. Ubuntu browser fixtures simulate Windows and cannot qualify these operations.

### Diagnostics in 0.32.9

Open **Admin → WinLock** to compare the latest observation time and Security log access with service status. A failure entry describes the last recorded exit and can survive a successful restart. Check its UTC timestamp before attributing it to the current session. If samples stop advancing, preserve the record and check rollback status before considering another response. A missing record does not establish health.

Open **Network → Identity evidence** to review the captured connection. A missing start time prevents reliable PID correlation. A missing disk hash can mean the peer did not qualify for inspection, the eight-process inspection budget was exhausted or the image was inaccessible. A shared peer can affect several applications. An owner link records an association at capture time. It does not authorize blocking or prove what code is running in memory. Review fresh evidence before acting.
