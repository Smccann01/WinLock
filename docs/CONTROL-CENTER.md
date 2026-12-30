# Control center field guide · Windows 0.32.9 candidate

Use an isolated Windows x64 test machine with WebView2. Verify the installer signature against the release record before native qualification. See [keyboard navigation and redacted export](DESKTOP-HELP.md). The signed 0.25.0 pilot record does not qualify this version.

## Start with a question

Open the installed dashboard as administrator and choose **Admin**. Use **WinLock** for monitoring status, history audit, service actions and rollback checks. Select a section to read its inventory. **Reload** repeats that read. The service's periodic observation and an on-demand administrative read have different timestamps and access rights.

| Section | Read and interpret | Available action |
|---|---|---|
| Services | Search the internal name, display name, PID, account, dependencies or startup mode. An unavailable row signals incomplete coverage. | Open Windows Services. Direct management of WinLock stays on its original panel. Additional direct Start, Stop and Restart are limited to the dedicated WinLockLab service. |
| Processes | Review PID, parent, threads and accessible creation time, image path and owner SID. Some system processes expose limited details. | Open Task Manager. Recheck the identity there before making a decision. |
| Listeners | Find a listening TCP address and PID. Check the same PID in Processes. | Open Windows Firewall to inspect effective scope. A listener alone cannot establish reachability. |
| Startup and Tasks | Review registration digests or task definition hashes for visible items. | Open Task Manager or Task Scheduler. Check names and signatures independently. |
| Accounts and Sessions | Inspect normal accounts returned by Windows and terminal session IDs, station names and connection states. Session rows do not identify the account owner. | Open Local Users and Groups or Task Manager. Some Windows editions omit management tools. |
| Sign-ins | Review up to 150 selected Security events from the past day. | Open Event Viewer for original records. |
| Files | Review the three built-in file checks and selected additional paths. | Add or remove a custom watch. |
| Alerts | Select rules and cooldown. Check matches against local history before saving. | Record local alerts or pause new ones. |
| Incidents | Review changes by file, sequence and UTC time, including repeats during cooldown. | Acknowledge, import a snapshot into Cases or resolve with a note. |
| Protect | Review proposals, source evidence, policy revision, expiry, exceptions and impact. | Approve a simulation, decline or defer once. Inspect local receipts. |
| Decisions | Check service access, live subscription, gaps and review thresholds. | Replay recent samples, then approve or pause local recommendations. |
| Tools and History | Inspect the list of Windows tools or recent local administrator journal entries. | Confirm a tool launch or filter the recent journal. |

### Who performs each change

WinLock records approved tool launches. The separate Windows console opens without a target preselected. Check the exact target yourself. WinLock cannot track, undo or verify changes made inside that console. Closing the dashboard does not close the separate console.

Service changes, watch changes, alert configuration and tool launches require a short printable reason without secrets, a preview and native Windows confirmation within two minutes. Check the impact and recovery text before continuing. A new preview replaces the prior one. A declined or expired approval requires starting again. The service snapshot, saved rule revision or watch list can change while you read a prompt. Reload if a precondition fails. Check **History** for requested, approved and final records. An interrupted request without a final result requires an independent check before retrying.

## Exercise · Watch a training file

1. Choose an existing benign local file readable by the WinLock LocalService account. Keep it outside of sensitive folders. Use a fixed local drive and a regular file of 8 MiB or less. Linked paths and network shares are excluded. Do not loosen permissions to run the exercise.
2. In **Admin → Files**, enter a reason, select **Choose file**, inspect the native file picker result and confirm the preview. You can add up to 16 files. Only custom watches can be removed.
3. In **Admin → Alerts**, select **Record alerts** and **File changed**. Choose the cooldown, enter a reason and review the settings. Confirm the native prompt. Leave the time to collect one fresh sample. Confirm that the Integrity tab includes the file and that no source warning prevents comparison.
4. Make a harmless edit to your training file. After a new sample, inspect FIM-01 and the latest alert. The service compares consecutive available file values. A missed read can interrupt the comparison. Transient changes between samples can be missed. The independent investigation baseline still uses its original built-in sources.
5. Restore the training file, select its Custom entry, review **Remove watch** and confirm. Verify the file still exists and the next service observation no longer lists the extra path. This action never deletes the source or erases prior evidence.

Paths and digests can appear in local data, cases, logs and exported reports. The dashboard runs with different access rights from the service. Check the actual service sample before claiming a watch is active.

## Exercise · Tune alerts without touching the host

Open **Admin → Alerts**. Tick the rule IDs to evaluate. Choose 1, 5, 15 or 60 minutes, then select **Simulate on recent history**. The simulation reads up to 60 retained samples in chronological order and verifies their stored checksums. It assumes an enabled policy and an empty initial cooldown. It reports emitted and suppressed counts, partial samples and gaps over two minutes. An invalid sequence, damaged digest or backward timestamp stops the replay. Check **WinLock → Audit history** independently.

For example, a rule matching once per minute over 60 consecutive samples with a 15-minute cooldown emits four alerts and suppresses 56. For new FIM-01 findings the cooldown applies separately to each monitored path. Other rules and older unstructured findings use a device-wide cooldown per rule. Review the original findings for individual events. Simulation never modifies the policy, journal or firewall.

Turn on **Record alerts**, supply a reason and approve the selection. The agent reads the policy on the next sample even if the dashboard is closed. The latest 64 alerts appear under Alerts. The dashboard shows a shorter summary. An alert from an incomplete observation carries a partial-coverage label. To pause, clear Record alerts and save again. Prior alerts remain in evidence. A corrupt configuration pauses new alerts and adds a collection warning. Preserve the original configuration for review.

**Automation boundary.** This release automates finding selection and local alert recording only. It has no unattended process control, file quarantine, account changes or rule-based network blocking. OBSERVE remains the only active monitoring mode.

## Native qualification

Use the isolated lab workflow in WINDOWS-LAB.md. Run the management stage after installing. It uses the test executable as a disposable LocalService worker with the fixed name WinLockLab. The native test registers, starts, restarts and stops that worker, checks stale identity rejection and verifies the monitor remains running. The stage checks cleanup. The distributed installer does not create the worker.

Separately run the packaged Test-WinLock.ps1 on an unlocked desktop, then exercise the two walkthroughs above. Check approval cancellation and timeout, permissions, history, restart persistence, normal and incomplete data and uninstall. Record any Windows edition limitations. Simulated browser checks and compilation are separate from these results.

## Investigate an overnight change

The installed service checks committed observations at startup and after each saved sample. A structured FIM-01 change starts an incident for that file. The service records subsequent changes to the same path on its timeline until resolution. Closing the dashboard or pausing **Record alerts** leaves this local processing active. Acknowledging an incident neither suspends monitoring nor changes a baseline. WinLock takes no automatic containment action here.

1. Use the training exercise above to add two disposable files, A and B. Wait for both to appear with readable initial values. Select a 15-minute alert cooldown. Close the dashboard and leave the service running.
2. Edit A and B once. Wait for a completed observation before editing A again. Wait for another sample. If both edits to A fall between samples, only the final value may be visible.
3. Reopen **Admin → Incidents** and choose **Reload incidents**. Search by path. Expect two open records, with two occurrences for A and one for B. If all three changes were observed within cooldown, expect one file alert per path. The main dashboard count reflects the last service refresh.
4. Expand **Evidence timeline**. Compare the old and new fingerprints, sample numbers and UTC times with your change ticket. Partial coverage means the sample reported an issue. Inspect collection warnings before drawing conclusions. A fingerprint change alone cannot identify the editor or establish intent.
5. Enter a short operator note without secrets and select **Acknowledge**. WinLock records your Windows SID and time. A stale revision requires a reload and a fresh review. Check for new occurrences before proceeding.
6. Choose **Import to Cases** with a note. Verify the case number under **Investigate → Cases**. Import preserves a snapshot of the retained timeline and notes at that moment. Retrying returns the original case. Later changes and resolutions stay in the inbox. Add follow-up findings to the case yourself.
7. When the cause is understood, enter a resolution note, choose **Resolve** and confirm. Check the Resolved filter. A later observed change starts a new incident with a reference to the previous one if still retained. B remains independent. Remove both custom watches before restoring the test files to avoid further training incidents.

### Recover from delayed capture

The service stores its queue in `data/incidents.db`. The administrator owns Cases separately. Each queue transaction saves both the sample's changes and the last processed sequence. After a write failure the service retries from the saved sequence. Observation can continue while incident processing is delayed. Check available disk space and service access, preserve evidence and reload after the next sample. Avoid deleting either database to clear a warning.

- Each incident retains the first and latest 31 occurrences plus a total count. Preserve important evidence early.
- The queue holds 256 incidents. To make space it can remove a resolved incident with the oldest last observation. If all slots remain unresolved and a new incident needs space, processing waits. Preserve and review outstanding records before resolving any.
- A missing range means observation history rotated or records are unavailable. Older findings without structured file evidence are skipped. The warning can persist after new samples arrive. Check the latest processed sequence against observation history. A gap cannot be reconstructed from a later fingerprint.

## Decide which changes need review

Choose **Admin → Decisions** on the installed endpoint. Recording starts off. The service can recommend review while the dashboard is closed. It cannot block traffic, change accounts, revert files or submit reports through these rules. File incidents and alert recording work independently.

1. Inspect **Collector health**. The Security log read is a periodic query. Live Security and Directory describe separate event streams. Check for gaps or dropped events even when subscribed. Follow [Security log setup](AUDIT-SETUP.md) if the service reports access denied.
2. Set changes per file (1–30) and failed sign-ins per device (1–100). The default is two changes to the same path or five failures across the device within five minutes. The shared window accepts 1–60 minutes. A new observation must provide evidence to trigger review. Entries exactly at the old edge of the window expire.
3. Enter up to 19 excluded paths, one per line. Copy the complete path from Integrity. Matching ignores case. Wildcards are rejected. Exclusions leave file monitoring and incident creation active. The cooldown (1–1440 minutes, default 15) applies independently to each file and to the sign-in rule.
4. Choose **Replay recent history**. This checks up to 60 stored samples in sequence, starting with empty counters and recording assumed on. It uses the service evaluator. Reviews, exclusions, cooldowns and gaps are counted separately. Older samples without Security read status show unknown coverage. Replay rejects damaged samples, missing sequence numbers and reversed timestamps.
5. Select **Record review decisions**, provide a reason, preview the settings and confirm in Windows. The service reads the new revision on its next sample. Compare the saved revision with Service results. Up to 64 recent outcomes remain in the current view. Earlier samples retain their original history. A changed policy restarts counters and cooldowns.
6. To pause, clear the checkbox and save again. If settings become unreadable or invalid, the service records a warning and continues collecting evidence. Preserve the damaged file under WinLock's secrets folder for administrator review before restoring a known good copy.

**Example.** With a threshold of two, change a watched training file twice, leaving a complete sample between edits. Look for Below threshold followed by Review. A third change inside cooldown should show Cooldown. Another file has its own counter. Use Incidents to inspect digests and open a case.

A Security read failure or log gap clears the failed sign-in count. The service counts new Windows 4625 records within the window, excluding future records. A working read cannot prove that failure auditing is enabled. A sampling interval over two minutes resets counts and preserves active cooldowns. A gap is a reason to investigate coverage.

## Protect · Rehearse a response

**Simulation only.** Approval saves a local result. The file simulation checks whether the latest observed fingerprint still matches the changed value. The sign-in simulation summarizes a device-wide burst without choosing an account or remote address. Neither can block traffic, restore files, change baselines, stop processes, lock accounts or submit a ban. No rollback is needed.

1. Under **Admin → Decisions**, enable recording and review the saved thresholds. Replay can help tune them. File and sign-in proposals require a new Review result. Network comparisons require two recent service observations as described below. A replay, imported report or past 0.28.0 decision creates none.
2. After a new review, open **Admin → Protect**. Choose **Reload proposals** to rebuild the list from the latest 60 verified observations and saved receipts. Pending is selected by default. Use All to see other states. A dashboard notification describes the last sample, independently of subsequent administrator decisions.
3. Select a proposal. Compare the target, sample number, policy revision and UTC times with the original incident or event log. Review the threshold, fingerprint pair or failure count, coverage requirement, impact and recovery. The file comparison uses sampled evidence. A matching fingerprint does not establish that the file is trustworthy.
4. Enter a reason of at least five printable characters without confidential data. For file and sign-in proposals choose **Approve simulation**, **Decline proposal** or **Defer 5 minutes**. Review the choice. **Cancel** discards the preview. **Confirm in Windows** asks for native confirmation. A preview is single use and lasts at most two minutes. Reload after a rejection or a competing review.
5. Expand **Local receipts** to check the latest 100 outcomes, operator SIDs, notes, sample numbers and times. A declined proposal cannot be reopened. Deferral is available once, only if more than five minutes remain. Reload after the hold to review again. Neither deferral nor a new preview extends the original 15-minute file or sign-in lifetime.

### When approval is unavailable

- **Stale** means the latest sample is over two minutes old or ahead of the local clock. Check service health and time. Wait for a new observation.
- **Superseded** means a newer review, a changed policy, an observation gap, a changed or missing file fingerprint, or interrupted required Security coverage invalidated the proposal. Check the new evidence before making another decision.
- **Expired** means the original UTC deadline passed. Do not change the clock to retry. Continue investigation through Incidents or Cases.
- Damaged observation checksums or discontinuous sample history prevent loading. Preserve the databases and audit history before attempting repair. Receipts live in the administrator-only releases folder in `protect.db`. The service has no authority to approve its own reviews. Keep the receipt database with other restricted local records.

### Practice with a harmless file

Set the file threshold to one, watch a disposable file, and let the service observe its initial value. Close the dashboard. Edit the file once and wait for the next observation. Reopen Protect within 15 minutes. Verify the old and new fingerprints, enter a reason and approve the simulation. Filter by Simulated and read the receipt. Confirm the original edited file is unchanged. Remove the watch and restore your prior decision settings.

## Pause, release and recover a simulation

Open **Admin → Protect**. Read the state before confirming a proposal. A simulation records a result and reserves one slot for 60 seconds. It changes no Windows rule. During that minute another approval must wait. Declines and deferrals remain available.

* **Pause simulations** prevents new approvals across dashboard restarts and Windows reboots. It leaves the current slot alone. Monitoring, review recording and separate manual firewall controls keep their existing settings.
* **Release** clears the active slot immediately, even while paused. The original receipt stays in history. You can still access these controls if observation history is unavailable and the installation and Protect database are healthy.
* **Resume simulations** requires a Windows confirmation. Reload proposals and review again. Previews made before a state change are stale. Resume never authorizes a pending proposal.
* A new dashboard session clears a leftover slot. The next state check records expiry if time has run out. A clock earlier than the start of the active minute releases the slot and pauses approvals. Check system time and inspect the last 30 events before resuming.

For a practice drill, run the disposable file example above, pause, release and reopen Protect. Check that the pause remains and the slot is empty. Resume only when ready. If startup reconciliation fails, verify the installation and reopen the dashboard. Preserve the release ledger for diagnosis.

## Read a program and destination finding

**COR-00** means a new program name and a matched peer appeared together without verified ownership by that program. Do not infer a target from timing alone.

**COR-01** starts with a newly observed image name and an established TCP connection to a matched public peer. WinLock checks the owning process ID, creation time, executable path and local file digest. A subsequent matching observation within two minutes can show **Scalpel preview only**. Two observations may describe one long-lived connection. They do not prove two attempts or malicious intent. The SHA-256 describes the file on disk, not the running memory image.

Compare the path and destination against expected software activity. A shared peer warning means multiple process IDs appeared for that peer in the sample. A peer-wide restriction could affect other applications. Missing rights, short-lived connections, the eight-process inspection limit and the 8 MiB local file limit can leave gaps. No finding here applies a block or isolates the device.

## Diagnose a slow launch

On the native dashboard, read **Startup ms**. Times are measured from Go initialization. WebView bridge marks the first snapshot request, Pipe marks the service connection and First sample marks decoding. The first request starts the read. Compare with time from launching the process to seeing the connected view. A late bridge followed quickly by a sample points to desktop initialization. A late sample calls for checking service status and observation freshness.

## Compare network responses

**Admin → Decisions → Record review decisions** enables local proposal creation. For a network comparison, use the same policy for two consecutive observations, no more than two minutes apart. Both must identify the same program, process start, file hash, peer and feed source. The first link starts when a new program name appears after baseline learning. A local offline feed works. A subscription is optional.

Open **Admin → Protect → Reload proposals**. Select a **COR-01** row and compare the path, peer, observed owners, digest and sample numbers with Findings. Two observations can describe a single connection. The direction of initiation, publisher, and availability of an independent recovery console are unverified.

| Simulation | What to consider | When to stop |
|---|---|---|
| Observe | Record the review and continue monitoring. | Choose this if you cannot explain the program or destination. |
| Scalpel | Model loss of access for one executable and peer. | Verify the full path. Other instances of the executable could also use that destination. |
| Shield | Model loss of access for every program reaching the peer. | Locked when multiple owners share the peer. Other applications could start using it later. |
| Sledgehammer | Model isolation of the whole computer. The displayed count includes established TCP connections only. | Locked when WinLock sees a listed infrastructure port on an established connection. Remote administration could still be present on other ports. |

The port check covers 22, 53, 88, 123, 135, 389, 445, 464, 636, 3268, 3269, 3389, 5985 and 5986 on either end. A matching port on the selected peer, a matching exact program path exclusion or unresolved ownership of the peer leaves only Observe and decline. This is a rehearsal aid. It cannot certify that isolation would be safe.

Enter your review reason and select one simulation. Check the scope, cancel or confirm in Windows, then inspect **Local receipts**. A changed sample requires a fresh preview. Network proposals expire at the earlier of the current indicator deadline or two minutes after the latest observation. They cannot be deferred. Only the most recent pair is compared. If a match disappears the row can disappear too. A completed review for the same process lifetime, executable fingerprint, peer and policy stays closed. The receipt remains available independently of the row.

Example: if Training.exe and Mail.exe both contact a matched peer, Shield is locked. Compare Observe and Scalpel. An unknown owner is a reason to keep observing. No choice changes network access or submits a ban.

## Investigate a file burst

**FIM-02** flags three or more distinct monitored paths with changed, nonempty fingerprints between two samples at most two minutes apart. The finding lists up to five paths. Open individual **FIM-01** findings for the before and after values. Compare timestamps with maintenance records and signed update activity. New paths and missing observations do not count. This finding alone cannot identify the writer or trigger a response.

## Shadow Defense

Open [Shadow](SHADOW.md) to start a timed evaluation, inspect decisions and label outcomes. A session can continue after you close the dashboard. Check the deadline and the latest heartbeat after reopening. An unconfirmed session requires independent verification.

## Arm once

Use [Arm once](ARM-ONCE.md) for a separately authorized, ten-minute Scalpel trial. The controller consumes the reservation before waiting for evidence. Cancel while waiting and verify acknowledgement. After dispatch use the recovery strip and match the response receipt.

## Live Defense

An eligible open or acknowledged file incident offers **Check incident eligibility**. It opens the same review used by Live Defense and ties the decision to that incident revision. Follow the [manual response walkthrough](RESPONSE.md#incident-response). If evidence is incomplete, continue investigating and leave the restriction unapplied.

**Admin → Live Defense** is a separate panel. [Read the pilot safeguards](RESPONSE.md#live-defense-pilot) before configuring a disposable Windows lab. The original Protect choices remain simulations. Pause simulations does not stop a live lease. Use **Pause live defense** or **Release live restriction** instead. The older WinLock tab has separate manual controls.

**ID-03** reports five or more distinct Windows 4625 records from one source across at least three accounts within five minutes. Only network and remote interactive logon types 3 and 10 participate. A service retry for one account does not meet this rule. A VPN or gateway can aggregate unrelated users. Confirm the event log, source role and account history before drawing conclusions. A Security coverage gap resets grouping. This finding never authorizes a block.
