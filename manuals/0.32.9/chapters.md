# orientation | Find the right screen | Getting started | -
A server starts accepting connections after a maintenance window. The person who noticed it needs three answers. What changed? Which program is involved? Did anyone approve it? WinLock keeps different kinds of evidence for each question.

## Three ways to look at the same server
1. **Dashboard** shows what the monitoring service last collected. Record the computer, sample time in UTC and coverage warning before you refresh. Use the five evidence tabs to stay within that observation.
2. **Admin** reads current Windows inventory on demand. Open **Listeners**, find the port and switch to **Processes** to check the owner. Use **Reload** to ask Windows again. The service and an elevated operator can see different information.
3. **Investigate** compares reviews. Choose **Exposure** to compare listeners with an approved reference. Save a case before the next maintenance change. A difference from a reference can be legitimate.

## How to follow this guide
Screens show fictional training records rendered with the desktop interface. They illustrate separate situations. Never copy example paths, IP addresses, hashes or policies to a live machine. Select a picture in the online manual to enlarge it.

Choose **Admin** on the installed, elevated Windows dashboard. The available sections depend on the installed components. Scroll through the section list or press Home, then use the arrow keys and Enter. If this guide shows a missing section, check the installed version, whether you opened the Windows desktop and whether the controller is available. A screenshot of a different build can show fewer choices.

> **First visit.** Stay in observation mode. Check a fresh sample, open a read-only inventory and follow the listener exercise. A live trial requires a separate disposable network and an independent recovery path.

# evidence | Read the five dashboard tabs | Dashboard | -
Look at the same sample from five angles before attributing an event. Write down the sample time before switching views. If a newer observation appears, record its time separately.

## Activity
Read recent events in time order. A process can start and finish between samples. Check the event source, subscription, gap and drop indicators before assuming you have a complete timeline. Record the first and last trustworthy timestamps. A collector warning can affect only one source.

## Processes
Find the image name and process ID (PID). Several instances can share a name. Write down the PID, then check its parent and start time when available. For an independent current read, use **Admin → Processes**. A PID that Windows has reused belongs to a different process.

## Network
Read local and remote addresses separately. A listening socket is waiting for a connection. An established row describes a connection that existed when sampled. Compare the PID with Processes. Use **Admin → Listeners** for a current list of listening TCP endpoints.

## Integrity
Identify the full path and recorded file digest. A digest is a compact fingerprint of the bytes. A difference tells you the content changed. It cannot tell you who wrote it or whether the change was approved. Check read errors before comparing two values.

## Findings
Open the rule, severity, evidence and recommendation. Follow the rule reference in this manual. Keep separate notes for what the tool observed, what you inferred and what another source confirmed.

> **Example.** An installation creates a new process and a listener. The scheduled change explains the timing. Close the review only after the program path, publisher and intended binding also match the maintenance record.

# winlock | WinLock | Admin | winlock
Check whether monitoring is working before interpreting an empty list. The control center separates the service state, configured policy, installed files and the last recovery receipt.

## Check in this order
1. Choose **Refresh status**. Confirm the machine, release and service state. Return to the dashboard and check that its sample time advances.
2. Compare the installed file check with the expected release. A local match checks the local manifest. Verify the downloaded installer separately if you doubt its origin.
3. Choose **Audit history** to check stored sample continuity and digests. For an outstanding restriction use **Verify rollback** and keep the recovery listener available.

## If monitoring has stopped
Check the maintenance record. A deliberate stop may be protecting a repair. If authorized, enter a reason, choose **Start** and confirm. **Restart** interrupts collection. **Stop** creates a gap until monitoring resumes. Verify a later sample before closing the task.

> **Unexpected policy?** Preserve the configuration and consult the administrator guide before using Repair policy. Never restart a service merely to clear a warning about a live restriction.

# incidents | Incidents | Admin | incidents
A file incident collects related changes so you can examine the sequence even when alert cooldown suppresses repeated notifications. The dashboard shortcut **File incidents** opens this workflow.

## Work one incident
1. Choose **Reload incidents**. Search by file, owner or ID. Inspect the status, path, time, sample numbers and coverage warnings.
2. Compare **Before** and **After**. Follow each recorded change. If the digest changed twice, preserve both transitions. The latest file can already differ from the captured one.
3. Add an **Operator note** with the ticket and next check. **Acknowledge** records that someone is working on it. **Import to Cases** preserves a linked snapshot for investigation.
4. Use **Resolve** and confirm resolution when the change has been explained or remediated independently. Reopen the list and check the saved status.

> **Example.** An updater replaced a watched executable. Record the approved package and compare the new file with that package. Resolving the incident leaves the file and investigation baseline untouched.

# protect | Protect | Admin | protect
Use Protect to rehearse a response. An approval here creates a simulation receipt. It leaves files, accounts and network access unchanged.

## Review a proposal
1. Reload the queue and select a pending proposal. Read the source, sample number, policy revision, impact and expiry. Check the selected scope and any excluded targets.
2. Enter a **Review reason**. Compare the preview with the source evidence. Cancel if the host or scope is wrong. **Approve simulation** and the Windows confirmation record a rehearsal. Decline when the proposal is inappropriate. Defer an eligible proposal once if you need more evidence.
3. Open **Local receipts**. Match the action, sequence and result. If an item expired, check the latest service evidence before considering another proposal.

## Stop a rehearsal
**Release simulation** ends the current rehearsal. **Pause simulations** persists across restarts while monitoring continues. Use **Resume simulations** after review.

> **Wrong screen for recovery.** If a real connection is blocked, check Live Defense and the WinLock receipt. Releasing a simulation cannot remove a live filter.

# live-defense | Live Defense | Admin | live
Live Defense can interrupt real traffic. Use an isolated trial with a separate management console and an independently reachable recovery listener. Keep this screen read-only during ordinary onboarding.

## Read the scope first
**Scalpel** affects new outbound TCP from the selected executable path to one IP. Other instances at that path can be affected. **Shield** affects every application connecting to that IP. Both cover all TCP ports there. The observed port helps identify the evidence. Existing sessions can remain connected.

## Review and recover
1. Check **Policy editor**, current coverage, pause state and any unresolved receipt. A manual preview needs current, consistent evidence. Review the application identity, destination and independent recovery address. Discard an uncertain preview.
2. Only an authorized operator should confirm a live change. Record the decision ID and deadline. Verify the effect using a new connection in the isolated lab.
3. Choose **Release live restriction** to end it. **Pause live defense** requests release and stops new live responses. Verify cleanup and connectivity before using **Resume eligibility**.

> An installed filter reports configuration. A failed connection and a successful independent control probe establish the observed effect.

# shadow-defense | Shadow Defense | Admin | shadow
Shadow Defense answers a practical question before you authorize a real response. Would the current policy have restricted the activity you intended to permit?

## Observe without intervening
1. Verify the saved policy and the machine. Arrange a small, documented workload with known expected outcomes. Keep a separate record of each test time.
2. Select **Start shadow**. Record the session ID, operator and deadline. Watch the heartbeat. Closing a dashboard can leave its separate observer running.
3. Read **Would restrict** or **Abstained** and the stated reason. A missing record can mean the event was never visible. Compare against the independent workload log.
4. Use **Stop current observer** when finished and confirm the session ended. Check that no new live receipt appeared.

> **Example.** An approved sync program would have been restricted. Verify the executable and destination, then label the outcome Benign. Review the scope before any live trial. The label records your evaluation and grants no authority.

See **Shadow Defense walkthrough** and **Review and compare** later in this manual for session selection, labels and how the rates are calculated.

# arm-once | Arm once | Admin | arm-once
Arm once gives a separate controller permission for **at most one** automatic Scalpel action in a ten-minute window. Evidence already present can trigger it immediately.

## Before you grant permission
1. End Shadow Defense. Verify the operator, machine, application path and SHA-256, destination, recovery endpoint and policy fingerprint against the authorized trial.
2. Choose **Review one-shot policy**. A manual policy saved in the desktop editor cannot grant this permission. If disabled, review the controller status and policy prerequisites.
3. Read the warning before entering a reason or confirming in Windows. Observe the state and deadline from the independent console as well as the dashboard.

## If you change your mind
While waiting, choose **Cancel pending authorization**. Wait for cancellation acknowledgement. If dispatch already won, follow the live release procedure. Closing the dashboard does not cancel the authorization.

> A reservation starts a 21-minute cooldown even when canceled or interrupted. A later trial requires a new unused policy fingerprint and fresh approval. Never delete reservation records to shorten the wait.

# policy-editor | Policy editor | Admin | policy-editor
Use the editor to prepare a **manual** network policy for a disposable lab. Review the current settings before editing. A saved policy describes what a subsequent approval may cover.

## Read each field as a boundary
1. Verify the machine and choose the approved application with **Choose executable**. Use a regular local .exe up to 8 MiB on a fixed drive without linked directories. Compare its full path and file digest. A renamed copy or an update can represent a different identity.
2. Check the destination address and observed port. Choose Scalpel when only the selected application should be affected. Review the wider impact of Shield before selecting it.
3. Check 1–128 protected network ranges, the independent recovery listener and policy lifetime. A management dependency at the destination is a reason to stop.
4. Review the proposed settings and expiry before confirming. Reload and compare the saved scope. If another operator changed the policy, begin again from the current values.

> **An example of a bad plan.** The recovery service uses a different port on the destination IP. The restriction covers every TCP port at that IP. Choose independent infrastructure before planning a trial.

The administrator manual covers approval, combined settings, legacy files and downgrade precautions.

# decisions | Decisions | Admin | decisions
Here you tune which observations warrant a local review. Begin with **Collector health**. Check Security log access, subscription state, gaps and the most recent observations.

## Understand the counters
**Changes per file** counts changes separately for each path. **Failed sign-ins per device** counts fresh failures across the device. The **Window** sets the time range. **Cooldown** reduces repeated recommendations. Defaults are two changes or five failures within five minutes and a 15-minute cooldown. Recording starts disabled.

## Test a proposed rule
1. Choose **Reload settings**. Enter thresholds and exact excluded paths, one per line. Wildcards and duplicate exclusions are rejected.
2. Choose **Replay recent history**. Compare reviews, exclusions, suppressed results and gaps. A gap over two minutes restarts the counts. Replay does not fill missing events.
3. Review **Record review decisions**, supply a reason and select **Preview policy**. Confirm only the intended revision in Windows. Check **Service results** after fresh samples.

> Two changes to the same path can reach the default threshold. One change each to two unrelated paths does not. A recorded decision does not grant authority to block traffic.

# services | Services | Admin | services
Use Services to connect a program to its Windows service registration. A service can be configured to start automatically and still be stopped right now.

## Read a service record
1. Choose **Reload**. Search the internal name, display name, PID or service account. Use **Filter state** to narrow the list. Clear it before searching for a missing entry.
2. Select a row. Compare the current state with Automatic, Manual or Disabled startup. Note the account, dependencies and PID. A transitioning service may need a second read.
3. In **Processes**, check the PID, image path and creation time. Several services can share a host process. Confirm the exact registration in **Open Windows Services** before any separate change.

## Why a button may be missing
Ordinary services open in Windows Services. WinLock manages its own monitor on **WinLock**. Additional direct service actions are limited to a dedicated WinLockLab test worker. Setup does not install that worker.

> **Example.** LabReports uses PID 1940 under LocalService. A stopped worker or an unavailable row requires different follow-up. Unavailable means the read failed. Check warnings if the list reaches its time or 2,048-service limit.

# processes | Processes | Admin | processes
Use Processes to identify a running program. Start with a PID from the listener or activity you are investigating. A matching executable name by itself is weak evidence.

## Follow PID 1940
1. Reload and search for **1940**. Read the selected row carefully. A text search also matches a parent PID in another row. Confirm the PID immediately below the program name.
2. Record the parent PID, number of threads, UTC start time, image path and owner security identifier (SID) when available. Compare the start time with the event. A program started after the event could not have caused it in that run.
3. Look up the parent separately. Use **Open Task Manager** to compare the current identity. Recheck the path and publisher through your normal software inventory.

## Limited details
Windows can expose a name and PID while withholding details. Record the limitation. If a process has exited, preserve the earlier observation instead of assigning its activity to the next program with the same PID.

> **Example.** Reports.exe at C:\Lab\Reports.exe has parent PID 880. A second Reports.exe from a different folder needs its own review. This panel provides no direct process termination control.

# listeners | Listeners | Admin | listeners
Listeners shows local TCP endpoints waiting for connections. It helps answer which program opened a port. External reachability depends on the network path and applicable Windows rules.

## Read the address before the port
- **127.0.0.1** or **::1** is loopback. Other computers cannot connect directly to that loopback binding.
- **0.0.0.0** or **[::]** is a wildcard binding for the indicated address family. Review every relevant interface and firewall profile.
- **A specific local address** identifies a narrower binding. Confirm which adapter owns that address.

## Investigate a new listener
Search **8443** and record the complete address, PID and capture time. Find PID 1940 in **Processes**, then search **Services** for the same PID. Use **Open Windows Firewall** to review the applicable profile, direction, program and allowed remote scope. The console opens separately.

> **Example.** A maintenance plan allows a local report viewer on 127.0.0.1:8443. A later 0.0.0.0:8443 binding changes the review even if the program name stayed the same. Preserve both observations and check the approved configuration.

# startup | Startup | Admin | startup
Check programs registered to run at sign-in. WinLock reads the visible Machine and Operator Run and RunOnce registry entries. Operator refers to the Windows identity running the review.

## Decode the row
**Operator / Run / Reports** gives the scope, registration type and value name. Run is a recurring registration. RunOnce is intended for a one-time action. The digest represents the registered string. It can change when arguments or quoting change, even if the executable bytes stay identical.

## Review a difference
1. Search for the entry name. Record the scope and current digest. Compare against an approved **Investigate → Persistence** review.
2. Check whether the installation or upgrade was scheduled. Use **Open Task Manager** to inspect related startup applications. Some registry entries may have no matching row there.
3. If the registration changed, verify the underlying command and publisher with the system owner. Preserve the original and new evidence before approving a baseline.

> **Missing entry?** Confirm the operator, scope and coverage first. RunOnce entries can disappear after processing. This view does not enumerate every user's profile or every possible Windows startup mechanism.

# tasks | Tasks | Admin | tasks
Use Tasks to identify changed scheduled-task definitions. WinLock reads visible task definition files in the Windows Tasks directory and records their relative names and content fingerprints.

## Find the underlying change
1. Search part of the task name or folder. Record the full relative name. Different folders can contain tasks with the same final name.
2. Compare the digest with your earlier **Persistence** review. A changed digest indicates a different definition. It gives no direct evidence of when the task last ran.
3. Select **Open Task Scheduler**. Locate the matching folder and name. Review the action, arguments, trigger, running identity, conditions and last result with the owner.
4. Preserve the current definition and maintenance reference using your approved procedures. Return to WinLock and reload after any authorized work.

> **Example.** Lab\\Daily report changed during an update. A new schedule may be expected. A different action or running identity needs an explanation. Do not trigger an unknown task just to see what it does.

A partial walk, unreadable definition or the 2,048-entry limit can leave other tasks unexamined. Document the warning before declaring the inventory complete.

# accounts | Accounts | Admin | accounts
Review the normal user accounts Windows returned for this machine. The view shows account state and a lockout indication when available. It is a starting point for identity review.

## Check availability and recent use separately
1. Search the exact account name and compare **Enabled** with **Disabled**. Read the details for lockout. A disabled account and a locked-out account require different administrative checks.
2. Open **Sign-ins** and look for the same name around the reported time. Compare the domain or machine context. A local account and a domain account may share a short name.
3. Use **Open Local Users and Groups** where available. Verify the account description and group membership in the appropriate Windows administration tool. Confirm the owner before changing access.

> **Example.** LabReader is disabled but an earlier sign-in appears in the log. Compare the time of disablement with the event before concluding that the account signed in while disabled.

The list cannot establish effective permissions, all domain identities or who used an account. WinLock does not reset passwords, unlock users or disable accounts from this panel.

# sessions | Sessions | Admin | sessions
Use Sessions to see terminal session IDs, station names and connection states. Windows session numbers and process IDs belong to separate lists. A session ID is also distinct from a Security logon identifier.

## Interpret the state
**Active** indicates an active session. **Disconnected** can retain a running desktop and programs. **Listening** can describe a station waiting for connections. Connecting and resetting states can change before you finish reading the list.

## Review a remote support session
1. Reload. Note the session number, station, state and the **Current operator session** marker. Preserve the time and machine.
2. Choose **Open Task Manager**. Review the Users view and match the session in the live Windows console. The WinLock session row alone does not establish the account owner.
3. Check **Sign-ins** for reconnect and disconnect records. Ask the support operator whether the session should remain available.

> **Example.** Session 3 is disconnected. An administrator may have closed the remote window while leaving work running. Verify ownership and unsaved work before any action. Keep your own independent recovery access available.

# sign-ins | Sign-ins | Admin | sign-ins
This view requests up to 150 recent matching Security events from the previous 24 hours. A busy server may fill that limit quickly. The visible records can cover much less than one day.

## Read the event number
- **4624 · Success** and **4625 · Failed** describe logon attempts. Check account, source, logon type and time in the original event.
- **4740 · Lockout** records a lockout. Identify the affected account and source before suggesting remediation.
- **4778 · Reconnect** and **4779 · Disconnect** help explain changes in a terminal session.

## Validate a cluster
Filter **Failed**, then search for the affected account or source when present. Clear the filter before checking for a later success. Use **Open Event Viewer** to confirm the original Security records and time zone. Compare source and logon type before connecting the records.

> **No records?** Distinguish an empty search from an unavailable log. An elevated inventory read and the LocalService collector have separate access. Preserve the warning. Use the administrator guide for approved auditing and restoration.

# files | Files | Admin | files
The built-in checks cover WinLock policy.json, canary.txt and the Windows hosts file. Add up to 16 extra files. A custom watch tracks a file fingerprint when the service can read the path.

## Add a training watch
1. Choose an existing regular file on a fixed local drive, at most 8 MiB, readable by LocalService. Avoid linked paths, network shares and confidential data.
2. Enter a reason and choose **Choose file**. Select the intended file, check the preview and use **Continue to Windows approval**. Verify the full path on the Windows prompt.
3. Confirm the **Custom** row. Wait for a fresh service sample and check **Integrity**. An operator can sometimes read a file that LocalService cannot.
4. After a baseline read, make a harmless change to the disposable training file. Wait for the next observation. Check **Findings** for FIM-01 and the timeline in **Incidents**.

> **Remove safely.** Restore the training content. Select the custom row and **Review remove watch**. Confirm, reload and check the next sample. Removing a watch leaves the source file and earlier records intact. Built-in checks stay in place.

# alerts | Alerts | Admin | alerts
Alerts keeps selected findings in a local inbox while the service runs. Closing the dashboard leaves the service working. A saved alert does not modify a file, contact a peer or block traffic.

## Test a rule before recording
1. Choose **Record alerts** and select at least one rule, for example **File changed**. Set **Cooldown per rule** to 1, 5, 15 or 60 minutes. FIM-01 tracks cooldown separately per file.
2. Select **Simulate on recent history**. Compare emitted, suppressed, partial and gap counts. Simulation starts with no prior cooldown and assumes recording is enabled. Editing the rule selection invalidates the preview.
3. Enter a reason, choose **Review settings**, inspect the changes and confirm in Windows. Reload the saved configuration. Look for a new event after a fresh sample.

## Why a second alert may be missing
During a 15-minute cooldown, a repeat on the same file may be suppressed while another file can still produce an alert. Inspect the underlying findings and incidents. The panel displays up to 64 recent alert entries.

> To pause new recordings, clear **Record alerts** and save the change. This leaves prior evidence available. Pausing alerts does not release a restriction or stop monitoring.

# tools | Tools | Admin | tools
Tools opens a fixed Windows management console in a separate administrator window. Select the tool, enter a purpose, choose **Review open**, inspect the preview and continue to Windows approval. Recheck the target inside Windows.

## Choose the handoff
- **Windows Services** for service dependencies, accounts and configuration.
- **Task Manager** for current process identity, startup applications and logged-on users.
- **Windows Firewall** for network profiles, rule direction, application and remote scope.
- **Task Scheduler** for triggers, actions and task history when available.
- **Local Users and Groups** for local account and group details on supported machines.
- **Event Viewer** for original Security, System and application events.

> **Example.** Opening Event Viewer from Sign-ins records an approved launch. You still need to select the Security log and locate the matching time and record. A console opens without a preselected target.

Windows edition, installed components and policy determine whether each tool opens. WinLock cannot verify or undo changes made in those windows. Close them separately when finished.

# history | History | Admin | history
History reads recent local administrator journal entries, newest first. It shows up to 24 entries from the supplied history. It answers who requested an action and what WinLock recorded about that request.

## Reconstruct an action
1. Choose **Reload**. Search by target, reason, operator or action. Clear the state filter when looking for related earlier steps.
2. Select the row. Record the time, group, target, note, operator and identifier when present. Match the same identifier through the request and final outcome.
3. If the trail ends at approval, check the actual state independently. For a service, read its current state and next sample. For a filter, review its receipt and test connectivity.

## Choose the right record
**History** covers administrative activity. **Audit history** checks the stored observation sequence. **Cases** preserves an investigation snapshot and notes. A live recovery receipt records the controller's cleanup result.

> **Example.** A completed Open action for Event Viewer confirms the launch. It cannot show which events the operator inspected or what was changed inside another Windows application. Add that information to the case record.

# navigation | Shortcuts, search and approvals | Getting started | -
The dashboard and Admin panel use a few different labels for the same destination. Use the shortcuts when available or choose the corresponding Admin section.

## Dashboard shortcuts
- **File incidents** opens Incidents. **Defense** opens Live Defense. **Shadow** opens Shadow Defense.
- **Arm once** opens the one-shot controller. **Edit policy** opens Policy editor. **Decision settings** opens Decisions.
- **System** opens Services. **Recovery & history** opens WinLock, where you can verify rollback. Choose **History** in the section list to read the administration journal.

## Read an inventory
Use **Search inventory** for a partial name, PID or detail. Search ignores case. **Filter state** narrows the current search. They combine, so clear both before deciding that an entry is missing. The first matching row may become selected when you filter. Verify the name again. **Show more** reveals another group of up to 80 already collected entries. **Reload** repeats the read.

## Understand approval
For a service management request, watch, alert setting or tool launch, enter a printable reason without passwords. Write something specific like “Verify report viewer after maintenance ticket 42”. Compare the exact target, impact, recovery and expiry. Choose **Cancel** if anything is wrong. Continuing opens a separate Windows confirmation.

A management preview lasts up to two minutes. A replacement preview can invalidate the first. A stale target, changed setting or expired approval calls for another read. Check History and the resulting state before retrying a request that may already have completed.

> Windows elevation provides access to the controls. It does not authorize every change. Only approve the action agreed with the system owner.

# rule-reference | Nine alert rules and what they mean | Reference | -
Use the code in Findings to locate the matching choice in **Admin → Alerts**. A high severity sets review priority. Establish the affected asset and check independent evidence before escalating.

## Programs and connections
- **BL-01 · New image.** After at least three baseline samples, WinLock compares image names. Review the path, parent and publisher. A familiar filename can still point to changed bytes.
- **NET-01 · Remote service.** Flags non-loopback listeners on TCP 445 or 3389. Confirm the required service and firewall scope. Other ports can appear in Listeners without this alert.
- **HM-01 · Peer match.** A remote peer matches a feed entry. Confirm the feed, address, time and owning program. Shared infrastructure can serve many customers.
- **COR-01 · Correlated activity.** WinLock linked a program with a matched peer. Check the captured path, PID and start time. A later process with the same PID can be unrelated.

## Files, drivers and identity
- **FIM-01 · File changed.** Two available readings differ for a watched file. Compare the digests with the expected package. **FIM-02** can summarize several changed paths in one interval. It has no separate checkbox in the nine-rule list.
- **DRV-01 · Driver changed** and **DRV-02 · Driver removed.** Check the registration and the authorized driver update or removal. A registration describes configuration. Verify the actual driver separately.
- **ID-01 · Failed sign-ins.** The finding threshold is at least five failures in five minutes. Check accounts, source and logon type. Changing the separate Decisions threshold leaves this finding rule unchanged.
- **ID-02 · Identity change.** Review the recorded account or local group change against the approved administrator request. Identify the actor from the original event.

> A selected alert rule records local evidence. A decision recommends review. A Protect receipt records a rehearsal. None of these alone installs a live filter.

# response-map | Choose the right response | Response and recovery | -
Start with the question you want answered. Several controls use the word “review” but have very different effects.

## What would happen?
**Alerts → Simulate on recent history** estimates alert volume from stored samples. **Decisions → Replay recent history** evaluates thresholds and exclusions. **Shadow Defense** evaluates new evidence as it arrives. **Protect** records an operator decision in a simulation. These are the places to start when you need evidence without interrupting connections.

## What can change an actual connection?
- **WinLock → Temporary outbound block** is the separate 60-second peer control. It can affect new connections across applications. It requires an available configuration, running monitor, connected peer, reason, peer review, exact IP re-entry and approval. Leave it unused if you cannot independently restore access. **Release early** applies to this drill.
- **Live Defense** uses the saved policy, fresh evidence and a separate manual confirmation. **Scalpel** narrows the block to the executable path. **Shield** broadens it to all programs at that IP. The restriction covers new outbound TCP on every port at that IP.
- **Arm once** permits one automatic Scalpel action within the authorized window. It cannot silently renew itself.

## What stays outside this release?
An isolation review checks preparation and recovery reachability. It does not disconnect the endpoint. The desktop does not provide continuous autonomous enforcement, process termination, automatic quarantine or automatic account disablement.

> **If uncertain, stop.** Do not approve a change to find out what it does. Keep the independent management path and original recovery listener available. Verify any outstanding receipt before changing policy or uninstalling.

# incident-response | From a file change to a live review | Response and recovery | incident-response
An alert about a file cannot, by itself, justify interrupting traffic. Incident review compares the changed file with a currently eligible network owner.

## Stop at the preview for this exercise
1. Open an open or acknowledged file incident. Note its path, latest digest and sample. Select **Check incident eligibility**. The queue must have processed the latest sample.
2. Compare the file path and SHA-256 with the current owner. Check the host, process start, PID, two observation numbers, age and destination. A new version at the same path can invalidate the match.
3. Read the effect and recovery path. Separate the approval countdown from the restriction duration. Choose **Discard live preview** to leave without applying a filter.
4. Record why you proceeded or stopped in the incident. Verify any actual live change through its matching receipt. Return to the incident separately to document the result.

> **Example.** A watched configuration file changed while an updater connected to a peer. The configuration file is not the updater executable. A shared time window does not establish file identity or justify restricting that program.

# recovery-check | Recover and verify a restriction | Response and recovery | -
Use the independent management console if the original connection fails. Keep the server running and preserve the recovery listener. Record the host, UTC time, scope, operator, decision ID, target and displayed deadline.

## Match the control to the state
1. **Waiting.** Request cancellation of a pending Arm once authorization. Look for the controller's final acknowledgement. If a live receipt appears instead, dispatch may have occurred first.
2. **Live restriction.** Choose **Release live restriction**. **Pause live defense** also requests release and prevents new live work. A paused status alone is insufficient proof that the filter is gone.
3. **Manual peer drill.** Use **Release early** while the original WinLock drill is active. Simulation controls have no effect on this block.
4. **Expired or unknown.** Read the latest receipt under WinLock. A deadline is a planned time. Check the actual cleanup result.

## Confirm two different outcomes
Choose **Verify rollback**. The controller checks for the recorded filter and sublayer and tries the configured recovery endpoint. A missing recovery configuration or unavailable listener can prevent verification. Have the responsible administrator restore the approved original settings. Never delete receipts to clear the warning.

Next, check a fresh connection from the affected application and a known-good independent path. Record both results. A verified cleanup plus failed application access calls for a separate application, routing or firewall investigation.

> **Stop condition.** If the record is missing, inconsistent or unverified, leave live response paused. Keep the evidence and contact the recovery operator. Do not use a fresh restriction as a connectivity test. See the Administrator & Recovery Manual for independent checks.

# exchange | HoneyMesh Exchange and delivery | Reference | -
Local observation works without HoneyMesh enrollment. The Academy account that provides access to the download and the optional Exchange subscription are separate. Check your organization's sharing policy before connecting either an agent or a receiver.

## Read the connection status
Expand **HoneyMesh Exchange** when available. Subscription details open in the browser. On builds with enrollment enabled, the hosted service requires a separate subscription and **Activate** step. Check the next service sample for updated status. A completed checkout alone does not establish that the installed agent is receiving reviewed records.

The list shows unexpired community bans when available. An empty list can simply mean there are no applicable records. Check source, freshness and connectivity. The **Delivery** indicator concerns forwarding. A working local dashboard does not prove a remote receiver accepted data.

## Know what leaves the machine
Windows Exchange enrollment is pending verification. The sharing control, where enabled, accepts a recently blocked public IP from the past five minutes. **Preview** lets you inspect a proposed submission. **Confirm and share ban** sends it for moderation. Stop at preview during training. Never submit an example address, an unverified alert or information you lack permission to share.

Shared information can contribute evidence. A feed match alone cannot authorize local enforcement. Review the program, destination and policy independently.

> **Privacy check.** Keep detailed reports, account names, private paths, operator notes, device credentials and case evidence inside approved storage. Use the counts-only Help export for routine support. Removing the agent does not cancel a separate subscription.

# walkthrough | Worked case · A new reporting service | Practice | -
**Scenario.** A report viewer was approved for local use during a maintenance window. A colleague sees port 8443 and asks whether the server has been exposed. Follow this example with the fictional records in the inventory chapters. No changes are required.

## Reconstruct the evidence
1. **Check time and coverage.** Record the dashboard UTC time, machine and gaps. Open **Admin → Listeners**. The example row is 127.0.0.1:8443, PID 1940. It shows a loopback binding at this observation.
2. **Follow identity.** In **Processes**, confirm PID 1940 is Reports.exe. Record its start time and path. In **Services**, find LabReports. Compare the PID and account. An old event can outlive the process, so preserve the read times.
3. **Check for a lasting change.** Use **Investigate → Exposure** for the binding and **Persistence** for registration changes. Review **Tasks** and **Startup** independently. A service can start without either a Run entry or a scheduled task.
4. **Validate the scope.** Compare the expected local-only configuration with the observed binding and other listeners. If a wildcard or external binding exists too, inspect the firewall scope. A single loopback record cannot exclude additional paths.
5. **Write the outcome.** Save the review in Cases. Add the change reference, what was confirmed and what remains unknown. Use **History** to record any approved console launch separately from the findings.

## Example case note
“Report viewer change 42. At 13:50 UTC, the training machine showed a loopback listener on port 8443. PID 1940 matched Reports.exe and LabReports. No external binding appeared in this read. Firewall review pending. No restriction applied.”

> Never approve a new baseline merely to clear a difference. Have the system owner confirm the change first.

# troubleshooting | Troubleshoot a missing result | Reference | -
## I can see the dashboard but a section is missing
Check the signed version and the selected machine. Use the installed Windows dashboard in an authorized administrator session. Scroll the navigation list, use F6 to switch regions and press Home. A browser example or earlier build can omit controls. Check the installation before changing permissions.

## The row was present a moment ago
Clear search and state filters, then reload. Check collection warnings and list limits. Compare the on-demand read time with the service sample. Processes exit, listeners close and PIDs are reused. Preserve the older record and avoid attaching it to a different program.

## File changed but the inbox stayed quiet
Confirm the complete path under Files and a successful service read before and after the edit. Check Record alerts, the FIM-01 selection and per-file cooldown. Compare the underlying finding and incident. A brief change between samples or an unreadable file can leave no comparable pair.

## Live preview is unavailable
Check service freshness, the selected program and digest, current connection ownership, required observations, destination, exclusions, independent recovery and the policy deadline. Review ongoing sessions, pause, cooldown and unverified receipts. A configuration or evidence refusal is a reason to investigate. Never weaken a safeguard to make the button available.

## A confirmation expired or an operation was interrupted
Reload the current target. Review History and the relevant receipt. Confirm what happened before repeating anything. If the target or policy changed, discard the earlier preview and have the new scope reviewed separately.

> **When requesting help**, include the exact version, Server edition, UTC time, section, action, error wording and redacted counts. Remove private values from screenshots. Windows 11 remains untested.

# identity | Interpret program evidence | Investigation | -
Expand the program details associated with a PID in a captured sample. Read **Captured**, **Started**, the full executable path, **On-disk SHA-256** and the remote endpoints together. The row explains how much identity information was available at the observation time.

## Translate the evidence status
- **Unknown or ambiguous owner** or **Process unavailable** means the recorded PID could not identify one process. Keep the endpoint as a lead without attributing it to an application.
- **Start time unavailable** means the collector cannot establish an appropriate creation time. A current PID can refer to a later process.
- **No disk hash recorded** can reflect access limitations or the absence of a qualifying match. **Image name mismatch** means the recorded filename and process name disagree. Recheck the source before relying on either.
- **No matching peer record** means the required matching owner record was unavailable for that sample. A current feed entry cannot establish a historical match by itself.
- **Shared peer at capture** calls for review of the other clients. A broad restriction can affect unrelated traffic. **Owner linked at capture** connects the recorded process identity with that peer at the time shown.

## Make a defensible comparison
A digest describes executable bytes on disk when read. It cannot prove which instructions were running in memory. Compare the captured time and path with your deployment inventory. When a destination decision is shown, read its own timestamp, target, outcome and reason. That decision can describe an earlier observation.

> **Example.** A process was observed at 13:50. The program now using the PID started at 14:03. Preserve the original observation. Do not transfer its peer association to the later process.

# playbooks | Use the four recovery checklists | Investigate | recovery
Open **Investigate → Recovery**. Select a guide and read the three checks in sequence. Check an item only after completing the work. Checkmarks last for the open window. Preserve lasting evidence and unresolved steps in the case.

## Monitoring offline
Read the service state and installation integrity in Admin. Check whether maintenance was scheduled. If integrity is verified and restart is authorized, record the reason and start or restart the monitor. Verify the timestamp advances, then recheck coverage. Identify the interval you could not observe.

## Unexpected startup
Run Persistence. Save the unexpected registration or changed task in a case before approving anything. Verify the software package, installation record and definition with the owner. After approved recovery, repeat Persistence and document any remaining differences.

## Unexpected sign-in
Run Access and preserve the original event time, account, source and logon type. Confirm expected access through an independent channel. Refer questionable sessions to the identity administrator. Check subsequent account changes, repeated failures or a reconnect from another address.

## Network recovery
Keep your independent console. Identify whether the original change was a manual peer drill or a live policy. Use its matching release control. Verify the receipt, recovery listener and application connectivity. Run Exposure for a fresh comparison and record the result.

> **Finishing a checklist.** Selecting a checkbox does not run a repair. Read the follow-up review type before starting it. Record what you observed, who authorized any change, when service resumed and what still requires verification.

# approval-states | Read controller states and timers | Response and recovery | -
The application can show several clocks at once. Identify what each clock controls before deciding whether an intervention is still possible.

## Four time limits
- **Policy lifetime.** The manual editor accepts 5 to 1,440 minutes measured from preview. A policy can expire while you are reviewing it.
- **Approval window.** An Arm once review lasts up to two minutes. It becomes unusable earlier if less than ten minutes remain on its policy. Discarding a preview leaves the controller unarmed.
- **Waiting window.** Once authorized, the controller can act immediately or wait up to ten minutes for eligible evidence. There is no automatic renewal.
- **Restriction duration.** The live policy limit is 10 to 48 seconds. A response can end early. The separate WinLock peer drill uses 60 seconds. Neither deadline proves cleanup.

## Interpret a one-shot record
**Waiting** means authority still exists. **Cancel requested** records a request in progress. Only **Canceled** confirms that the controller acknowledged cancellation before dispatch. A consumed reservation remains subject to the cooldown.

**Dispatched** means the controller handed off the decision. Use live recovery if needed. **Completed** calls for a matching verified receipt and a fresh connectivity test. **Expired** indicates the waiting period ended without dispatch. **Interrupted** or an unconfirmed heartbeat requires an independent check.

> **Example.** An operator arms at 14:00, then cancels at 14:02. Even with cancellation confirmed, the reservation prevents another attempt before 14:21. A different unused policy fingerprint and a new approval are still required.

# practice-file | Worked case · A file changed twice | Practice | -
**Scenario.** A harmless training file changes twice during an approved exercise. You see one alert, two changes and a recommendation. Are the counters inconsistent? Compare the capture, alert and decision rules before answering.

## Establish a reference
Use a disposable lab file with no private content. Record its original contents and digest. Record the existing alert and decision settings so the authorized operator can restore them. In Files, add a custom watch and verify a successful service read in Integrity.

## Observe distinct readings
For this example, assume File changed alerts are enabled, the alert cooldown is 15 minutes, and the decision policy records two changes per file within five minutes. Confirm that the path is included. Keep live response unconfigured.

1. At 14:00 the first sample records content A. Save the evidence time.
2. Make a harmless edit and wait for a new observation of content B. A comparable change can produce FIM-01. Look for the first alert.
3. After that read, make a second edit. Wait for a new observation of content C inside the same five-minute window. Compare Incidents, Alerts and Decisions.

## Explain the counts
The incident timeline can retain both transitions. The second alert can be suppressed by the per-file cooldown. A separate review threshold can still be reached. If both edits occurred between reads, WinLock might have compared only A and C. A coverage gap can also interrupt counting.

## Restore the lab
Preserve the case. Restore the training file and document the restoration as another expected change. Restore the original settings and remove the custom watch. Confirm the file remains in place, the extra watch is gone and earlier evidence is still available.
