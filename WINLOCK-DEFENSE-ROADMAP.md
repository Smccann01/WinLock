# WinLock | From local administration to Automated Defense

[Smarter detection and response choices · Scalpel to Sledgehammer](SMART-PROTECTION-PLAN.md)

Planning baseline · 0.25.0 · Windows x64 · Proposed milestones through 1.0

**Finish line.** On an enrolled or offline Windows computer, an administrator can investigate a finding, preview its impact, act on a verified target, and inspect the outcome. The administrator can delegate a narrow, tested response to a local policy. It runs with the dashboard closed, explains every decision and recovers safely after failure. Every local feature remains free.

[Next development sprints · Automated Defense](AUTOMATED-DEFENSE-PLAN.md)

## Starting point

The [signed pilot record](bin/WinLock-0.25.0-signed-validation.md) covers administrator OBSERVE operation on Windows Server 2025 with partial event coverage. The current [Admin panel](ui/admin.tsx) controls WinLock's service, checks integrity and history, repairs policy and calls a [temporary peer controller](docs/RESPONSE.md). [Investigations](ui/watch.tsx) already provide inventory, comparisons and local cases. [Exchange](ui/exchange.tsx) already has reviewed indicators and a moderated submission path. Qualify those features before expanding them. Live sharing, active filtering, standard-user behavior and Windows 11 still need native evidence.

This plan governs future Windows development. Keep the current signed packages, their source inventory and the published 0.25.0 documentation intact. Proposed version numbers identify development targets, not shipped features or deadlines.

## Operating modes and authority

| Mode | What happens when a rule matches | What the operator sees |
|---|---|---|
| Observe, default | Record evidence. No automatic change. Existing deliberate Admin operations remain separately authorized. | Finding, source health, recommended checks |
| Protect | Prepare a proposed action with an expiring approval. Decline or timeout leaves the host unchanged. | Target, impact, exclusions, duration, evidence and recovery method |
| Enforce | Execute only an explicitly armed local rule whose action and limits passed qualification. Otherwise defer to Protect or record a refusal. | Decision, policy revision, expiry, verification and recovery status |

A mode change never executes old suggestions. Each rule has its own enable switch. Upgrades preserve existing Observe behavior. A fresh install, missing approval, invalid policy or ambiguous target cannot arm automation. Automation pause survives reboot, stops new actions and leaves cleanup running. Show active restrictions separately with an option to release them.

## Delivery sequence

Each phase ends with a working demonstration and a recorded pass or failure. A failed native test keeps the affected operation disabled. Independent inventory and simulation work can continue.

### 0.26–0.30 · Give administrators useful controls first

| Phase | Deliverable | Demonstration required |
|---|---|---|
| 01 · 0.26 | **Services** in Admin. Search installed services by name, display name, state and startup mode. Inspect dependencies and available operations. Deliver preview, Start, Stop and Restart for eligible noncritical services. | In a disposable VM, start and stop a dedicated test service, verify the result and restore its original state. Refuse critical, security, management and dependent targets. |
| 02 · 0.27 | **Action center.** Extract the first action flow into typed requests, shared preview, approval, receipts, verification and recovery. Bring existing WinLock actions into the timeline. | Decline, expire, double-click, change target between preview and approval, interrupt after execution. Reconcile without replaying. |
| 03 · 0.28 | **Processes.** Link Network and Findings to live process identity, owner, start time, path and signer when accessible. Offer graceful close first, with separately confirmed end for eligible user applications. | Use a disposable application. Refuse PID reuse, protected processes and unknown ownership. Explain unsaved data loss and never offer fake undo. |
| 04 · 0.29 | **Startup and scheduled tasks.** Show scope, definition, principal, action and trigger. Disable or re-enable eligible entries with a protected record of prior state. | Disable and restore a test entry and task. Preserve a concurrent administrator edit. Refuse system-managed tasks and unknown definitions. |
| 05 · 0.30 | **Accounts and sessions.** Show local account state, group changes and interactive sessions. Add manual local account disable/enable and separate session disconnect/logoff decisions where authorized. | Use a secondary lab account. Protect the current operator, last usable administrator, system identities, domain-managed accounts and recovery sessions. Distinguish disconnect from logoff. |

**Milestone demo.** Follow a listener to its process and service, review dependencies, restart an approved lab service, verify the new PID and attach the receipt to a case. All local controls work without membership.

### 0.31–0.40 · Network defense

| Phase | Deliverable | Demonstration required |
|---|---|---|
| 06 · 0.31 | Read effective Windows Firewall profiles and rules. Filter by direction, action, program, address, port and policy owner. Explain unknown or centrally managed scope. | Compare representative rows with native Windows tools. Confirm that opening the view makes no changes. |
| 07 · 0.33 | Trusted management networks, recovery endpoints, local exceptions and blocklist editor. Preview overlaps, IPv4/IPv6 normalization, shared-address risk and affected applications. | Reject conflicting entries and protect console access, DNS, gateway, VPN and approved infrastructure. Missing recovery configuration prevents application. |
| 08 · 0.35 | Qualify existing temporary filtering first. Add explicitly scoped, expiring inbound or outbound rules with an independent expiry worker and release control. | Test new connections, existing sessions, unrelated traffic, early release, crash, reboot and expiry with the dashboard closed. Verify rule absence and restored connectivity independently. |
| 09 · 0.37 | Persistent, operator-owned Windows Firewall rules. Add preview, disable, restore, backup and conflict-aware import. Keep persistent changes manual. | Reboot, verify intended persistence, then restore only the owned rule. Prove unrelated rules and centrally managed policies are unchanged. |
| 10 · 0.40 | HoneyMesh review queue. Show source, freshness, confidence, matching local process and expiration. Review, dismiss, propose local action or explicitly submit a minimal moderated report. | Exercise two authorized staging clients, rejection, expiry, duplicate submission, loss of membership and offline operation. No automatic community publication or direct remote enforcement. |

**Milestone demo.** A reviewed peer match creates a proposal. The operator previews scope, chooses an expiry and verifies the recovery path. A fresh lab connection is denied, unrelated traffic continues, and the block expires without a dashboard. Membership remains optional through [HoneyMesh Exchange](https://honeymesh.io/subscribe). The intended $5 offering must be checked against current billing terms before publication.

### 0.41–0.50 · Endpoint protection and recovery

| Phase | Deliverable | Demonstration required |
|---|---|---|
| 11 · 0.41 | Custom file and folder watches with bounded recursion, exclusions, digest history, expected maintenance and coverage warnings. | Detect create, change, rename and removal. Surface unreadable and oversized files. Avoid link traversal, loops and false clean status. |
| 12 · 0.43 | Protected quarantine for explicitly selected eligible files. Preserve digest, original location, permissions, reason and custody. Provide restore preview and conflict handling. | Use inert fixtures only. Verify bytes and permissions on restore. Refuse system files, changed targets, links, occupied destinations and unsafe paths. Recover from disk-full interruption. |
| 13 · 0.45 | Security posture checks for firewall profile state, audit coverage, endpoint protection health and startup drift. Show provenance and supported remediation choices. | Compare each result against Windows. Report unavailable providers as unknown. Respect organizational policy and existing protection. |
| 14 · 0.47 | Notification center and local Windows alerts. Include severity routing, deduplication, quiet hours, reminders and a direct link to evidence. | Replay a burst, suppress duplicate noise and retain every underlying decision. Confirm alerts reveal no sensitive details on a locked screen. |
| 15 · 0.50 | Unified case timeline, before/after captures, recovery queue, redacted export and incident report. Keep original evidence private and distinguish observation from operator interpretation. | Reopen a case after reboot, verify capture integrity, trace actions through recovery and inspect a sanitized export for leaked fields. |

**Milestone demo.** Detect an unexpected startup change, preserve the evidence, disable a lab entry, quarantine an inert file, restore both and verify that a second operator can reconstruct the sequence.

### 0.51–0.60 · Automated Defense

| Phase | Deliverable | Demonstration required |
|---|---|---|
| 16 · 0.51 | Versioned local policy schema and visual rule editor. Select evidence sources, match conditions, time window, thresholds, exclusions, action, maximum duration, cooldown and owner. Reject arbitrary scripts and unsupported actions. | Import, validate, preview a diff, save a revision and restore a prior revision. An older or malformed policy never silently enables enforcement. |
| 17 · 0.53 | Deterministic evaluator and replay simulator. Explain matched facts, missing evidence, exemptions, action limits and counterfactual results. Simulation cannot invoke an executor. | Replay the same fixture twice with the same clock and get identical decisions. Include stale, synthetic, partial, duplicate, conflicting and out-of-order inputs. |
| 18 · 0.55 | Protect mode. Durable proposals with evidence snapshots, expiry, approve/decline and per-target deduplication. Recheck authority and live identity immediately before any change. | Approve one proposal once. Reject stale approvals after policy changes, target replacement or an operator switch. Decline and timeout leave zero changes. |
| 19 · 0.57 | Background evaluation, durable action state and narrowly scoped privileged execution. Independent cleanup, startup reconciliation, pause switch and action budgets. | Close the desktop, disconnect the network and reboot mid-action. Verify recovery without a user session. Simulate a storage failure and prove no unrecorded action begins. |
| 20 · 0.59 | Shadow evaluation on real local evidence. Compare recommendations against operator decisions. Review false positives and missed detections by policy revision. | Produce a case-linked report with proposed, declined, exempted, stale and missed events. Every unexplained high-impact proposal remains unarmed. |
| 21 · 0.60 | Explicitly armed Enforce mode. Begin with automatic alerts, case creation and tightly bounded temporary peer restrictions on qualified targets. Provide a visible pause and independent local recovery command. | Demonstrate a complete unattended action, independent expiry, refusal under incomplete coverage, pause during an active action and safe recovery after interruption. |

### 0.70–1.0 · Expand only what survives testing

| Phase | Deliverable | Demonstration required |
|---|---|---|
| 22 · 0.70 | Expand action eligibility individually. First evaluate restart of a named administrator-owned lab service with a retry cap. Evaluate quarantine only for explicitly managed paths and verified identities with proven restore. | Each action passes shadow review, conflict tests, recovery drills and a separate operator opt-in. Keep failed actions in Protect. |
| 23 · 0.80 | Backup and restore WinLock settings, profiles and owned rules. Add a guided migration from 0.25.0 and a documented offline recovery procedure. | Restore on a clean VM without cloning secrets or blindly trusting old device-specific baselines. Reject incompatible schemas. Exercise failed upgrade and rollback. |
| 24 · 0.90 | Native qualification on Windows Server 2025 and a licensed Windows 11 target. Test administrator and standard-user paths, service isolation, DPI, keyboard navigation, resource limits and sustained operation. | Record a 24-hour soak, reboot and forced interruption matrix, CPU, memory, disk growth, collection gaps, missed cleanup and false positives. Publish exact scope and unresolved items. |
| 25 · 1.0 | Sign, repeat acceptance against the signed artifacts and update both Academy manuals, quick start, screenshots, validation matrix and release notes. | Verify all four publisher signatures and timestamps, installer and ZIP hashes, upgrade, rollback, uninstall and anonymous download. Publish only after release authorization. |

## First automation policy to prove

Use a deterministic lab fixture and a designated test endpoint. These suggested defaults are for evaluation.

1. Require a fresh local TCP observation, a matching approved local indicator and a second independent observation within the configured window. A community match alone can open a review.
2. Check source health, target identity and current connection. Exclude protected infrastructure and any ambiguous management path. An exception wins over a proposed restriction.
3. In Observe log the match. In Protect ask for approval. In Enforce require explicit policy arming, a healthy recovery path and an available action budget.
4. Limit this trial to one active 60-second outbound restriction across the host, with a ten-minute cooldown per peer and no automatic renewal. A new connection is the test. An existing connection may survive.
5. Store the planned action and recovery identity before execution. Verify the result independently. On completion verify absence of owned objects, recovery reachability and unrelated service health. A failed check pauses new restrictions and opens a recovery incident.

Account changes, session termination, ending processes, permanent network restrictions, changing security controls and deleting evidence remain human decisions. No remote source can grant itself local authority.

## Engineering boundaries

- **Collection.** Keep [the agent](cmd/agent/main_windows.go) under LocalService. Preserve collection if the evaluator or receiver fails. The one-minute sampling interval misses short-lived activity. Require sufficiently fresh event evidence for faster rules.
- **Authorization.** Reuse [Admin](cmd/dashboard/admin_windows.go) and the [controller](cmd/control) as starting points. Separate UI input, live target resolution, authorization, execution and independent verification. Never run user-provided command strings as a service.
- **Privilege.** Before unattended changes, review a minimal Windows broker with a restricted local interface, caller identity checks, typed allowlisted operations and independent policy validation. No inbound network command listener. The frontend cannot grant privileges or create its own approvals.
- **Durability.** Store a unique action ID, operator or policy identity, source evidence, before state, expiry, outcome and recovery proof. Treat unfinished actions as unknown until reconciled. Never overwrite a later legitimate administrator change during recovery.
- **UI.** Keep Findings, Activity, Processes, Network and Integrity. Add direct navigation to Services, Startup, Accounts, Firewall, Quarantine, Policies, Action history and Recovery. Show an unavailable action with the reason. Display collection health separately from protection mode.
- **Testing.** Use Go fakes and browser fixtures on Ubuntu, then cross-compile and run native tests on isolated Windows targets. Keep simulated, native and signed results distinct. Obtain separate authorization for new billable infrastructure. Clean up and verify each lab.

## First coding sprint · 0.26

- [ ] Inspect service dependency information and supported controls in a read-only Windows adapter. Cap results and show access errors without dropping the rest of the inventory.
- [ ] Define typed service identity, snapshot, operation, preview, refusal and outcome records in a new internal package. Write fake-adapter tests before permitting mutations.
- [ ] Add Services navigation, search, filters, details, preflight explanation, reason and confirmation in the desktop. Provide fixture coverage for stopped, running, pending, protected and inaccessible states.
- [ ] Implement operator-approved Start, Stop and Restart for a named test service first. Re-read identity, dependencies and state at execution. Refuse unsupported contexts and write the receipt before the change.
- [ ] Verify resulting state and monitoring continuity. If restart stops but cannot start, report partial failure with a recovery path. Do not claim success on request submission.
- [ ] Run the Ubuntu test suite, Windows vet and cross-build. Qualify in a disposable native desktop with the dedicated service. Confirm cancellation, denial, expired approval, duplicate submission, configuration drift and recovery.
- [ ] Capture updated screenshots, help text and exact test results. Promote only tested operations. Carry the working action flow into phase 02.

## Development checkpoint · unsigned 0.26.0

The first [development candidate](bin/WinLock-0.26.0-validation.md) includes the service list, an approval flow and Windows test worker. Direct control remains limited to WinLock and WinLockLab. Native acceptance remains pending.

Parts of phases 02–05 are available for review. The desktop includes live administrator inventories and approved Windows tool launches. Windows handles third-party service, process, task, account and session changes. WinLock cannot undo changes made in external tools.

Initial parts of phases 11, 14, 16 and 17 support individual file watches, local alert recording and replay over up to 60 stored samples. No phase is marked fully qualified. Protect, Enforce and automatic containment remain future work. The next checkpoint is the Windows service and desktop drill described in the [control center guide](docs/CONTROL-CENTER.md).
