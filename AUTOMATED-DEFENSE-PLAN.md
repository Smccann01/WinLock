# WinLock Automated Defense • Development plan

[Next delivery sequence · Live enforcement and native acceptance criteria](ENFORCEMENT-PLAN.md)

[Smarter detection and response choices · Scalpel to Sledgehammer](SMART-PROTECTION-PLAN.md)

December 18, 2026 · [0.31.0 response simulations](bin/WinLock-0.31.0-validation.md) · [0.30.0 recovery and attribution](bin/WinLock-0.30.0-validation.md) · [0.29.0 Protect validation](bin/WinLock-0.29.0-validation.md) · [0.28.0 decision and collector validation](bin/WinLock-0.28.0-validation.md) · [0.27.0 local and Windows Server 2025 validation](bin/WinLock-0.27.0-validation.md)

**First outcome.** Close the dashboard at the end of a shift. If a monitored file changes overnight, the service preserves the finding, groups repeats and records what it observed. In the morning the operator can review a timeline, see gaps, and open a case without hunting through individual samples.

This plan gives automation priority within the [product roadmap](WINLOCK-DEFENSE-ROADMAP.md). Sprint numbers describe work order. They do not renumber existing versions. The unsigned 0.27.0 candidate adds the first incident workflow to Admin. Continue the remaining administrator features on the wider roadmap. Keep all local capabilities free. HoneyMesh is optional intelligence and has no authority to execute actions.

## Why this comes first

- [0.26.0](bin/WinLock-0.26.0-validation.md) passed local checks. The Windows Server 2025 upgrade, desktop and rollback passed with partial collector coverage. Native confirmation prompts and Windows 11 remain open.
- [0.26.0 alerts](internal/evidence/alerts.go) apply cooldown by rule across the device. A second file changing during the first file’s cooldown can be hidden from the inbox. Build incidents from individual findings before presentation suppression.
- The [service](cmd/agent/main_windows.go) records observations while the dashboard is closed. [Investigation cases](internal/watch/watch.go) use an administrator-owned database. Keep those permissions intact. Use a separate service-owned incident queue and an explicit, deduplicated import into Cases.
- The [approval gate](internal/operations/operations.go) uses a single in-memory ticket. A persistent proposal can survive reboot. Authority to act must expire and require fresh verification.

## Sprint 2 delivery · 0.28.0

The unsigned candidate adds opt-in, review-only decisions for monitored file changes and device-wide failed sign-ins. The same evaluator powers service and replay. [Local and Windows checks](bin/WinLock-0.28.0-validation.md) cover the two-file scenario, read-only Security channel access, optional full auditing and restoration. The first interactive launch timed out and a retry passed. Repeat cold-start checks before distribution.

## Sprint 3 delivery · 0.29.0

[Protect](docs/CONTROL-CENTER.md#protect--rehearse-a-response) adds simulation proposals to fresh service observations. A committed review expires after 15 minutes and can be deferred once for five minutes. The administrator sees the evidence, impact, exceptions, recovery and deadline. A two-minute preview and native confirmation precede the final check. Local receipts preserve operator decisions. No simulation grants future authority.

[Server 2025 and local results](bin/WinLock-0.29.0-validation.md) include concurrent single-use approval, policy and evidence changes, restart, exclusions, installed desktop navigation, rollback and removal. Keep first-launch diagnostics and native confirmation interaction open.

**Next delivery · Sprint 4.** Add persistent pause and recovery reconciliation using simulated actions. Preserve the separation between user receipts and executable authority. Require interruption tests around simulated change and recovery before any live enforcement work.

## Sprint backlog

| Order | Deliverable | Exit demonstration |
|---|---|---|
| 0 · Baseline | Run the [0.26.0 native checks](docs/CONTROL-CENTER.md) on an isolated, authorized Windows Server 2025 desktop. | Upgrade from 0.25.0, test Windows confirmation, file watches, alerts with the window closed, service restart, rollback and cleanup. Record build hashes and actual gaps. No paid VM without separate approval. |
| 1 · Incident inbox | Persist target-specific incidents for FIM-01 file changes. Add timeline, coverage, counts and case handoff. | Two different watched files change during one cooldown. Both appear after restart. Reprocessing a sample produces no duplicate. |
| 2 · Decision engine | Introduce versioned local rules with source requirements, threshold, window, target exclusions, cooldown, owner and revision. Share one evaluator between service and replay. | Replay identical inputs twice and compare every decision and explanation. Invalid rules leave observation running with automation paused. |
| 3 · Protect | Build a pending-review queue. Show the evidence, proposed action, impact, expiry, exceptions and recovery path. Support decline, approve and defer. | A fresh, single-use approval succeeds once. Expired, superseded or declined proposals make no host change. Two administrators cannot approve the same proposal twice. |
| 4 · Recovery | Add persistent pause, action receipts, startup reconciliation and independent cleanup. Keep the collector at LocalService privilege. | Interrupt before and after a simulated change. Reconcile actual state without reapplying it. Pause survives reboot and still allows recovery. |
| 5 · Shadow evaluation | Run proposed rules on live local evidence with all host changes disabled. Compare decisions with operator review. | Report matches, exclusions, false positives, missed scenarios, coverage gaps and decisions still awaiting review. Investigate every unexplained high-impact result. |
| 6 · Limited Enforce | Arm one explicitly selected, reversible temporary peer restriction on a designated lab target. Use the existing [response controls](docs/RESPONSE.md). | With the dashboard closed, verify denial of a new test connection, independent management access, unrelated connectivity, expiry and removal of only the owned restriction. Repeat under crash, pause and reboot. |
| 7 · Qualification | Run the signed candidate on Server 2025 and a licensed Windows 11 target. Update the Academy materials to match verified capabilities. | Record a 24-hour soak, privilege boundaries, upgrade and removal, resource growth, rollback and recovery. Keep unqualified actions unavailable. |

Sprints 0 and 1 can proceed in parallel. Sprint 3 can demonstrate simulated proposals before the privileged execution path is ready. Sprints 4 and 5 must pass before any unattended network action. The signed 0.25.0 download remains available throughout development.

## Sprint 1 • Implementation checklist

- [x] **Evidence identity.** Extend [finding generation](internal/evidence/analysis.go) with a structured monitored-file identifier and before/after fingerprints. Preserve old sample decoding. Never parse the display text to recover a target.
- [x] **Deduplication.** Key an occurrence by installation identity, committed sample sequence, rule and target. Aggregate repeated occurrences for the same open incident. Distinct files and new changes after resolution must remain independently visible.
- [x] **Crash recovery.** Add a bounded queue and durable cursor in service-owned storage. Process committed samples in order, with queue writes and cursor advance in one transaction. On restart resume from the cursor. If history rolled over, report the missing range. A queue fault must not stop observation.
- [x] **Evidence retention.** Save the minimal facts required to explain the change even after samples rotate. Include UTC, rule, target, old and new fingerprint, coverage flags and sequence. Limit retained data, show capacity and never silently discard unresolved incidents. Keep file contents and credentials out.
- [x] **Case ownership.** Display automatically created incidents immediately. Allow the administrator to import one into Cases exactly once, with its original evidence and source ID. Show import failures and allow retry. Keep the service out of the administrator database.
- [x] **Desktop.** Add an Incident inbox with Open, Acknowledged and Resolved filters. Show first and last occurrence, count, latest evidence, coverage, owner and resolution note. Acknowledging an incident cannot change its baseline.
- [ ] **Validation.** Add Go tests for concurrent delivery, restart, missing samples, disk errors and migrations. Add browser fixtures for empty, partial, duplicate, resolved and reopened incidents. Extend the Windows drill with two harmless files and restore their original state.

### Acceptance scenario

| Event | Expected outcome |
|---|---|
| Two lab files receive a first readable sample | Establish initial values. No incident. |
| File A changes, followed by B during the same 15-minute cooldown | Two open incidents even if the existing alert inbox suppresses the second alert. |
| A changes again | One open A incident with a second occurrence and the original evidence intact. |
| Service restarts and reads the last sample twice | Counts stay unchanged. No duplicate case. |
| Read permission is lost | A coverage warning appears. The system does not claim deletion or recovery. |
| Operator imports A twice, then resolves it | One case and one recorded resolution. B remains open. |
| A changes after resolution | A new incident links back to the prior record. |

## Response authority

| Signal | First automatic behavior | Human decision |
|---|---|---|
| Monitored file or driver changed | Preserve facts and notify | Compare against trusted media, approve a baseline or investigate |
| Failed sign-in burst | Group available identity records and flag missing coverage | Confirm source and account independently. Never disable an account from a burst alone |
| Unexpected startup change | Create an incident when the relevant collector runs | Review the owner and definition before changing it. Dashboard-only reviews cannot establish overnight coverage |
| Community peer match | Record provenance, confidence, freshness and local evidence | A feed match alone cannot authorize blocking |
| Monitoring service unavailable | Surface missed heartbeat through an independent observer when configured | Investigate intentional maintenance and recovery eligibility. A stopped service cannot restart itself |

**Initial Enforce trial.** Require two fresh local observations, an approved local indicator, a currently verified target, valid policy and working independent recovery. Protected infrastructure and exceptions take precedence. Proposed limits are one active restriction per host, 60 seconds, a ten-minute peer cooldown and no renewal. Missing evidence, stale policy, unclear ownership or failed recovery prevents further action. Administrator pause stops new actions and leaves cleanup active.

**Outside the initial trial.** Keep account changes, session termination, process termination, quarantine, persistent firewall changes and sharing decisions under human control. Qualify additional actions individually. A version upgrade never arms a rule or executes an old proposal.
