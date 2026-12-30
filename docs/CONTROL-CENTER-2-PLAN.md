# WinLock Control Center 2.0

18 December 2026 · Proposed Windows desktop work · [Release sequence](../WINLOCK-RELEASE-PLAN.md) · [Current controls](CONTROL-CENTER.md)

**Goal.** A user can tell what WinLock observed, what protection is currently active, and what changed. An administrator can investigate, configure, approve and undo a supported response without editing JSON or using a terminal. The first deliverable is a full-window, read-only overview with working recovery access. Keep the signed 0.32.2 package unchanged.

## Starting point

The [Server 2025 run](../bin/WinLock-0.32.2-qualification.md) exercised the controller with the dashboard closed. Its eight routed trials used a cooperative client. They establish a test baseline for new outbound TCP connections. They leave desktop workflows and ordinary application identity open.

| Task | Available today | Remaining work |
|---|---|---|
| Monitor and investigate | Findings, events, network, cases, watches, reports | Link evidence to decisions and recovery without losing selections |
| Administer Windows | Service controls, inventories, changes, alerts and history in a tabbed dialog | Preserve every operation, refusal and approval in full-window navigation |
| Rehearse | Protect simulations and Decisions settings | Label simulation results throughout, including exports |
| Apply Shield or Scalpel | Preview and native approval for a preconfigured policy | Add guided setup, eligibility reasons and impact review |
| Recover | Separate manual and Live Defense releases, pause, resume, receipt checks | Persistent, correctly targeted controls and independent recovery instructions |
| Watch shadow decisions or arm once | Command-line controller | Add authoritative session status, lifecycle controls, expiry and cooldown |
| Review isolation | Command-line impact review only | Preview dependencies and failed probes. Keep live isolation unavailable |
| Diagnose | Latest observation, historical failure and identity labels in development source | Validate on Windows before including in a signed release |

## Desktop layout

Use the current dark palette and reserve prominent color for state and urgent actions. Replace the row of Admin tabs with a collapsible left navigation and an evidence details pane. Keep confirmation dialogs short. The top bar always identifies the local machine, privilege level, last observation age and any active restriction or unresolved recovery. On narrow windows, stack details under the selected record. Keep recovery controls visible at 640 × 448.

| Destination | Primary user question | Contents |
|---|---|---|
| Overview | Am I monitoring this PC, and is anything blocked? | Collection health, coverage gaps, active restrictions, pending approvals, recent incidents and next safe action |
| Incidents | What happened? | Findings, timeline, case notes, related processes, network evidence and decision reasons |
| Defense | What can I safely do? | Rehearsals, shadow results, policy editor, preview, manual approval and qualified one-shot controls |
| System | What is running or changing? | Services, processes, listeners, startup, tasks, accounts, sessions, sign-ins, files, watches and tools |
| Recovery & history | What changed and was it reversed? | Manual and live receipts, release, verification, failed checks, history audit and export |
| Settings | What is enabled? | Collection, alert and decision settings, exclusions, preferences and optional HoneyMesh sharing |

Default to a plain-language summary. **Show technical details** reveals timestamps, paths, process start, digest, affected instances, policy revision and receipt IDs. Changing the level of detail never changes privileges. Keep local controls free and usable offline. Imported reports, browser fixtures and the Linux console cannot operate the local Windows controller.

### Two independent choices

- **How to respond** covers observation, advice, simulation, shadow evaluation, manual approval and a separately authorized one-shot trial. Show what is running and who authorized it. Choosing a view never activates enforcement.
- **What to restrict** covers Scalpel (one executable path, potentially multiple instances) or Shield (all programs). Both cover new outbound TCP to one IP on **all ports**. Display the observed port separately. Do not promise existing connections will end. Never widen scope after a refusal.

Continuous unattended response and emergency isolation stay outside the active choices. Show their qualification status in Help. Offer isolation impact review only when its read-only controller is available.

## Delivery order and acceptance

Each increment can be reviewed independently. The phase numbers refer to the [product roadmap](../WINLOCK-RELEASE-PLAN.md). Version numbers remain subject to the release gates there.

| Increment | Build | Required demonstration |
|---|---|---|
| 1 · Status and navigation · phases 2–3 | Inventory every old route, action, permission and refusal. Add a typed status response and full-window Overview. Preserve the existing control center during migration. | With the agent stopped, stale or disconnected, Admin and recovery remain reachable. A separately launched controller is detected or explicitly unknown. No writes on launch or navigation. |
| 2 · Recovery first · phase 2 | Put active countdown, pause, targeted release, verification and last failure in a persistent strip. Distinguish manual and live restrictions. | Start an approved lab restriction, close and reopen the desktop, release from the correct control, verify cleanup and display the receipt. Simulate failed verification and an unavailable recovery endpoint. |
| 3 · Evidence and identity · phase 3 | Connect incident → process → destination → decision. Explain missing start time, absent digest, shared peer, stale feed and incomplete coverage. | Test ordinary standard-user clients, duplicate paths, changed binaries, PID reuse and inaccessible processes. Ambiguity prevents approval. Preserve filters and selected incident when navigating back. |
| 4 · Policy editor · phase 4 | Guide admins through protected networks, recovery endpoint, application selection, destination, scope, limits, exclusions, expiry and review. Show a before/after diff. | Validate through the native controller. Reject unsupported fields, unsafe targets, stale revisions and unavailable recovery. Prove cancel and interrupted save leave the old configuration usable. Saving never arms a response. |
| 5 · Manual response · phase 4 | Open a structured preview from an eligible incident. Show impact, evidence age, maximum duration, explicit reason and native Windows confirmation. | Recheck at confirmation. Reject changed evidence, declined approval and double submission. Repeat three routed trials per scope through the desktop. Verify denial, unaffected traffic, release and filter absence independently. |
| 6 · Detection and shadow · phases 5–6 | Separate simulated results from live observations. Add start, stop, expiry, reasons for abstaining and operator labels. | Reopen the UI during a session. Confirm zero installed filters and no change to connectivity. Report false positives, misses and abstentions with denominators. Empty logs mean insufficient evidence. |
| 7 · Arm once · phase 7 | Offer eligible Scalpel pairs only in the approved pilot. Show immediate-trigger risk, operator, policy fingerprint, ten-minute deadline, cancellation and cooldown. | Test before and after eligibility three times each. Verify one action maximum, no replay on restart, new fingerprint and at least 21 minutes before rearming. Test another operator, desktop exit, controller exit, cancellation and expired consent. |
| 8 · Accessibility and release · phases 8–10 | Complete keyboard navigation, high contrast, scaled layouts, redacted exports and help. Replace the old dialog only after parity. | Pass the release checklist below. Continuous defense needs its own enrollment, revocation and recovery tests before exposure. No automatic release or publication. |

## Status and safety contract

The current [desktop bridge](../cmd/dashboard/live_windows.go) exposes fixed actions. The [controller](../cmd/control/live_windows.go) returns pause, receipt and recovery-check data. That is insufficient to infer an active shadow session, a pending arm or a healthy controller. Extend the native contract first.

1. Return a versioned, read-only snapshot with capture time, service status, latest sample, coverage, supported actions, policy readiness and explicit refusal reasons. Include controller session ID, owner, heartbeat, deadline, cooldown and current receipt where known. Separate a historical failure from the current session. Missing or incompatible fields yield **Unknown**.
2. Track collection, authorization, enforcement and recovery independently. A running service can have missing events. A paused controller can still have a pending release. An installed filter can have unverified traffic effects. Countdown expiry prompts verification. Only a verified receipt clears an outstanding recovery warning.
3. Refresh on open, return to foreground and after actions. Poll while active, prevent overlapping requests, discard obsolete responses and expire stale state. Preserve last-known evidence with its timestamp. Disable new enforcement when state is uncertain. Keep independently available release and recovery instructions accessible.
4. Keep privileged work in Go. Use fixed operations and typed inputs. The renderer cannot submit shell commands, arbitrary file paths for writes or raw policies. Use native application selection, validate paths and identity, protect saved settings, bind confirmations to the current plan and audit the result. Keep independent recovery possible if the dashboard fails.
5. Describe what closing a window actually does. A separately running controller may remain authorized. Implement explicit cancellation with acknowledgement before showing a canceled state. Do not treat a release request, pause or closing the UI as proof of cancellation.

## First implementation ticket

- **Backend** — extend the read-only status model in cmd/control and cmd/dashboard. Test missing, corrupt, legacy and stale state. Do not expose new enforcement verbs in this ticket.
- **Desktop** — implement the shell and Overview in ui/main.tsx, reuse ui/admin.tsx and ui/live.tsx for existing actions, and provide a direct route to Recovery. Keep the current service controls available offline.
- **Fixtures** — cover healthy observation, no policy, missing audit coverage, pending arm, cooldown, active restriction, paused with pending cleanup, stale status and verified release. Include an out-of-order refresh and a non-elevated user. Assert that navigation calls only read operations.
- **Review** — capture wide and narrow desktop views. A reviewer must be able to identify the host, monitoring freshness, current restriction, and recovery route without opening a terminal. Record any unavailable state honestly.

## Release checklist

- Run Go tests, race checks, Windows vet, TypeScript build and desktop fixtures. Exercise keyboard-only navigation, focus restoration, screen-reader labels, no color-only status, and 100%, 150% and 200% scaling. Check 1440 × 1000, 1180 × 800, 800 × 560 and 640 × 448 layouts.
- On each claimed Windows platform test a signed install, upgrade, five fresh WebView2 launches, standard-user denial, administrator approval and refusal, recovery, repair, rollback and uninstall. Run the two-hour protocol with deliberate desktop interaction and preserve the separate closed-dashboard baseline. Use a separately authorized lab for billable testing.
- Record build hashes, timestamps, screenshots, receipts, coverage CSV, resource usage and cleanup. Count skipped tests as open. Keep Windows 11 unqualified until tested. Update the quick start, both manuals and the Academy feature matrix using screenshots of the signed desktop. Publish only after the release decision.
