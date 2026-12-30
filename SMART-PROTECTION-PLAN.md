# WinLock • Smarter detection and response choices

[Next delivery sequence · Live enforcement and native acceptance criteria](ENFORCEMENT-PLAN.md)

December 18, 2026 · [0.30.0 recovery and attribution results](bin/WinLock-0.30.0-validation.md)

**Product goal.** Open a case, understand what happened, choose the smallest effective response, and see how to undo it. Keep every local capability free and available offline. HoneyMesh can supply context. It cannot grant authority.

## What the administrator sees

Keep **Scalpel** and **Sledgehammer** as memorable names. Put the literal scope on each button so an operator under pressure knows exactly what will change. Offer only actions relevant to the incident. Show why unavailable choices are locked. Never silently widen an action when a narrower option fails.

| Choice | Example button | Intended effect | Required authority |
|---|---|---|---|
| Observe | Preserve evidence and watch | Group repeated observations, open a timeline and notify according to local policy. | Default. No containment. |
| Scalpel | Restrict this app to this destination | Temporarily prevent new outbound connections from one verified application to one destination. Other applications remain unaffected. | Simulate first. Require approval until that exact scope passes qualification. |
| Shield | Restrict this destination for all apps | Temporarily prevent new outbound connections to a single verified peer across applications. Show every known affected application. | Explicit approval. One separately armed, lab-only automated trial after recovery qualification. |
| Sledgehammer | Isolate this computer | Emergency containment that preserves verified management, identity and recovery paths. Show the connections that would be interrupted and those that would remain. | Manual, elevated, separate confirmation, independent recovery and short expiry. Simulation only until separately qualified. Never automatic escalation. |

These scopes are independent. An administrator may want evidence only, a narrower option or a broader option. **Choosing automatic detection does not enable automatic containment.** Give each detector its own maximum permitted scope. The endpoint-wide maximum can only narrow it. Defer, decline, pause and release remain separate controls. Keep release and recovery accessible even when new actions are paused.

### Example screen • Unexpected outbound activity

> **Review requested** · TrainingSync.exe contacted a locally flagged destination twice in three minutes.
>
> **Evidence** · Both connections match the same executable path, creation time and process identity. The local baseline has no prior match. An unrelated browser also uses this destination.
>
> **Recommended** · Simulate restricting TrainingSync.exe to this destination. Explain whether the rule would cover other instances of that executable. Existing connections may stay open.
>
> **Other choices** · Keep watching. The all-app restriction is locked because the destination is shared. Device isolation is locked because the evidence concerns one application and no independent recovery route was verified.
>
> **Afterward** · Show what was attempted, what was independently verified, what is still unknown, when it ends and who can release it.

This is an illustrative future screen. In [0.29.0](bin/WinLock-0.29.0-validation.md), Protect simulates file and failed-sign-in reviews. The [separate lab controller](docs/RESPONSE.md) already supports a manually approved 60-second outbound restriction for one peer across applications. It must never be presented as application-specific. Device isolation and app-specific filtering are future work.

## Detection priorities

The current [findings](internal/evidence/analysis.go) cover more signals than the [decision engine](internal/evidence/decisions.go). Promote them in this order. Every detector must publish its required sources, what is missing, an evidence timeline, affected entities and at least one plausible benign explanation.

| Priority and detector | Evidence to connect | Benign explanation or missing evidence | First protection choice |
|---|---|---|---|
| P0 · Collector health | Last successful sample, Security read and subscription, directory watcher, dropped records, gaps and clock changes | Restored permissions, maintenance, provider unavailable | Mark affected detectors degraded, preserve independent coverage, show the [opt-in repair guide](docs/AUDIT-SETUP.md). Never grant permissions automatically. |
| P1 · Program and network attribution | Link process start, PID plus creation time, image path and digest to the actual connection. Compare endpoint history, local indicators and optional feed freshness. | PID reuse, shared hosting, updater, unrelated program in the same sample | Offer a targeted simulation only with verified attribution. Keep same-sample coincidence informational. |
| P1 · Identity and remote access | Group 4625 failures by source and account separately. Distinguish many accounts from one mistyped password. Link subsequent successes by source, account and sign-in type when available. | Shared VPN, service account, unknown source, duplicate event, incomplete Security log | Review the relevant records and sessions. Simulate a temporary source restriction only after validating the source and management exclusions. Never lock an account based on failure volume. |
| P1 · Sensitive file changes | Compare expected digest, path, change rate and independent canary evidence. Link a writer only when a collector actually identifies it. | Planned deployment, synchronization, backup, missed reads | Preserve before/after evidence and offer a trusted-copy comparison. A single changed file cannot justify quarantine or host isolation. |
| P2 · Unexpected startup and service changes | Record new or changed tasks, startup entries, service configuration and driver registrations. Link owner, executable, signer and subsequent activity. | Approved installer, device update, centrally managed configuration | Compare definitions. Simulate disabling one eligible entry with an exact restore preview. Never remove drivers automatically. |
| P2 · Exposure and protection drift | Compare listeners, owning processes, effective firewall scope and protection-provider status against an approved baseline. | Profile switch, policy refresh, provider replacement, unknown effective scope | Show what changed and who manages it. Preview one reversible local correction. Never overwrite managed policy. |
| P3 · Coordinated damage | Combine rapid changes across independent monitored locations, canary change, verified writer identity and corroborating endpoint alerts where available. | Bulk restore, approved migration, duplicate reports from one sensor | Urgently preserve evidence and alert the operator. Show emergency isolation impact only after independent evidence and recovery checks. Explain that network isolation alone cannot stop local writes. |

Start with typed Windows event fields and stable record identifiers. Avoid parsing human-readable alert text for account or source identity. Treat addresses, service names and paths as evidence, never as executable input. Cap per-source state and deduplicate events across restarts. Keep sensitive identifiers local. Exports should default to redaction.

## How recommendations are made

1. **Check coverage.** Require the sources needed by that detector. A missing Security log suspends identity recommendations while independent file monitoring continues. Reject stale, future-dated or discontinuous evidence. Show exactly why.
2. **Correlate by identity.** Link observations by stable entities and event time. Multiple alerts derived from one event count once. A new program in the same minute as a peer match does not establish ownership of the connection.
3. **Separate confidence from damage.** Show evidence confidence (unverified, corroborated, directly verified), likely harm (limited, significant, critical) and response impact (one application, multiple applications, whole endpoint). A potentially catastrophic event with weak attribution warrants urgent investigation and stronger evidence collection.
4. **Check context.** Distinguish workstation, server and remote-only administration. Use administrator-approved baselines, scoped exceptions with owners and expirations, and planned maintenance. Learning can suggest a baseline change. It cannot automatically trust repeated suspicious activity.
5. **Choose a response.** Filter actions by detector eligibility, supported Windows capabilities, owner policy, protected infrastructure and verified recovery. Rank remaining actions by smallest affected scope, reversibility and expected benefit. If none is safe, preserve evidence and explain the refusal. Never infer permission from a severity score.
6. **Recheck and verify.** Bind a fresh approval to the exact action, target identity, duration, policy revision, evidence and recovery route. Any change requires a new preview. Verify the intended effect, unrelated traffic and recovery independently. Record “unverified” when a check cannot run. Never count an attempted action as successful protection.

### Starting policies to test

- **Default installation** — Observe. Enable review proposals per detector. Run all new detectors in simulation before offering enforcement.
- **Personal workstation** — Recommend the smallest supported scope. Require approval for host changes. Preserve backup, update, identity and remote support dependencies.
- **Managed server** — Protect application dependencies, administration networks, directory services, DNS, time and backup paths. Require an explicit maintenance owner. Keep emergency actions unavailable when isolation could strand the operator.
- **Emergency containment** — Separate, deliberate workflow. Review the affected services and users, type the device name, verify an independent console and test recovery before approval. No unattended activation, silent renewal or permanent change.

The current proposal lifetime is 15 minutes, with one five-minute deferral and a two-minute preview. Those values describe review timing only. The first automated containment trial keeps the existing proposed limits of one active restriction per host, 60 seconds, ten minutes of cooldown and no renewal. Simulation receipts never become reusable authorization.

## Build order and release gates

Use the existing [automated defense sprints](AUTOMATED-DEFENSE-PLAN.md) as the delivery sequence. These work packages refine the [longer roadmap](WINLOCK-DEFENSE-ROADMAP.md). Only the immediate candidate has a proposed version.

| Order | Build | Demonstration required before advancing |
|---|---|---|
| 1 · Sprint 4, 0.30.0 candidate | Persistent pause, separate pause and release controls, durable action state, independent recovery checks, cold-start diagnostics and explicit collector health. | Interrupt a simulated action before and after application, restart the service, reboot and close the dashboard. Reconcile once without repeating it. Preserve pause across restart. Capture time to window, WebView2 readiness, pipe connection and first sample on five clean Windows launches. Preserve failures as evidence. |
| 2 · Sprint 4 | Common evidence model and program-to-connection attribution. Add local replay fixtures for every evidence relationship. | Two programs in the same sample, only one owns the connection. Reuse a PID, remove creation time, change the signer and expire a feed entry. Each uncertain case must suppress targeted recommendations. |
| 3 · Sprint 5 | Identity grouping, sensitive-file bursts, maintenance windows and detector-specific health. | Replay failure bursts, a shared VPN, a legitimate service retry, an approved update and unrelated file churn. Compare against expected outcomes. No live credential tests. |
| 4 · Sprint 5 | Side-by-side Observe, Scalpel, Shield and Sledgehammer previews in Protect. Save the selected scope, estimated impact, exclusions and recovery requirements. | Changing one target, scope or expiry invalidates the old ticket. A protected destination disables every overlapping restriction. No automatic fallback. A broad option must explain its impact and refusal reasons. |
| 5 · Sprint 5 | Background startup and posture comparisons, multi-signal incidents, redacted case reports and operator feedback. | With the dashboard closed, group related events into one case. Distinguish missing coverage from clean results. Replay the same observations twice and compare outcomes and reasons exactly. |
| 6 · Sprint 6 | Qualify one existing peer restriction in an isolated Windows lab. Separately design the application-specific adapter. | Use two fresh local observations and an approved local indicator. Verify denial of a new test connection, continued management and unrelated connectivity, expiry, crash recovery, pause and removal of only WinLock-owned changes. Never substitute peer-wide filtering for app-specific filtering. |
| 7 · Sprint 7 and later | Qualify app-specific protection independently. Keep emergency isolation simulation-only pending separate review. | Demonstrate two applications using the same destination with only the selected one affected. Test Windows Server 2025 and licensed Windows 11, signed upgrade, rollback and a 24-hour soak. Emergency isolation requires its own recovery and independent-console tests. |

## Definition of success

Track false positives by detector, missed labeled scenarios, time to detection, time spent with missing coverage, affected unrelated connections, operator overrides, time to verified recovery and orphaned actions. Keep refusal counts visible so an inactive detector cannot look successful.

**Proposed hard gates for each lab release** — zero unintended host changes in simulation, zero protected-target actions, zero duplicate executions, zero unresolved recovery failures and zero silent scope increases. Require every decision to link to evidence and every receipt to show its verification state. Tune thresholds using labeled benign and suspicious fixtures before considering enforcement. Report measured results separately from targets.

**[0.31.0 local results](bin/WinLock-0.31.0-validation.md)** — four network response simulations, indicator expiry checks, shared destination and infrastructure warnings, plus multi-file change detection. The options model possible impact. Live changes remain outside Protect.

**Next milestone** — qualify the candidate on Windows with two controlled programs. Add publisher verification, identity grouping, maintenance context and detector-specific coverage before moving toward live protection.
