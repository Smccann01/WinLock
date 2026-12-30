# WinLock • From simulated response to verified protection

Historical engineering plan after 0.31.0. Use the [current release plan](WINLOCK-RELEASE-PLAN.md) for milestone order, the two-hour test protocol and current qualification status.

**[0.32.0 implementation and evidence](bin/WinLock-0.32.0-validation.md)** · Signed lab candidate staged. Native gates remain open. Hold distribution and wait for separate approval before spending on a lab. No lab, deployment, billing, signing or policy change is authorized by this plan. Complete every required check for each scope before offering it. A skipped or inconclusive test stays open. No test matrix establishes universal protection.

## 1. Define what protection means

For the first supported case, a local administrator selects a controlled destination. WinLock denies **new outbound TCP connections** to that one IP for up to 60 seconds under normal operation, keeps an independent recovery route and unrelated traffic working, then proves restoration. Measure the actual interval, including any overrun. Do not promise termination of established sessions, inbound protection, blocking every address of a domain, stopping malware, or preventing credential misuse.

| Mode | Intended effect | Initial release policy |
|---|---|---|
| Observe | Record the evidence and reason for acting or refusing. | Free local default. No Windows change. |
| Shield | All programs, one exact destination IP, outbound TCP only. | First native proof because the manual controller already addresses one peer. Explicit local approval. Refuse shared peers for this pilot. |
| Scalpel | One verified executable path and one exact destination IP, outbound TCP only. | Preferred when independently qualified. Other programs using that peer must continue working. Never substitute Shield. |
| Sledgehammer | Emergency device isolation with essential recovery and management paths preserved. | Keep simulated until a separate design and safety review passes. Never automatic. |

Keep local protection free. Optional HoneyMesh data can inform a review. Neither payment, a feed match, a receiver, imported evidence nor a simulated receipt can authorize Windows changes.

## 2. Reuse and gaps

- [Protect](internal/operations/protect.go) and [scope comparison](internal/operations/scopes.go) produce rehearsals. [Simulation recovery](internal/operations/recovery.go) manages a database slot. Preserve these behaviors and clearly label them.
- [Manual controller](cmd/control/restrict_windows.go) already creates a dynamic Windows Filtering Platform (WFP) session, locks competing responses, persists a pending receipt, and checks filter and sublayer absence. [Preflight](cmd/control/preflight_windows.go) and [safety checks](cmd/control/safety.go) are the starting point. [Current drill](docs/RESPONSE.md) requires isolation.
- The existing rule matches only a remote address at an authorization layer that also handles non-TCP traffic. Add an explicit TCP constraint and verify the effective rule. See [Microsoft ALE layers](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-layers). Do not silently change the scope of the existing manual command.
- [Lease runner](internal/response/lease.go) checks recovery before, during and after use. Installation success cannot establish a denied connection. [Dynamic session cleanup](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0) depends on session end. A hung owner can outlive an in-process timer. An independent deadline check is required.
- [Windows tests](cmd/control/restrict_windows_test.go) exercise a gated loopback path. [0.31.0 evidence](bin/WinLock-0.31.0-validation.md) covers simulated scopes. Neither qualifies the complete installed workflow.

## 3. Delivery sequence

### 0.32.0 • Build the first functioning Shield candidate

- [ ] Define typed live requests in internal/operations. Bind an action ID, machine, administrator SID, exact address and family, protocol, scope, evidence IDs, policy revision, protected inventory digest, duration, recovery route and expiry. Never parse a display string. Reject unknown fields and default to disabled on migration.
- [ ] Add distinct **Preview live restriction**, **Confirm in Windows**, **Release now** and **Pause live protection** controls in Admin. Show all known affected programs, any unknown owners, expiry time and recovery status. Include a visible live countdown. Never convert a simulation ticket. Recheck when confirming. A second click, changed sample, changed scope or cancelled dialog cannot execute.
- [ ] Require two consecutive matching service observations at most two minutes apart, both valid at collection, a latest observation under two minutes old, a current local policy and fresh live ownership. Expire at the earliest applicable evidence, policy or approval deadline. Verify with current process creation time, path, file identity and digest. Treat an established socket as evidence of association only. Require an independently approved local target and outbound evidence for the pilot.
- [ ] Under one controller lock, rerun every safeguard immediately before applying. Check local addresses, routes, gateways, DNS, directory and time servers, recovery endpoint, VPN, proxies, remote administration, configured Exchange endpoints, cloud management and administrator exclusions. Canonicalize addresses including mapped IPv6. Refuse missing configuration, unknown dependencies, shared IPs, private or local targets, management overlap, stale clocks, collection failures and unresolved receipts. Recheck during the lease. A port list alone is insufficient.
- [ ] Implement a TCP-only WFP adapter shared with the controller. Record the exact representation and identifiers before mutation. Verify active conditions through a separate reader. Roll back partial installation. Keep the existing manual and new live paths mutually exclusive. Never remove another application's rules.
- [ ] Keep the observer at LocalService. Use a narrowly scoped elevated worker with fixed operations, authenticated local IPC, administrator-only policy and evidence revalidation. No arbitrary command, script, filter expression, remote control or elevation of the UI. Reject unauthorized callers and replay. Validate installed components before use.
- [ ] Build an isolated Windows test harness with two benign clients, controlled listeners, a positive access-denied assertion, a separate recovery probe and an unrelated connectivity test. Include a no-change mode for validating the harness. Keep test exceptions out of release builds.

**Exit** — the candidate contains a complete live apply, proof and release path behind a lab-only switch. The default build cannot arm it. Pass the local checklist below before requesting any cloud resources.

### 0.32.x • Recovery and native proof before expanding scope

- [ ] Persist the pending record before creating a filter. Record transitions for requested, refused, authorized, applying, installed, effect verified, release requested, removed, recovery verified and unresolved. Store the actual action outcome and the cleanup outcome separately. Failed application followed by successful cleanup remains failed.
- [ ] Start a separate restricted watchdog before applying. Track elapsed time on a monotonic clock, probe recovery every five seconds with a two-second timeout, and initiate release on first failed probe, owner loss, changed protected context, cancellation, pause or expiry. A stalled worker must lose its owned session without affecting other processes. Prove behavior under suspend and resume. Missed deadlines are failures.
- [ ] Pause prevents new live work and releases any live pilot restriction. Release remains available while paused, offline or without observation history. Simulation pause remains separate. Provide a local elevated recovery command independent of WebView2. Never require the Exchange or an intact dashboard to recover.
- [ ] On startup, restart, reboot, update or uninstall, reconcile the durable record with actual WFP state. Never reapply an interrupted action. Verify absence by exact identifiers and recovery connectivity. Preserve unresolved evidence, refuse new actions, and allow only verified recovery if identity or ownership is uncertain. Block destructive maintenance while unresolved.
- [ ] Execute the native matrix in section 5. Require a saved result for every row, including skips and initial failures. Do not broaden enforcement while an unexplained failure remains.

**Exit** — a Windows artifact proves denial and restoration on an isolated target without collateral effects. No unattended mode yet.

### 0.33.0 • Qualify Scalpel independently

- [ ] Derive the [Windows application identifier](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmgetappidfromfilename0) from a verified local path. Bind it to the same IP, protocol and expiry. Document that a path can cover multiple instances. Do not claim per-PID enforcement.
- [ ] Recheck executable replacement, path aliases, reparse points, signature and publisher changes, digest drift, process exit, PID reuse and shared service hosts. Refuse ambiguous identity. Release if identity changes while active.
- [ ] Run two distinct test executables against one peer. Only the selected program may lose new connections to that peer. It must still reach another peer. Repeat with both programs swapped, simultaneous attempts and a replaced binary. Test IPv4 and IPv6 independently.
- [ ] Repeat every recovery case. Disable only unqualified scopes or address families. No automatic widening.

**Exit** — two-application isolation and independent recovery are demonstrated on each supported platform and family.

### 0.34.0 • Automated decisions in shadow mode

- [ ] Add local policies per detector with scope ceiling, exclusions, owner, expiry, maintenance windows, protected device roles and a global off switch. Device policy can narrow a detector. A user cannot opt into live automation through a software update.
- [ ] Begin with a reviewed local program and destination pair. Require high-quality attribution and current target approval. Record the matching facts, abstentions and counterfactual impact. Correlated alerts from one sample count once. A feed alone never triggers containment.
- [ ] Expand detection separately. Group failed sign-ins using typed source and account evidence, distinguish shared VPNs and retrying services, and compare file bursts with planned maintenance. Show gaps by detector. Keep file bursts, sign-ins and publisher changes advisory until each has an independently tested response.
- [ ] Replay labeled benign and suspicious fixtures and run at least 24 hours of representative observation with the dashboard closed. Report counts, denominators, missed scenarios, false positives, unclassified cases, coverage gaps, time to decision and operator overrides. Do not infer accuracy from an empty queue.

**Exit** — zero proposed actions on protected or labeled benign cases, all required positive fixtures recognized, all uncertainty cases abstain, and every unexplained result investigated. Extend observation if the sample lacks meaningful coverage.

### 0.35.0 • Explicitly armed unattended pilot

- [ ] Allow one locally approved, time-limited policy on one designated lab endpoint and one verified app–peer pair. Start with Scalpel only after its gates pass. Separate any future automatic Shield approval. Never fall back to a broader action.
- [ ] Enforce one live lease per endpoint, a 60-second maximum, no renewal, at least ten minutes of cooldown and one automatic application per arming. Require explicit rearming. Persist limits across restarts and refuse clock anomalies.
- [ ] With the dashboard closed, prove detection, decision, action, notification, actual denial, independent health checks, expiry, restoration and durable review. Repeat with duplicate events, simultaneous administrators, interrupted storage, disconnected Exchange, service failure and reboot. Disable automation on any failed verification.

**Exit** — one bounded end-to-end intervention is independently verified and no second intervention occurs without new authorization.

### 0.36.0 and later • Release and emergency isolation

- [ ] Qualify the exact signed package on Windows Server 2025 and a licensed Windows 11 target. Test clean install, prior-version upgrade, rollback, repair, uninstall, standard-user refusal, native confirmations, five fresh desktop profiles and a 24-hour soak. Verify performance, storage limits, evidence retention, ACLs and compatibility with existing security policy.
- [ ] Publish only proven modes with a platform matrix, manuals, recovery drill, screenshots, test results, hashes and known limitations. Keep unverified modes disabled. Stage deployment with a local opt-out and rollback package. Signing and Academy publication remain separate decisions.
- [ ] Treat Sledgehammer as a separate manual emergency project. Require local elevation, typed machine confirmation, a proven independent console, explicit essential-service exceptions, a tested short expiry and two independent recovery paths. Test remote-only refusal, VPN and route changes, identity, DNS and management survival. Remain simulation-only if any dependency is unknown. Never enable unattended host isolation.

## 4. Before spending money on AWS

All items are required for the first live test. These are proposed gates, not completed work.

- [ ] Inspect the release call graph from live approval to the real WFP adapter and independent cleanup. Demonstrate that simulations, replay, import, browser data and standard users cannot invoke it.
- [ ] Pass Go tests, race checks, Windows production vet and cross-compilation, desktop fixtures, package verification and failure injection for every state transition. Include concurrency across manual and automated paths. Confirm the release defaults to Observe.
- [ ] Prepare exact package hashes, a signed-off network diagram, disposable target, separate recovery endpoint, unrelated service, management path, working independent console, cost ceiling, resource expiry and cleanup inventory. Reuse approved infrastructure where possible. Do not assume one VM or an SSM tunnel supplies independent recovery.
- [ ] Obtain fresh authorization for the exact paid resources and duration. Start with the isolated native loopback test. Continue to a controlled, non-public routed target only after loopback passes. No public or production test targets. If the architecture cannot preserve recovery, stop.

## 5. Native acceptance matrix

Use benign listeners controlled by the test operator. Record UTC times, executable hashes, action IDs, socket results, filter identity and recovery status. Test each supported IP family separately. For the first pilot require three consecutive passes per normal path and one pass per injected fault, with no unresolved failures. Retain failures when rerunning.

| Test | Required result |
|---|---|
| Control run | Both clients can open fresh target connections. Unrelated and recovery services work. A stopped listener produces an inconclusive result, never a pass. |
| Apply | Read back exact filters. A new target connection returns an explicit Windows access denial. A timeout, remote refusal, missing listener or filter presence alone fails the proof. |
| Scope | Unrelated destinations, management, the independent recovery route and unrelated rules survive. Verify TCP-only behavior with an unaffected controlled UDP path. Report established sessions separately. |
| Competing requests | Reject reused tickets, stale evidence, scope swaps, changed routes, overlapping exclusions, unauthorized callers and parallel requests. No second filter or wider scope. |
| Early release | Cancel, close the approving dashboard during manual operation, pause and invoke independent recovery separately. Each leaves no owned filter or sublayer and restores new connections. |
| Expiry | Measure installation to removal using an independent observer. Require removal by the 60-second deadline under the tested operating conditions. Log uncertainty and fail overruns. |
| Fault injection | Interrupt before and after creation, before and after journaling, during verification and during cleanup. Include disk full, lost recovery listener, worker crash, watchdog failure and suspended worker. Require safe refusal or removal with unresolved status until verified. |
| Reboot and restart | No replay. Pause and cooldown persist. Verify absence and target access after boot before allowing another action. |
| Cleanup | Verify no remaining WinLock test rules or pending live receipts. Restore prior policy. Delete disposable resources and verify instances, storage, sessions, keys and other billable dependencies. |

**Decision rule.** A verified denial with failed recovery is a failed test. A clean rollback without proof of denial is also a failed test. For real third-party destinations never initiate traffic solely to prove a block. Use local evidence and report the effect as unverified when independent proof is unavailable.

## 6. Handoff after each phase

Save a versioned report with the build hash, environment, source revision, exact scope, approvals, expected and actual results, before/during/after evidence, elapsed times, open failures, rollback status and cleanup evidence. Keep identifying details private. State which claims the evidence supports. The next gate is the signed Windows lab. See the [private validation kit](bin/native-0.32.0/README.md).
