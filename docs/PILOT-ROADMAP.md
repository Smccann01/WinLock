# WinLock + HoneyMesh | From replay to a live pilot

[Phase 20 installation and release guide](RELEASE.md) covers versioned deployment, rollback, inventories, signing preparation and remaining qualification gates.


[Phase 19 response safeguards and qualification](RESPONSE.md) includes an Ubuntu simulation, Windows loopback workflow and isolated VM reboot drill. Native validation remains pending.


[Phase 16–18 pilot implementation and verification](INVESTIGATIONS.md) covers event collection, local case management and a two-client Exchange test. Native Windows and hosted staging qualification remain open.


**Decision for the next build** — Prove one live observation from a Windows VM reaches the Ubuntu console, survives a disconnect and links to one real HoneyMesh event. Keep the service in OBSERVE. A successful demo alone does not qualify enforcement.

[Phase 21 measurement and review](PILOT.md) provides an Ubuntu rehearsal and a private seven-day report. The live run and scope approval remain open.

## Starting point

The [Windows agent](../cmd/agent/main_windows.go) samples every minute. The [Ubuntu console](../cmd/dashboard/main_linux.go) rereads local JSON reports and can poll one HoneyMesh dashboard. The [Exchange reader](../internal/exchange/client.go) pulls signed indicators. These are three independent paths. A successful Exchange pull says nothing about receipt of Windows evidence. The replay's 25-second example is synthetic.

The checkout has no commit or Git remote at planning time. The [Windows workflow](../.github/workflows/windows.yml) exists, with no native run verified here. The binaries are unsigned. The Linux development workstation can host the receiver and run protocol, browser and fault-injection tests. Use a separate disposable Windows environment for native qualification.

## Proposed deployment

- **Ubuntu** runs a private, opt-in telemetry receiver with its own SQLite store. The browser console stays on loopback and reads the store through the local Go process. Only the collector accepts remote telemetry on an explicitly configured private interface. The receiver has no command endpoint.
- **Windows** keeps local collection running independently. An opt-in sender queues selected evidence on disk and initiates outbound mutual TLS connections. A failed upload must never stall collection. Endpoints need no new inbound listener.
- **HoneyMesh** supplies Linux observations. Begin with a dedicated test dashboard. Replace ongoing use of an administrator token with a scoped event reader before expanding the pilot. Validate compatibility with the existing HoneyMesh 2.0 controller candidate. Its status.read scope is not an event stream. Keep the private controller optional.
- **Exchange** remains a separate source of approved intelligence. No uploads of raw endpoint evidence to Exchange. Enrollment, review-only publishing and any eventual response authority require separate permissions.
- **Provenance** stays visible throughout. Show simulated, imported, authenticated live, delayed and stale data distinctly. A hostname is a display label. A verified enrollment identifies a device.

## Delivery sequence

The thresholds below are proposed pilot acceptance criteria. Record results against the exact build before marking any phase passed.

| Phase | Deliverable | Pass condition |
|---|---|---|
| 12 · Native baseline | Capture a reproducible source revision, build on Ubuntu and Windows, retain executable hashes and native test results. Use a disposable Windows VM for the interactive desktop. | Install, collect two successive samples, restart, reboot and uninstall. Verify local history, WebView2, standard-user denial and visible partial coverage when Security log access is missing. |
| 13 · Device identity | Add a one-use enrollment flow, device-generated key, private collector trust, a telemetry-only certificate and a revocation record. Keep Exchange and collector credentials separate. | Reject reused enrollment codes, wrong device IDs, expired or revoked certificates and untrusted servers. Rotate credentials without losing device history. Verify again after restart. |
| 14 · Continuous delivery | Add the Windows outbox, Ubuntu ingestion service, heartbeat and live console source. Keep manual imports available. | One VM delivers 100 unique records exactly once in the receiver store despite retries. A 30-minute outage and restarts lose no queued records within the storage budget. Show offline after three missed heartbeats. |
| 15 · First live investigation | Join a real HoneyMesh observation to the Windows peer, process and collection times. Expose source freshness and clock uncertainty. | Pass the end-to-end drill below with no file transfers. Show both source records and a link back to the process. Reject a different IP and a match outside the five-minute window. |
| 16 · Better coverage | Add event-driven process and TCP telemetry, log bookmarks, directory change capture, overflow counters and periodic reconciliation. | Compare against a known benign workload with short-lived processes and connections. Account for every expected event as captured or missed. Report measured loss, delay and resource use. Surface forced collector gaps. |
| 17 · Investigation workflow | Persist incidents, notes, assignments, evidence references, operator actions and dispositions. Match by device and process start time as well as PID. | Two analysts can review one incident after restart, distinguish PID reuse and shared IPs, export a redacted case and verify its evidence manifest. Test role boundaries and retention. |
| 18 · Exchange qualification | Run a disposable self-hosted Exchange with dedicated identities, protected secret storage, review-only receipt, expiration and retraction handling. Test optional outbound proposals separately. | A signed approved signal appears, expires or retracts, and stays absent after restart. A kill switch or invalid snapshot prevents use. No raw evidence leaves the private fleet. No automatic bans. |
| 19 · Response safety | Exercise the existing local, administrator-approved WFP restriction against an isolated test destination. Add protected management destinations and independent recovery checks. | Observe connectivity before, during and after the rule. Prove rollback on timeout, cancellation, process exit and reboot. Preserve unrelated rules and access to recovery services. Any failure blocks further response rollout. |
| 20 · Release engineering | Produce signed Windows installer and Ubuntu packages with versioned migrations, upgrade, rollback, software inventory and release hashes. | Clean install, upgrade, interrupted upgrade and rollback preserve identity and evidence. Tampered packages fail verification. Removal leaves no service, active filter or unexpected listener. |
| 21 · Limited pilot | Start with one noncritical Windows endpoint and one Linux node. Expand to five Windows endpoints only after review. Observe for seven consecutive days. | Publish measured latency, missing events, false positives, CPU, memory, disk use, outages and recovery results. Obtain explicit operator sign-off on scope before expansion. |

**Sequencing** — Start phases 12 and 13 together. Phase 14 can use a Go sender fixture on Ubuntu while Windows is being qualified. Phase 15 requires both real systems. Phase 18 can proceed independently once identities are separated. Release work can begin early. An OBSERVE-only release can omit the enforcement executable if phase 19 is incomplete. Defer autonomous containment, host isolation and custom kernel drivers until a measured need and a separate recovery plan exist.

## First implementation backlog

| Order | Change | Evidence of completion |
|---|---|---|
| 1 | Record the source revision and release manifest. Extend the Windows smoke test to compare sample times and sequences across restart. | A CI result links the tested revision, executable hashes and sanitized diagnostics. No production credentials in CI. |
| 2 | Define a versioned event envelope and fixtures in internal/telemetry. Include a schema version, device ID, durable sequence, event ID, observed time, source, category and typed data. Record receipt time at the receiver. | Round-trip tests for supported versions and rejection tests for unknown versions, malformed fields, identity mismatch and oversized batches. |
| 3 | Build a collector under cmd/receiver and a disposable Ubuntu sender fixture. Require verified device identity before accepting evidence. | Two independent test identities cannot submit for one another. A revoked node cannot reconnect. No listener opens by default. |
| 4 | Add an outbox to the [SQLite write path](../internal/evidence/store.go). Commit the sample and queued envelope together. Acknowledge after receiver commit only. | Drop an acknowledgment after commit, retry, then restart both processes. Confirm one stored event per ID. Conflicting content for an existing ID raises an error. |
| 5 | Add live queries to the Ubuntu console and [correlation view](../ui/mesh.tsx). Preserve selection by device ID. Show last observation, last receipt, backlog and gaps. | Browser tests distinguish an old event received now from new activity. Replay and imported files never update live device status. |
| 6 | Run the live drill and record findings. | Store a sanitized evidence bundle with the build manifest, timestamps, event IDs, counts, screenshots and pass/fail decisions. |

### Proposed first-pilot defaults

- Heartbeat every 30 seconds. Mark stale after 90 seconds without receipt. Keep sample freshness separate from connection health.
- Limit batches to 100 records and 256 KiB. Cap the independent outbox at 128 MiB or 24 hours, whichever is reached first. Raise a visible warning at 80% usage. If records are evicted, persist explicit missing sequence ranges. Continue local collection.
- Send health, minimal finding metadata and the peer address, PID, image basename and time needed for the pilot. Exclude command lines, usernames, raw logs, file contents, packet payloads and secrets. Enable peer metadata only for the designated lab hosts. Retain receiver data for seven days initially.
- Target 95% of connected samples visible within 30 seconds of collection. Measure Windows sampling delay separately. A one-minute snapshot can miss a short-lived connection entirely.

## First live drill

1. Use one disposable Windows VM, the Ubuntu receiver and a HoneyMesh test node on an isolated private network. Keep independent access to the VM. Disable enforcement and external publishing.
2. Enroll Windows and confirm the console shows its authenticated device ID. Confirm an imported report with the same host label cannot alter its live status.
3. From a controlled lab host, create one harmless HoneyMesh test observation. Have a known Windows application maintain a benign connection to a test service on that same lab IP through a sample boundary. Verify both recorded addresses before evaluating the match.
4. Open the match on Ubuntu. Compare the two original event times, receiver time, process identity and source references. Repeat with a different address and outside the time window. A shared IP is a lead, never sufficient evidence for blocking.
5. Disconnect the receiver for 30 minutes. Verify Windows continues collecting and shows queue growth. Restart both sides, restore the link, reconcile counts and confirm that delayed events retain their original timestamps.
6. Revoke the device and verify ingestion stops while local monitoring continues. Stop the receiver and remove the lab enrollment. Record any residual data and the cleanup result.

**Stop conditions** — Pause expansion for unexplained evidence loss, cross-device attribution, credential exposure, unintended remote access, an unapproved action or any failed rollback. Keep local observation available, disable forwarding, preserve sanitized diagnostics and repeat the failed drill after repair.
