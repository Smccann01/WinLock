# Phase 21 · One-device pilot

**Status — rehearsal only.** A synthetic run can validate delivery and regression checks. A live pilot requires a noncritical Windows VM, one dedicated HoneyMesh test node, a private Ubuntu receiver and seven consecutive days of evidence. The pilot never authorizes expansion, publishes a ban or changes billing.

## Rehearse on Ubuntu

Use Python 3.11 or newer. From the extracted archive run the following in a private working directory. In the source checkout use ./bin/winlock-pilot. With the Debian package use winlock-pilot.

```sh
./winlock-pilot demo --outage-seconds 95 --out rehearsal
(cd rehearsal && sha256sum -c SHA256SUMS)
```

Open **rehearsal/report.html** in a browser. Each run requires a new output directory. The demo starts the compiled receiver on loopback, enrolls a synthetic identity, delivers ten records, stops the receiver, queues ninety records and restarts both programs. A disposable copy replays the backlog to exercise deduplication. The demo checks revocation afterward. The report reflects the fleet just before revocation. Temporary certificates and databases are discarded on normal exit.

The timer accepts 1–1800 seconds. The default one-second smoke test does not cross the 90-second heartbeat threshold. A 95-second pause should show one recovered silence. A longer pause is a queue test with the same 90 records. It does not simulate the Windows sampling rate. Latency includes local sample persistence and receiver arrival, excluding console refresh. Ubuntu CPU and peak RSS describe test child processes only. Temporary storage includes the retry copy. The 100 hard-coded lab alerts exercise transport. A separate set of twelve labeled examples runs through the actual rule engine. Do not use those examples to estimate production detection rates.

## Prepare a live run

1. Complete [native validation](RELEASE.md) on the exact release and confirm recovery access. Keep OBSERVE mode, enforcement and external publishing off. Keep signed build qualification and billing tests separate. Record the date, responsible operator, Windows version, hashes and authorized scope privately.
2. Use [the private receiver guide](TELEMETRY.md) for one Windows identity on a fresh lab receiver. Upgrade the receiver first. Enable peer metadata on that invitation only for the correlation drill. Run the console with both the fleet and case database, your own HoneyMesh test dashboard origin and HM_ADMIN_TOKEN as described in that guide. Keep the token out of command arguments and reports. With HM_ADMIN_TOKEN exported temporarily in the operator shell, a console command is `./winlock-console -fleet winlock-state/fleet.db -cases investigations.db -analyst Pat -honey https://honey.example.org`. Replace the example origin and operator name.
3. Opt in to resource collection on the enrolled Windows VM. From an elevated PowerShell window run the following. This records the agent SHA-256, process CPU time over the sample interval, working set, evidence database and sidecar sizes, and activity gap and drop counts. These fields travel in the private telemetry summary. No system-wide inventory or raw event content is added.

```powershell
$marker = "$env:ProgramFiles\WinLock\secrets\pilot.enabled"
"metrics-v1" | Set-Content -Encoding ascii $marker
Restart-Service WinLock
```

4. Confirm two successive summaries, a current heartbeat and a zero pending count. Complete the harmless live drill in [the roadmap](PILOT-ROADMAP.md), including the planned 30-minute outage, before starting the uninterrupted observation window. Use a separate enrollment for destructive lifecycle checks such as revocation. Keep clocks synchronized.
5. During the seven-day window save at least one authenticated match from the controlled Linux node as a case. Separately open a **summary** case for each alert sample and use Benign or Confirmed only after investigation. The case tool supports 100 cases and offers only the latest device summary for capture. Missing reviews stay unresolved. High volume or missed reviews should trigger a workflow review before expansion.
6. Run the following command daily and again after seven full days. Use the enrolled ID and actual paths. Retain each private report independently because receiver retention is rolling. A report is a snapshot. It does not run a background service.

```sh
./winlock-pilot report --fleet winlock-state/fleet.db --device DEVICE_ID \
  --cases investigations.db --out review-day-07
(cd review-day-07 && sha256sum -c SHA256SUMS)
```

7. Stop collection by removing only the opt-in marker and restarting the Windows service. Follow the telemetry guide for revocation and removal of private credentials. Previously collected metrics follow the existing evidence, queue and case retention rules.

## Read the report

- **Hold** lists missing evidence or conditions needing review. **Ready for operator review** is the most permissive result. No automated approval exists. Review all 168 hourly bins, first and last sample freshness, observation gaps over two minutes, heartbeat gaps of at least 90 seconds, partial coverage, loss and queue pressure. Previously reported evictions remain visible even outside the current window.
- The 95% within 30 seconds check conservatively includes delayed uploads. The report measures receiver arrival, not dashboard display. Measure actual display separately. Negative latency is flagged for clock review. Internal sequence gaps cannot prove how many events Windows never observed. Missing legacy timestamps are unmeasured. Upgrade both ends before starting.
- CPU is percentage of one logical core over measured intervals. Working set and database high-water values are sampled maxima. Compare the single reported agent digest to the matching release inventory. The endpoint supplies these measurements. They do not provide remote attestation.
- The benign percentage counts benign alert samples divided by reviewed alert samples. It is unavailable with no reviewed outcomes. Confirmed and benign counts come from saved summary cases. A saved match proves only that the console recorded a correlation. Verify the expected test node and process manually.
- Report files omit device IDs, names, peer addresses, notes and tokens. Keep the timestamps and build fingerprints private. Checksums detect changes when compared against an independently retained copy.
- Record the operator, build hash, actual observation period, test-node identity, remaining risks, verified rollback evidence and explicit decision before any expansion. Stop on unexplained loss, credential exposure, broken recovery or misattribution. Five-device testing and public launch require separate decisions.
