# Telemetry pilot · phases 12–15

[Activity, cases and Exchange qualification](INVESTIGATIONS.md)

## Run a temporary Ubuntu pilot

From the source checkout after `make package`, run `./bin/winlock-fixture -demo`. From the extracted Ubuntu archive run `./winlock-fixture -demo`. Open the private loopback URL printed in the terminal and expand **Ubuntu lab**. A synthetic sender enrolls with a temporary receiver and delivers a new sample every 15 seconds. Ctrl+C stops both processes and removes the temporary demo state on orderly shutdown. No administrator rights, Windows host or HoneyMesh connection is needed.

The fixture exercises the real Go transport and SQLite storage with invented event data. It never inventories the workstation. The older WinLock-Lab.html replay remains available separately.

## One Windows VM and one Ubuntu receiver

Use a disposable private lab. Authentication is independent of HoneyMesh and Exchange. This pilot has no remote command route. The Windows service collects locally without enrollment.

1. Extract the Ubuntu archive into a private directory. Replace the example IP with the Ubuntu host's private address. Use a fresh state path. Limit the chosen port to the designated lab endpoint. The receiver listens only when started with -serve.

```sh
umask 077
./winlock-receiver -init 192.168.56.1:9443
./winlock-receiver -serve
```

2. From another terminal in the same directory, issue an invitation and start the local console. Save the printed device ID. Keep the console URL private.

```sh
./winlock-receiver -label LAB-WIN-01 -invite lab.invite
./winlock-console -fleet winlock-state/fleet.db
```

3. Transfer the invitation over a trusted private channel. It contains the pinned CA, origin and a ten-minute single-use enrollment code. Verify its source before use. Never place it in a report directory. If peer metadata is essential, add `-peers` when creating the invitation. The default transmits rule IDs, severity, collection health, observation time, sequence and device ID. The optional fields include remote TCP IP and port, PID, process start time when available and image basename. No usernames, command lines, packets, hostnames or raw log messages are selected by the sender.
4. Install the unsigned Windows build on the VM following the [installation instructions](../README.md). Run these commands in an elevated Command Prompt, substituting the transferred invitation path.

```bat
cd /d "%ProgramFiles%\WinLock"
control.exe enroll C:\Lab\lab.invite
sc.exe stop WinLock
```

Wait for STOPPED, then run `sc.exe start WinLock`. The service reads its identity at startup. The enrollment tool creates an Ed25519 private key locally and obtains a client certificate. Remove spent invitation files. Confirm two increasing samples in the Ubuntu console. The **Receiver activity** panel reads the receiver database separately from manual JSON reports. The imported report table remains separate.

### Investigate a live peer match

For a device enrolled with `-peers`, run this console command from the extracted Ubuntu directory, replacing the example HoneyMesh dashboard origin. Use the private dashboard token, never a billing key.

```bash
read -rsp "HoneyMesh dashboard token: " HM_ADMIN_TOKEN
echo
HM_ADMIN_TOKEN="$HM_ADMIN_TOKEN" ./winlock-console -fleet winlock-state/fleet.db -honey https://honey.example.org
unset HM_ADMIN_TOKEN
```

The console compares up to 500 eligible summaries received in the last 30 minutes with up to 500 HoneyMesh events. It excludes fixtures and revoked devices. It matches the same remote IP within five minutes of the original observation, even for delayed delivery. Expand a match to compare observation and receipt times, device ID, PID, process and Linux event. Up to 100 matches are shown. Treat exported metadata as private. Shared IPs and clock skew can produce misleading matches. Verify both sources before acting. This view cannot publish bans and requires no Exchange subscription. The live Windows and HoneyMesh drill in the roadmap remains a release check.

5. Stop only the receiver for a planned outage. Check that local collection advances and the Windows dashboard reports a backlog. After three missed 30-second heartbeats the console marks the device offline on its next refresh. Restart the receiver with the same state directory. Check sequence continuity, receipt delay and zero remaining backlog. For qualification, run a measured 30-minute outage, restart both processes, and record before/after counts. The automated test uses backdated observations and a shorter physical outage.

## Identity and storage lifecycle

- Keep winlock-state private. The Ubuntu console reads fleet.db in read-only mode. It does not need authority.json. For the pilot run the programs as the same unprivileged operator. The receiver's online CA and server keys are plaintext in its restricted directory. The Windows key resides in the installed secrets directory under inherited ACLs. Check permissions. Never upload private state or enrollment files as diagnostics.
- The CA lasts three years, the server certificate one year and device certificates 30 days. Before client expiry run `./winlock-receiver -rotate DEVICE_ID -invite renewal.invite`. Transfer the new invitation and run `control.exe rotate C:\Lab\renewal.invite`, then restart WinLock. Rotation keeps device ID, forwarding settings and sequence history. Issuance invalidates the old serial immediately. If the reply is lost, issue a fresh rotation invitation using the existing local identity. Loss of the identity or queue database requires retiring the device and enrolling afresh. Server and CA renewal are manual pilot rebuilds.
- Run `./winlock-receiver -revoke DEVICE_ID` to permanently reject the current device and any unused rotation code. This does not delete historical observations or stop local collection. To disable forwarding, stop WinLock, remove the device identity from the secrets directory to protected offline storage and restart. Retained local queue data is sensitive.
- Each sample and its forwarding summary commit together. If enqueue fails, a second local-only save records an issue. A sender worker retries independently. Delivery is at least once with receiver deduplication per device and sequence. A different payload for a known sequence is rejected. Receipt follows database commit. The independent outbox evicts oldest pending records at 24 hours or 128 MiB of payload, records evicted ranges locally and reports the latest gap. The 80% warning reflects payload bytes. Database files and indexes can consume more space.
- Batches carry at most 100 summaries and 256 KiB. Each summary caps findings at 64 and peers at 96. Excess records within a sample set a truncation flag. The console shows up to 100 enrolled devices with the most recent summary, heartbeat, receipt and observation times. A queue count is the last reported count. Offline endpoints cannot update it. Seven-day receiver retention is applied on accepted batches, with older samples excluded from the overview. Device registrations persist.
- Keep clocks synchronized. Samples more than five minutes ahead or seven days old are rejected. During a receiver outage the service keeps collecting. This pilot lacks automated CA recovery, hardware-backed keys, rate controls for a public service and production installer signing. Do not expose it publicly.

The receiver stores first-arrival milliseconds per sequence and one heartbeat timestamp per active second. Both use the same rolling seven-day cleanup on accepted batches. Optional [pilot metrics](PILOT.md) add agent resource use and build identity only on opted-in Windows installations.

## Validation record

Use `make check package` on Ubuntu. The build records a source file manifest, its digest in REVISION and artifact checksums in bin/SHA256SUMS. These identify a build without requiring a Git commit. They do not authenticate a publisher. The [Windows workflow](../.github/workflows/windows.yml) records its Git revision and binary hashes separately, then checks sample progression, restart, enrollment, loopback delivery and service removal. Its validation artifact excludes credentials and raw observations.

Before advancing to a live pilot record the native workflow result, clean reboot, non-admin pipe and database denial, WebView2 behavior, reduced audit permissions and real outage duration. Cross-compilation and fixture results cannot establish these Windows outcomes. See the [full roadmap](PILOT-ROADMAP.md).
