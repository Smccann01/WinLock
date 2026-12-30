# Routed response qualification

Use only a disposable Windows Server 2025 lab with audit access enabled. The Windows service starts with no permission to change firewall policy. An administrator authorizes the separate controller.

## Boundaries of the fixture

The [lab template](../scripts/windows-routed-lab.yaml) creates a Windows VM and a Linux listener on a private subnet. A host route delivers the documentation address 203.0.113.42 to that VM. The Linux listener has no public IP. The Windows host has no inbound rules. It reaches management through HTTPS and the two lab sockets through explicit outbound rules. The target is 203.0.113.42 port 9443. A separate TCP process provides a recovery check at 10.214.0.74 port 9444. They share a machine. They cannot prove recovery during host failure. Never use this topology to qualify endpoint isolation.

The [training client](../cmd/routedfixture/main_windows.go) is a Windows-only lab tool. It holds an idle connection and permits the WinLock service SID to query limited information about its own process. This addresses an ownership check that failed with a default client. WinLock still requires two matching observations, a valid process start, a verified executable digest and a current connection. A process WinLock cannot inspect remains ineligible. No system-wide process permission is changed.

## Check the result

Use a matching, verified private kit, with the same training image at two different paths. The [proof script](../scripts/windows-routed-proof.ps1) pins the fixture digest. A changed fixture requires a fresh build and review of that digest. Supply only the local, short-lived test configuration described in [Live Defense](RESPONSE.md#live-defense-pilot). Keep both test executables outside the application package.

- Require successful control connections before enforcement. During Shield, both applications must receive an explicit Windows access denial when opening new TCP connections. During Scalpel, the selected executable must receive the denial and the other must connect.
- Check recovery throughout. On release, require successful controller exit, a verified receipt matching the active ID, and successful new connections from both paths. Verify rollback separately before removing the test configuration.
- Record shadow abstention and eligibility. With authorization for one response, test waiting before eligible observations exist and confirm that a second controller cannot immediately rearm. An arm has a ten-minute window. The cooldown is at least 21 minutes. Never clear a reservation to speed up a test.
- A held connection may disappear before the deadline. This can release the rule early. An idle connection with TCP keepalives disabled allows a separate expiry test. The full-duration proof checks continued denial through 40 seconds. It does not guarantee a minimum duration under other conditions.

## Investigating service interruption

Version 0.32.2 waits up to five seconds for a competing SQLite lock on the observation database. A longer lock can still interrupt operation. Check the Windows service state, latest sample age and sequence, and the local data/last-service-failure.txt file if present. The file records the latest fatal error time, stage and SQLite code when available. It may be absent if the service cannot write it or exits unexpectedly. Preserve the database and receipts. Recheck rollback before resuming live response. Record a failed endurance run separately from any later recovery test.
