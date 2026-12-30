# WinLock Control Center • private Windows validation

19 December 2026 · MSIX 1.32.9.0 x64 · application 0.32.9 · Store ID 9N4GML7BNWGC

## Scope

Windows Server 2025 Datacenter on AWS with an interactive Administrator session over a private Systems Manager tunnel. A separate Linux listener handled test connections on an isolated route. The WinLock agent ran as LocalService. The package was installed with Add-AppxPackage after Windows validated a temporary lab signature on a copy. The downloadable engineering package is unsigned. The lab certificate and private keys are excluded.

| Artifact | SHA-256 |
| --- | --- |
| Unsigned candidate | 94089160ddb2d7297595ffcd5694fcbb06236f096d53383e47a84c7ca9e58a53 |
| Test-signed copy | e8064765c123d90509ca431c55398196c07efb5ba74835eff8aedf74546e55a1 |

## Findings and changes

The first candidate installed, but its dashboard reported access denied. It requested full access to a packaged service. Windows also reported the service type as 0x210. The original checks expected 0x10. The revised dashboard requests query access plus only the start or stop permission needed for the chosen action. It checks the exact packaged service type, path, account and manual start mode. The pipe check verifies the server process ID against the running service.

The first service exited before creating the database. The revised storage check identifies LocalService by SID and skips the administrator-only releases folder for that identity. The original package was removed and the revised build started successfully with the retained machine data. No Windows service permissions were relaxed.

## Desktop and network checks

The lab started the installed dashboard executable from an elevated desktop session. Its first prompt described local monitoring and continuing collection after exit. Approval started the service in OBSERVE mode. The Server adaptation of Test-WinLockStore.ps1 checked package registration, service configuration, protected directories, five file hashes, database creation and policy. The test harness temporarily granted Security log read access to the service SID and enabled success auditing for process creation, termination and filtering platform connections. It placed short-lived test policies and synthetic evidence inputs in the lab. It did not test customer policy setup end to end.

| Trial | Observed result |
| --- | --- |
| Missing evidence | The original test client referenced the Academy service and exited. The controller refused to act without a matching pair. The corrected lab client allowed identity queries for the packaged service on its own process. |
| Shield | Both programs received an explicit Windows access denial for new connections to the test target. Both reconnected after Release live. |
| Scalpel | The selected program was denied while the second program could connect. Checks at 10, 20, 30 and 40 seconds confirmed continued denial. The restriction expired and both programs reconnected. |
| Arm once with evidence | The operator reviewed and confirmed a single response in Windows. The selected client was denied, the second connected and manual release succeeded. The receipt matched the authorization and the state reached Completed. |
| Shadow Defense | The observer remained active across dashboard close and reopen. It reported Would restrict while both clients remained able to connect. Stopping it left the response receipt unchanged. |
| Arm once before evidence | After confirmation the controller waited and allowed an initial connection. A later matching pair triggered one application-specific restriction without another prompt. The second client retained access. The first remained denied at 40 seconds and regained access after automatic release. |

The recovery listener remained reachable during active trials. Independent checks found no filter or sublayer left after release. These checks cover new outbound TCP connections to the controlled destination. They do not establish that existing connections are terminated, that arbitrary applications are observable or that endpoint isolation is available.

## Release limits

Windows 11, Store acquisition, billing, license changes, refunds, standard-user elevation, Start menu activation, in-place upgrades and Microsoft certification remain unverified. This engineering test used an administrator account and a test-signed copy. Store capability approval is outstanding. The Academy release is separate.

## Authorization safeguards

Selecting No in the Windows confirmation created no session or new authorization and the test connection succeeded. Canceling a separate approved authorization before an eligible pair arrived resulted in Canceled. The lab confirmed both clients could connect, no pending controller or filter remained and recovery was reachable. The rollback command required the lab recovery configuration to be present for that independent check.

## Endurance measurements

Windows recorded 121 distinct observations over 7,201.49 seconds, from 18:21:40 to 20:21:41 UTC on 19 December 2026. The same process ran throughout. The lab read the most recent observation once per minute and checked the audit and installed package at minutes 0, 30, 60, 90 and 120. All checks passed. Each sample reported Security read available, a live subscription and directory watching. The observer reported zero issues, gaps and dropped events. These counters cannot establish that Windows generated every possible event.

| Measurement | Start | End | Maximum |
| --- | ---: | ---: | ---: |
| Observation sequence | 2 | 122 | 122 |
| Age of latest sample in seconds | 15.81 | 15.83 | 18.54 |
| Working set in bytes | 24,227,840 | 31,375,360 | 33,619,968 |
| Private memory in bytes | 55,181,312 | 61,448,192 | 63,787,008 |
| Handles | 273 | 280 | 280 |
| Database in bytes | 131,072 | 7,081,984 | 7,081,984 |

Server-2025-coverage.csv contains the measurements. The check at minute 39 also verified the new explicit -Server2025 option. After the run the lab restored the service SID mode, the Security channel access list and all three audit categories, checked them against their original values and confirmed the observer was running.

## Reboot and uninstall

After a Windows restart the manual service was stopped. The lab read observation 124 from the existing database. The installed dashboard asked for consent again. Following approval the sequence advanced to 125, package checks passed and rollback verification found no residual filter. The lab stopped the service, removed the package for the test account and confirmed that the service and execution alias were gone. It also removed the temporary trust certificate. Protected machine data remained after uninstall. Plan for that retention on shared devices.

## Local verification

Go tests, Windows static checks for the standard and Store targets, manifest tests, TypeScript checks and ten simulated desktop suites passed. The archive check confirmed that the tested package and the supplied unsigned candidate had identical executable payloads. The signed copy only added AppxSignature.p7x and updated the archive content type declarations.

## Lab cleanup

CloudFormation confirmed deletion of all 19 stack resources. Both EC2 instances reached terminated status. Checks found no remaining lab network interfaces or attached lab volume IDs. The temporary signing and desktop private keys were removed.
