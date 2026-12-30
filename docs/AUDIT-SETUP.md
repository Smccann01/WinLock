# Optional Windows activity coverage

Install 0.32.2 and wait for an observation. Use elevated 64-bit PowerShell in the matching extracted release folder. On a managed device coordinate with the policy administrator. Access exposes the full Security channel to the WinLock service even though it requests selected records. Review local retention and report access first.

1. Inspect the current service SID, channel read entry, backup state and three audit categories with `./Set-WinLockAudit.ps1 -Action Status`. Check **Admin → Decisions** to see what the service actually reads.
2. For Security log access alone, run `./Set-WinLockAudit.ps1 -Action AccessOnly`. Type **AccessOnly** to confirm. This enables the WinLock service SID as needed and adds a read entry for that SID. It leaves machine audit categories unchanged.
3. For process creation, termination and filtering platform connection success auditing as well, choose `./Set-WinLockAudit.ps1 -Action Enable` instead. Type **Enable**. This can increase system-wide logging and capture sensitive activity. Neither option enables failed sign-in auditing. Restore an existing configuration before switching modes.
4. The script restarts WinLock and waits up to 100 seconds for a fresh service observation confirming both Security read access and a live subscription. Failure triggers a restoration attempt. Inspect the reported outcome and saved state if recovery fails. Check Directory, gaps and drops separately. A subscription cannot prove that every audit source produces events.

Before removal, run `./Set-WinLockAudit.ps1 -Action Restore` and type **Restore**. Check Status again. Restore uses the saved permissions, service SID mode and added success flags recorded in the restricted secrets folder. Independent channel permission changes require manual review. Preserve the backup if settings drift or restore fails. The 0.32.2 installer blocks removal while the audit backup exists. Restore before rolling back to older versions.
