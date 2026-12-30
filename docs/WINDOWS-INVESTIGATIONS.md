# Investigate on Windows · 0.32.2 pilot

For automatic file findings, start in [Admin → Incidents](CONTROL-CENTER.md#investigate-an-overnight-change). Import once to preserve evidence in Cases.

Install the candidate in a disposable Windows x64 environment. Open the installed dashboard as administrator. Choose **Investigate**, select a mission and press **Run review**. Read warnings before interpreting changes. These reviews collect local evidence. They do not stop services, remove tasks, block addresses or send results to HoneyMesh.

## Choose a mission

| Mission | What it examines | Follow-up |
|---|---|---|
| Full review | All enabled sources | Review coverage, preserve an incident or approve known-good inventory |
| Exposure | WinLock policy, canary and Windows hosts file hashes, TCP listening addresses and ports | Check the displayed PID on the main Network and Processes tabs |
| Persistence | Visible Windows services, task definition files, machine and operator Run and RunOnce keys | Check changes against approved installations and maintenance |
| Access | Up to 150 recent matching Security events in the past 24 hours | Filter remote interactive logons and session changes, then check the source and account |

The Windows service continues its ordinary observations independently. **Monitoring** controls the additional dashboard scans. Manual is the default. Select 5, 15 or 60 minutes to run periodic full reviews while the elevated dashboard is open with Investigations closed. The Investigate button counts changes and alerts from the latest scan. Scheduled results replace the previous review in memory. Create a case before closing to retain evidence. Reopening the application resets the review timer.

## Establish a baseline

1. On a known-good machine run Full review. Search each source and check expected listening addresses, file hashes, startup modes and registrations.
2. Enter a reason without credentials and select **Approve baseline** within five minutes. Check the source list in the Windows prompt. Declining leaves previous baselines in place.
3. Run another review to see additions, removals and changes. A partial source keeps its previous baseline and produces a warning. Sign-in records are never used as a known-good baseline. Avoid approving a suspicious review just to clear warnings.

The baseline compares file contents, TCP binding addresses and ports, service startup mode and registered image string hashes, task definition hashes and startup value hashes. PIDs and service running states are contextual. A change of process behind an unchanged port alone will not raise a change. The service image hash covers the configured string, not executable contents. Registry checks use the native view and current administrator profile. Use the same operator for comparisons. Task checks cover readable files under System32/Tasks. Results are limited to visible sources and cannot prove that a system is clean.

## Sign-ins and cases

Enable or omit sign-ins and startup checks under **Monitoring**. The failure alert defaults to five failures among returned records. The events cover successes (4624), failures (4625), lockouts (4740) and session reconnections and disconnections (4778 and 4779). Remote interactive logon type 10 and session records are leads for RDP investigation. Some remote authentication attempts use other logon types. Busy or unaudited machines can have incomplete coverage. Windows audit settings remain unchanged.

Use **Create case** with a title and note to preserve the current review. **Cases** supports notes, closing, reopening and **Verify evidence**. Verification checks the saved capture against its stored SHA-256 before display. The digest detects inconsistency within local storage. Anyone with sufficient administrator access could replace both. The case journal records the Windows SID and UTC time.

Treat the SQLite database under Program Files/WinLock/releases/investigations.db and any sidecar files as sensitive. They can include usernames, IP addresses and operator notes. They remain local and may remain after uninstall. The application has no automatic case expiry. Follow your retention policy.

## Recovery

Choose **Recovery** for monitoring outages, unexpected startup changes, suspicious sign-ins or network recovery. These checklists guide a human operator. Checkmarks last only in the open dialog. Use **Prepare follow-up review** to select a mission, then run it. Save the outcome in your case. Use [Admin](ADMIN.md) for approved service changes or rollback checks.

## Native test plan

On an isolated Windows test desktop run Test-WinLock.ps1 and confirm that both Admin and Investigate open. Compare service and task samples with Windows tools. Inspect known sign-in records. Approve a test baseline and check a reversible canary file edit, then restore the original and rescan. Verify a case after relaunch, exercise the interval timer and check that a partial source preserves its baseline. Do not use the fixture screenshots as proof of Windows execution.
