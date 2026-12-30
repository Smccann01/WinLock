# Disposable Windows validation on AWS

Use a dedicated AWS test account or profile with CloudFormation, EC2, IAM, S3 and Systems Manager permissions. Running the lab incurs charges. The template creates one Windows Server 2025 x64 t3.large with a 40 GiB encrypted gp3 boot volume, standard CPU credits, a public IPv4 address for outbound connectivity and no inbound rules. The new VPC has no links to other VPCs. All commands run from the checkout root. Use the same AWS profile throughout.

Build the package with `make check package`. Keep the source and release together. The baseline installer uses the current code with version 0.0.1 to exercise version transitions. It does not test compatibility with a historical release.

```bash
export AWS_PROFILE=your-lab-profile
scripts/start-windows-lab.sh
python3 scripts/windows-lab.py status
```

Wait for Systems Manager to report Online. The stack deliberately stays in CREATE_IN_PROGRESS on the Deadline resource. Without a signal it fails after 90 minutes and triggers stack deletion. The entire create operation also has a 110-minute timeout. Always clean up explicitly and verify deletion. An interrupted upload can leave a nonempty transfer bucket that requires cleanup.

```bash
python3 scripts/windows-lab.py transfer
python3 scripts/windows-lab.py test unit install management incidents review observe
python3 scripts/windows-lab.py test reboot delivery firewall rollback remove
python3 scripts/windows-lab.py cleanup
```

The review stage checks the installed manifest, inventories and case storage, temporarily changes and restores the lab canary, then cycles the monitoring service. For strict coverage on this disposable VM run `python3 scripts/windows-lab.py test audit` after review. The audit stage first tests AccessOnly and restores it, then temporarily enables the optional audit settings, requires all four workload events and restores the original flags in a finally block. Check the reported restoration state before removal.

Transfer uploads the compiled test kit to the stack's private bucket, checks its SHA-256 on the Windows host, and deletes the object. Each command writes a local log under bin/aws-lab. Review failed stages before continuing. Systems Manager Run Command runs in session zero. For WebView2 validation, sign in through an authorized interactive Windows session before removal, close any open dashboard and run C:\WinLockLab\Test-WinLock.ps1 from elevated PowerShell. The template does not create a desktop login or open RDP. Test Windows 11 separately.

The reboot stage uses Systems Manager restart handling. Delivery uses an ephemeral loopback receiver. The firewall drill uses only loopback addresses. Neither an Exchange subscription nor production credentials are needed. Removal checks that the service and agent are gone and local evidence remains until VM termination.

If a stage fails, use the cleanup command even when the remaining stages are skipped. Verify DELETE_COMPLETE in CloudFormation and archive bin/aws-lab outside the checkout before starting another run. Never commit raw command logs or device information.

## 24-hour stability run

Use a clean bin/aws-lab directory in a disposable test account. Run `python3 scripts/start-soak.py` instead of the short lab launcher. It provisions the stack only. Build the same Windows test executables and receiver as the short lab, select the earlier installer under bin/baseline, then use the Windows lab helper to pack, check status, transfer and install. Enable the optional audit guide in the lab and require all four workload events before starting. Leave the service running and avoid any other release changes on this VM.

Run `python3 scripts/soak.py preview` for a short rehearsal. After checking the output, run `python3 scripts/soak.py start` once. The command ID is saved to bin/aws-lab/soak-job.json. Use `python3 scripts/soak.py result` to collect the active summary or the completed Systems Manager command output. Retain this directory until the final report has been collected.

The command samples the service approximately once a minute and checks event capture, desktop pipe access and evidence history every hour. It records memory, handles, CPU time, observation age and sequence progress. Intermittent warnings require review. This workload does not exercise the interactive desktop, remote enrollment or live ban sharing.

CloudFormation waits for scoped signals at hours 8 and 16. Missing a checkpoint expires the current 12-hour window. The final window deliberately gets no success signal. The stack creation deadline is 27 hours from launch, so start the test promptly. The Windows host requests termination three minutes after the command finishes. Check stack deletion and the final Systems Manager output independently. A failed test or infrastructure timeout is not a pass.

## Repeat the desktop startup check

In an interactive elevated PowerShell on a disposable test VM, run `./Test-WinLock.ps1 -LaunchCount 5` from the matching release. Each launch requests a separate WebView2 data directory under TEMP. The script sets APPDATA and WEBVIEW2_USER_DATA_FOLDER only in each child and leaves profiles for VM disposal. It records window and connected-view elapsed times, checks profile creation and runs full navigation on the final launch. Record any launch over 60 seconds as a target miss even when the diagnostic wait of 150 seconds succeeds. A fresh profile does not clear OS caches.

Run the lab reboot stage on an unpaused installation with no active simulation. It saves a lab pause, checks that the service produces a new observation after boot, verifies two startup checks preserve the pause and restores the unpaused state.

## Two-hour audited coverage run

Use [windows-coverage.ps1](../scripts/windows-coverage.ps1) with a disposable signed qualification kit. The standard 90-minute lab expires too soon. Allow a separate setup and cleanup window and configure an independent deletion deadline. The December 18 run used one VM with a 160-minute wait condition and a 170-minute stack creation timeout. Keep the transfer bucket empty after staging.

The script requires an elevated 64-bit session on the named disposable host, a fresh observation-only installation, and explicit approval to change audit settings on that host. Stage the script beside the matching private Qualify.ps1, setup, audit helper and dashboard.test.exe in C:\WinLockLab. Verify the kit hashes on the trusted workstation first. Set WINLOCK_LAB_STACK to the lab stack name matching winlock-lab-coverage- followed by 14 timestamp digits. Pass the confirmed computer name using -ConfirmLab. For Systems Manager set the execution timeout to at least 7,800 seconds. Keep the command ID for result retrieval.

The script verifies signed files, saves a configuration baseline, enables the service SID read grant and the three audit categories, and records 121 one-minute observations including minute zero. Five audit and workload checks exercise directory changes, process creation, termination and TCP activity. A single failed check disqualifies the run. Three failures end it early. The script attempts restoration in a finally block. A forceful interruption can bypass restoration. Confirm the channel permissions, service SID mode, audit settings and service status before disposal. If an audit backup remains, follow [audit restoration](AUDIT-SETUP.md).

Save coverage.csv, any coverage-errors.log and Systems Manager output before deleting the VM. A historical replay on retained logs checks collector logic separately. It cannot establish that a new agent ran continuously or that lost live directory events were recovered. Keep release approval separate from those results.
