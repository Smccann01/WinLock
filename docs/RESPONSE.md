# Phase 19 · Response and rollback

WinLock remains in OBSERVE mode. Only the local elevated Windows controller can request a restriction. The [Admin panel](ADMIN.md) can invoke the controller with local approval. Exchange and the receiver have no response authority. The free app runs without response configuration.

## Run the Ubuntu drill

From the checkout use `./bin/winlock-fixture -response-demo`. From the extracted Ubuntu archive use `./winlock-fixture -response-demo`. No privileges are needed. It runs the same response lifecycle with a simulated rule and real TCP checks against a temporary loopback listener. Timeout and cancellation should report verified rollback. The last scenario deliberately stops the listener. Expect a failed recovery check, confirmation that the simulated rule was removed and exit code zero. This drill does not exercise Windows filtering.

## Configure an isolated Windows VM

For a manual live policy in 0.32.9, use [Admin → Policy editor](POLICY-EDITOR.md). The separate files below describe the legacy lab procedure. Do not overwrite desktop-managed settings. A desktop save disables one-shot permission and takes precedence over a separate live.json.

Use a disposable VM with a snapshot, an independent hypervisor console and a separate controlled recovery service. Work from the installed WinLock directory in an elevated Command Prompt. Keep production systems outside this drill. Do not use a remote shell as your only recovery route.

Create **secrets\response.json** under the installed directory. Use the existing restricted directory ACL. Replace the example addresses with your lab configuration.

```json
{
  "protected": ["192.0.2.0/24", "198.51.100.9/32", "2001:db8:10::/48"],
  "recovery": "192.0.2.10:9443"
}
```

- List every management, VPN, remote support, shared proxy, identity and recovery network. Use canonical CIDRs, including /32 or /128 for single hosts. Between 1 and 128 entries are required. Use an IP and TCP port on a different host for recovery. IPv6 requires brackets. Choose a service you control that tolerates repeated TCP opens and closes.
- The command excludes the recovery IP, protected ranges, local adapter addresses, DNS servers, gateways and current resolutions of configured Exchange origins. It checks the last sample and a fresh TCP inventory for management ports on either side of the target connection. These checks cannot identify every custom or tunneled management service. Addresses and routes can change.
- The target must be a single non-private unicast IP present in the last two minutes of inventory and still have an ESTABLISHED TCP connection. The Windows netstat parser expects the English state name. Private and loopback targets are refused by the controller. For the isolated drill use an address from a documentation network assigned to a second lab host with no internet route. Keep this host separate from recovery.

## Verify one restriction

1. Establish a benign test connection to an isolated target such as 203.0.113.42 on a non-management test port. Keep it open across an agent sample. Confirm you can open **new** connections to the target, to the recovery service and to an unrelated lab service.
2. Run `control.exe restrict 203.0.113.42` to preview. No rule is created. Check all protected paths first. An absent or malformed configuration disables the command.
3. Run `control.exe restrict 203.0.113.42 --approve` only in the VM. Approval repeats preflight and tests the recovery endpoint. It attempts to block new outbound connections across applications to that IP. Existing connections can remain open. Test a new connection independently and confirm recovery and unrelated traffic still work.
4. After 60 seconds, or Ctrl+C, verify all three paths again. Run `control.exe verify-rollback` to independently check the recorded filter and sublayer GUID and probe the original recovery endpoint. TCP reachability alone cannot establish authenticated management access. Test that separately.
5. Repeat with early cancellation, a deliberate loss of the lab recovery listener, forced controller exit and a VM reboot during the active interval. Restore the listener before verification. Check the exit code, response.jsonl, the receipt in secrets\last-response.json and unrelated rule behavior. Keep receipts private. Forced exit or reboot can omit the final audit entry. A pending receipt blocks the next restriction until verification succeeds. Never clear an unresolved receipt to bypass the check.

Recovery probes run before installation, immediately afterward, at five-second intervals and after cleanup. Each has a two-second dial timeout. A failed in-session check starts cleanup early. The controller deletes its own filter and sublayer, closes the [dynamic WFP session](https://learn.microsoft.com/en-us/windows/win32/api/fwpmtypes/ns-fwpmtypes-fwpm_session0) and checks for absence through a separate engine session using [filter lookup by key](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmfiltergetbykey0) and sublayer lookup. The timer runs in the controller. A suspended process or stalled system call can delay cleanup. Use the independent console if the controller stalls. Do not reset the entire firewall.

## Windows validation gate

The Windows workflow builds the native test on a disposable runner. Its test-only addresses are fixed to loopback. It requires access denial during a block, restoration after a one-minute timeout, cancellation and forced child process exit, continuous availability of a separate recovery listener and survival of a separately owned filter. It also checks the response lock. A timeout, refused connection or skipped filter does not count as a verified access denial.

Native execution, a real VM reboot, non-loopback connectivity and manual management access remain release gates. Stop rollout on any unexplained loss of access, failed verification, unrelated filter change or missing evidence.

## Live Defense pilot

**0.32.2 is an engineering candidate. Treat it as unqualified until the exact signed build passes native tests.** Use a disposable Windows x64 environment, controlled listeners, independent console access and an administrator present for recovery. Do not test on a production endpoint. Installation starts no live policy. HoneyMesh is optional. Protect simulation receipts grant no permission.

### Understand the effect

| Control | Scope and limits |
|---|---|
| Live Shield | A temporary WFP block on new outbound TCP connections to one IP across all programs and ports. Requires a pinned owner and refuses a shared destination. |
| Live Scalpel | A temporary WFP block on new outbound TCP connections from one executable path to one IP across all ports. It can affect other instances running from that path. |
| Shadow | Evaluates live eligibility and logs changes. Does not install a rule. |
| Arm once | An administrator starts a temporary controller from [Arm once](ARM-ONCE.md) or an elevated console. Only explicitly enabled Scalpel is eligible. No background installation or automatic renewal. |
| Isolation review | Reviews protected networks and attempts two configured recovery probes. No device isolation is applied. |

The observed remote port narrows eligibility. The actual WFP rule covers all TCP ports at the selected IP. A TCP snapshot does not establish which side initiated a session. Confirm outbound activity independently in the lab. There is no promise to terminate existing sessions, protect other destination IPs, stop file writes or prevent account compromise. A shared service executable can host unrelated work. Do not pin such executables.

### Configure an isolated trial

1. Prepare the protected network list and independent recovery service in **secrets/response.json** as described above. Include custom management, VPN, backup, identity, proxy, cloud control and remote support dependencies. The automatic inventory cannot discover them all. Keep a working console independent of the tested network.
2. Install and verify the package. Enable **Admin → Decisions → Record review decisions**. Prepare a matching local feed in the installed exchange.json or use a configured feed. The selected peer must pass matching thresholds at both observations. Do not introduce public targets for testing.
3. Create **secrets/live.json** under the installed administrator-controlled directory with exactly seven fields. The example is intentionally expired. Replace the example machine, program, digest, target and UTC time with independently checked lab values. Use an absolute path on a fixed local disk without reparse points. The collector fingerprints files up to 8 MiB. Set an expiration within the next 24 hours.

```json
{
  "Machine": "LAB-WINLOCK",
  "Scope": "Scalpel",
  "Application": "C:\\Lab\\Training.exe",
  "SHA256": "0000000000000000000000000000000000000000000000000000000000000000",
  "Destination": "203.0.113.42:9443",
  "Expires": "2026-01-01T00:00:00Z",
  "AllowOnce": false
}
```

4. Keep a benign connection open across two consecutive service samples within two minutes. Require the same PID, creation time, path, on-disk SHA-256, feed source and endpoint. Both known and newly observed image names can qualify against an exact local pin. Recheck the signed software inventory separately. A file digest does not establish the identity of code in memory.
5. Use **Admin → Live Defense → Preview live restriction**. Check the program, peer, all-port scope, evidence sequence, recovery route and expiration. Select **Discard live preview** for no change. Otherwise enter a reason and choose **Confirm live change in Windows** and inspect the native prompt. A new observation, changed safety settings, release request or stale deadline invalidates the preview.
6. Use a separate test client to confirm an explicit access denial, verify unrelated traffic and recovery, and confirm restored access after release. A timeout, a stopped listener or successful filter installation cannot prove the intended effect. The controller reads back the exact WFP conditions and keeps the traffic effect marked unverified.

### Stop or recover

Use **Release live restriction** for early release or **Pause live defense** to request release and prevent new work. Resume eligibility does not rearm. For independent recovery, run the following from an elevated PowerShell in the installed directory.

```powershell
.\control.exe live pause
.\control.exe live status
.\control.exe verify-rollback
```

Use verify-rollback only after a restriction ends and when a receipt exists. If verification fails, keep live response paused. Check the recovery listener from the independent console and preserve response.jsonl and secrets/last-response.json. Never delete a pending receipt or reset the whole firewall. After checking cleanup, use the native resume confirmation or run `control.exe live resume`. A verified receipt means removal and recovery connectivity were checked. It does not prove the block worked.

A live worker aims to release within the configured 10–48 second limit (48 seconds for separate legacy files) or sooner at evidence or policy expiry. A separate supervisor closes its input at 50 seconds and has a 59-second process deadline. A Windows job ties the worker to its supervisor. An OS stall, suspension or delayed cleanup can still cause an overrun. Loss of recovery, process identity, connection, policy or protected inventory can end the lease sooner. Rerun verification after an interrupted controller or reboot. The previous response lock is shared with setup and the legacy manual command. The legacy command has its own pause and release semantics.

## Incident response

Use the installed elevated dashboard on a disposable lab machine. Complete the Live Defense setup above with an independent console, a working recovery listener and a saved manual policy. Keep monitoring running. Resolve coverage gaps, pending authorizations and unverified cleanup before starting.

1. In **File incidents**, open an open or acknowledged FIM-01 change. Check its timeline and choose **Check incident eligibility**. This reads the controller’s current proposal. A file alert alone cannot trigger enforcement.
2. WinLock requires the latest recorded file path and SHA-256 to match the eligible network owner exactly. The incident queue must have processed the current sample. For example, if an updater replaces a file again after the incident, a matching filename with a different digest fails review. Refresh the incident and investigate the replacement. Do not switch to a broader policy to work around missing evidence.
3. Compare the host, process start, PID, digest, two sample numbers, observation age and recovery endpoint. Check the destination IP carefully. The observed port identifies the evidence. **All TCP ports** to that IP are in scope for new outbound connections. Scalpel covers every instance at the executable path. Shield covers all applications, including unrelated programs using a shared destination. Existing sessions may continue.
4. Read the restriction duration and the separate approval countdown. Choose **Discard live preview** to exit without applying. To proceed, enter a printable reason of 5–256 UTF-8 bytes without secrets and select **Confirm live change in Windows**. Compare the Windows prompt with your review. The default is No. Approval is single-use. The dashboard rechecks the plan and incident before and after approval. If the incident revision changes, a new sample arrives or time expires, refresh and review again.
5. Monitor the recovery strip. Use early release if necessary. Check the matching decision in history and verify cleanup. An absent receipt or unresolved recovery check calls for investigation from the independent console. Follow the rollback procedure above. A verified cleanup receipt alone cannot demonstrate traffic denial. Test fresh connections during and after the interval.

A manual approval grants no future authority. Review the incident separately after recovery. Keep local operator notes and audit records private.

## Shadow and one-shot test

Use [Shadow Defense](SHADOW.md) for timed desktop sessions with reviewable results. For a separate console session, run `control.exe live shadow` to watch eligibility for up to 24 hours. It writes changed outcomes locally. Stop with Ctrl+C. Compare outcomes with operator labels. An empty log is not a passing test. Check the same installed executable, destination, feed, exclusions and policy before proceeding.

For separately approved isolated testing only, set AllowOnce to true with Scope set to Scalpel. For desktop review, follow [Arm once](ARM-ONCE.md). For a separate command-line trial, inspect the local policy and run `control.exe live policy` to obtain the current policy fingerprint. An elevated administrator may run `control.exe live arm-once POLICY_FINGERPRINT` to authorize one intervention during the next ten minutes. An already eligible pair can trigger immediately. Keep that console running. Closing the dashboard does not stop a separately armed controller. Pause or release from another administrator console. The reservation is consumed before waiting. A new policy fingerprint and at least 21 minutes from the reservation are required for the next arm. An expired, interrupted or failed arm does not retry automatically. The policy fingerprint is a change check, not a credential.

## Emergency preparation

`control.exe live isolation-review SECOND_IP:PORT` requires two distinct explicitly protected recovery IPs including the existing recovery endpoint. It tries both TCP listeners, checks known infrastructure, calculates the complement of preserved ranges for IPv4 and IPv6 and estimates affected established TCP connections. Only use recovery listeners you own. Separate IPs cannot establish independent physical routes. Verify the independent console and recovery paths manually. Sledgehammer remains a simulation because real endpoint isolation has not passed these gates.
