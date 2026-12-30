# Defense policy editor · Windows 0.32.9

Use this unsigned candidate only in a disposable Windows lab with a separate console. The policy editor requires the installed dashboard running as administrator. No subscription is needed. **Saving replaces the local configuration. It never arms a controller or installs a filter.**

## First setup

1. Choose **Edit policy** in the workspace or **Admin → Policy editor**. Expand **Current settings**. If there is an unresolved rollback, complete [recovery](RESPONSE.md#stop-or-recover) first. Finish existing shadow or one-shot sessions. Keep the original recovery listener available until verification succeeds.
2. Select **Scalpel** to restrict new outbound TCP connections from one executable path to one IP. Every process using that path can be affected. **Shield** covers all applications at the IP. WinLock refuses a shared Shield destination. Both scopes cover **all TCP ports**. Established connections can remain open.
3. Select **Choose executable**. Use a local .exe on a fixed disk, up to 8 MiB, with no linked directories. Check the path and SHA-256. Both scopes require this pin. A disk hash does not establish the identity of code already in memory. Do not choose a shared service host.
4. Choose a destination from observed connections or enter a canonical IP and port. For a controlled routed lab, an example is `203.0.113.42:9443`. IPv6 uses brackets. A destination port identifies the observed connection used to establish eligibility. It does not narrow the filter. Review direction independently. A TCP snapshot alone cannot establish who initiated the connection.
5. Enter 1–128 distinct protected networks, one canonical CIDR per line. Include all management, VPN, identity, backup, proxy, remote support and recovery addresses. Use /32 or /128 for a single host. These exclusions also apply to the separate manual peer block.
6. Enter a TCP listener on a different protected host, for example `10.0.0.74:9444` inside `10.0.0.0/8`. Use a listener you control that tolerates repeated opens and closes. The connectivity check cannot establish independence of physical routes.
7. Set policy validity from 5 to 1,440 minutes, measured from preview. Select a live limit from 10 to 48 seconds. Recovery loss, a changed owner or expired evidence can end a response sooner. The separate **WinLock → Temporary outbound block** retains its own 60-second timer. Enter a reason of 5–256 printable bytes.
8. Select **Review policy**. Compare the current and proposed columns, especially removed exclusions, recovery address, scope and one-shot permission. **Discard preview** returns to editing. **Reload settings** drops the draft.
9. Choose **Confirm save in Windows** within two minutes. Review the independent Windows prompt. Approval permits a TCP connection to the proposed listener. The controller checks the installation, file hash, policy revision, recovery state and current network inventory again. When the save completes, reopen **Current settings** and verify the values.

## What happens next

The desktop saves a manual policy with one-shot permission disabled. Changing the recovery endpoint prevents a later recheck of an old receipt tied to the previous address. The change does not resume a paused controller. Use **Admin → Decisions** to inspect review recording and **Live Defense** for a separate preview. Eligibility requires recent consistent observations, matching owner and feed evidence, and successful safety checks. A policy can be saved while no connection is eligible.

| Message or condition | Action |
|---|---|
| Editing unavailable | Check elevation, installation integrity, session reporting and rollback. An interrupted controller can leave uncertain state until its deadline. |
| Changed settings or expired preview | Reload settings, reselect the executable and review the new proposal. |
| Protected or management destination | Check the selected target. Keep essential networks excluded. |
| Recovery TCP failed | Verify the independent host, route and port. The prior file remains in effect. |
| Save result interrupted or final audit failed | Reload and compare the active settings and response history before retrying. An approval entry alone does not prove replacement. |

## Compatibility

The editor stages and flushes one combined file in the restricted secrets directory and replaces `response.json` under the response lock. The file contains protected ranges, recovery, `manualPolicy` and `maxSeconds`. The embedded policy supersedes a separate `live.json`, including when expired. Any older file remains on disk. Removing the embedded settings can reactivate that older configuration. Do not mix editing methods or delete a pending receipt. Existing two-file configurations are read until a desktop policy is saved.

Earlier controllers reject the combined format. For downgrade testing, retain a protected backup of the earlier settings and verify restoration on a disposable host after all restrictions have ended. The independent recovery check and before/after policy review are essential. The additional [native checks](CONTROL-CENTER-ACCEPTANCE.md) remain open.
