# Phases 16–18 · Activity, investigations and Exchange testing

## Try both views on Ubuntu

Open **bin/WinLock-Lab.html**, select the **25s apart** match and expand **Activity**. The replay shows a short-lived process, a TCP event and a process exit between inventories. Move the replay to 14:07 UTC for simulated loss. All of these events are synthetic.

For an interactive investigation, run `./bin/winlock-fixture -demo` from the checkout or `./winlock-fixture -demo` from the extracted Ubuntu package. Open the loopback URL. Expand **Investigations**, choose the lab sample and select **Open case**. Assign an owner, add a note, choose **Investigating** and save. Reload, reopen the case and try **Export redacted case** followed by **Verify redacted export**. The fixture sends fresh samples every 15 seconds. If a sample changes before opening, select the new one. Ctrl+C removes demo state on orderly shutdown.

## Keep cases across sessions

Use the [receiver instructions](TELEMETRY.md) first. From a private directory with the Ubuntu binaries and receiver state, start an editing session.

```sh
umask 077
./winlock-console -fleet winlock-state/fleet.db -cases investigations.db -analyst Pat
```

Add the HoneyMesh dashboard origin and token from the telemetry guide for authenticated matches. For a read-only review run `./winlock-console -cases investigations.db`. To hand off to another local analyst, stop the editing session and reopen it with a different operator label. Sessions have separate random loopback URLs. Protect each URL as a bearer credential. Anyone with an editing URL can write under its operator label. Names are self-declared. This pilot relies on OS access to one private workstation and has no multiuser login.

- Select a receiver summary or authenticated match. The server resolves it again against current sources before saving. Imported files cannot create cases. Fixtures are labeled. Evidence is copied to a separate local SQLite file so a disappearing match remains reviewable.
- Peer correlation uses the enrolled device ID, address, PID, process creation time when available and Linux event. Without a creation time, observations in separate samples remain distinct. A shared IP alone is insufficient to justify a ban.
- **Refresh cases** to see another operator's changes. Concurrent edits with stale revisions are rejected. Save or copy draft notes before switching cases or refreshing. **Benign** and **Confirmed** close cases. An update can reopen them. No status changes trigger network actions.
- Protect the unencrypted file and backups. Case copies can outlive the seven-day telemetry window. The console hides closed cases after 30 days and deletes expired rows when an editor loads the list. Open cases persist. Limits are 100 cases and 100 changes per case. SQLite deletion does not guarantee physical erasure.
- The redacted JSON contains the evidence reference, timestamps, collection flags, synthetic marker and disposition history. It omits operator and device names, notes, IPs and process details. Verification checks the SHA-256 digest of the compact JSON evidence object. Anyone who can replace the file can recompute the digest. Preserve the original independently. The separate overview and endpoint exports contain sensitive data.

## Windows activity

The agent uses a [Windows Event Log subscription](https://learn.microsoft.com/en-us/windows/win32/wes/subscribing-to-events) for Security events 4688, 4689 and [5156](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-5156) with TCP protocol 6. An allowed connection event does not prove a completed connection. Windows needs the corresponding audit categories enabled and the service needs log read access. The installer changes neither. **Subscribed** indicates an open subscription only. The service retries unavailable subscriptions every 30 seconds.

The installation directory watcher records names and actions at the top level only. The dashboard reads buffered events on its 15-second refresh. Each minute the inventory reconciles processes, TCP connections and selected file fingerprints. The agent commits up to 512 activity records (256 in signed 0.32.0) and the Security bookmark with each sample. Excess events increment the dropped count. Gaps count detected interruptions or decoding problems, not the number of missing OS events. A missing bookmark triggers a gap and a new subscription to future events. Directory events before a crash can be lost. The activity panel covers the latest saved interval plus pending activity. The raw activity stream stays local. Opt-in peer summaries now include process creation time when known. Upgrade the receiver before the sender because older receivers reject unknown fields.

The Windows workflow runs a benign short process, loopback connection and temporary file change. Its validation artifact records misses, delays, CPU time and working set. Directory capture is required. Set WINLOCK_REQUIRE_AUDIT=1 on a prepared isolated Windows runner to require all four events. Qualify under actual service permissions and confirm restart continuity before rollout.

## Exchange integration check

With a trusted local HoneyMesh Exchange source checkout and its Node dependencies installed, run from the WinLock source tree.

```sh
WINLOCK_EXCHANGE_TEST_ROOT=/absolute/path/to/exchange go test -count=1 -v -run TestExchangeHandlers ./internal/exchange
```

The test launches Node over private pipes, creates a temporary database and runs the local TypeScript route handlers. It mocks the payment provider and edge guard. Two separate Go clients prove device ownership, exercise seat checks and publish a synthetic proposal. The test checks pending moderation, duplicate handling, approval, sender exclusion, expiry, disablement, retraction across restart and cancellation. No network traffic or Stripe payment is required. Without the source path this optional test skips.

Before a public launch, test HTTPS routing, proxy behavior, Stripe test-mode checkout, verified webhook delivery, cancellation and the billing portal in staging. Confirm moderation can finish within the 60-second lifetime. A one-minute polling interval can miss short-lived approvals. Community bans are advisory. Keep production enrollment and billing disabled until staging and native checks pass.
