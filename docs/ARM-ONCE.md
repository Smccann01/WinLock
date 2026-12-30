# Arm once · WinLock 0.32.9

**Windows pilot only.** A local administrator can authorize one automatic Scalpel intervention during a ten-minute window. An already eligible connection can trigger it immediately. There is no renewal. Closing the dashboard leaves the separate controller running.

## Prepare a controlled trial

1. Use a disposable installed Windows machine, an independent management console, a reachable recovery listener and a program and peer you control. Keep management infrastructure and shared applications outside the trial. Check the [lab prerequisites](RESPONSE.md#configure-an-isolated-trial).
2. Start monitoring and enable review recording. Finish any [Shadow Defense](SHADOW.md) session. Resolve pending cleanup and check the system clock. Confirm the independent recovery path works before granting authority.
3. Review the separately provisioned pilot policy. It must explicitly allow one intervention with **AllowOnce** enabled and **Scalpel** selected. Allow more than ten minutes of remaining policy lifetime. The desktop policy editor always saves manual-only settings. Those settings take precedence over a separate live.json. Do not remove safeguards to enable a trial.
4. Open **Admin → Arm once**. If review is disabled, check policy scope and lifetime, pilot permission, service status, outstanding recovery, other controllers, pause and cooldown. A running service alone cannot establish eligibility.

## Inspect and approve

Choose **Review one-shot policy**. Compare the host, Windows operator, application path, file SHA-256, destination, recovery listener and policy fingerprint with the approved trial. The fingerprint binds the policy, safeguards, decision settings, operator, build and release marker. The controller also checks the pinned file, infrastructure and recovery connection.

The endpoint port narrows which connection can qualify. The actual restriction covers **new outbound TCP to that IP on all ports for every instance at the selected executable path**. Existing sessions may continue. The controller rechecks the connection and identity before installation.

Enter a short printable reason without secrets and acknowledge independent recovery. Select **Authorize in Windows**. Check the separate native prompt. The default is No. Use **Discard review** to leave without arming. A review lasts up to two minutes and becomes unusable earlier if the policy has less than ten minutes left. A change in policy or operator requires a fresh review.

## Follow the controller

| State | Operator action |
|---|---|
| Waiting | Check the session, operator, fingerprint and deadline. Use **Cancel pending authorization** if necessary. |
| Cancel requested | Wait for **Canceled**. The request alone cannot confirm controller exit. |
| Canceled | The controller acknowledged cancellation before dispatch. The reservation stays consumed. |
| Dispatched | The controller committed the decision to the worker. Use **Pause live** or **Release live** to request rollback. Verify the outcome. |
| Completed | Check for a verified receipt matching the session, decision, operator and scope. Verify actual traffic separately. |
| Expired | The waiting window ended without dispatch. Check the recorded result before any later trial. |
| Interrupted or unconfirmed | Verify from the independent console. Check the last receipt and pause live defense if needed. Never infer cleanup from a timer or missing heartbeat. |

Cancellation and dispatch compete for the same controller lock. If dispatch wins, cancellation cannot reverse it. Use [independent recovery](RESPONSE.md#stop-or-recover). Avoid repeatedly clicking approval after a timeout. Refresh status and check for a reservation first.

The ten-minute timer controls when the intervention may begin. The temporary restriction has its own limit, up to 48 seconds in this pilot. Verify release and filter absence independently. A cleanup receipt alone cannot demonstrate denial. Check fresh connections from both the selected application and a separate control application.

## Review evidence and rearming

Compare the desktop history with response.jsonl, the reservation in secrets/live-arm.json and the latest receipt in secrets/last-response.json. Preserve these records privately. Every reservation starts a 21-minute cooldown, including canceled and interrupted attempts. A later trial requires a different, unused policy fingerprint and fresh approval. Never delete reservation records to bypass these limits.
