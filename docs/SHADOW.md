# Shadow Defense · Windows 0.32.9

Use **Shadow** in the workspace or **Admin → Shadow Defense** to see when the current Shield or Scalpel policy would qualify for a manual response. The observer uses the controller’s live eligibility checks. It cannot install a filter, authorize a later action or change a policy. Other controllers and manual actions operate independently. For a clean test, keep those inactive.

## Run an observation

1. Use the installed elevated dashboard in a disposable pilot VM. Confirm monitoring is running, [decision recording](CONTROL-CENTER.md#decide-which-changes-need-review) is enabled and the [saved policy](POLICY-EDITOR.md) matches your test program, digest and destination. Verify recovery first. If a controller is already active or uncertain, check it before starting another.
2. Select 15, 60 or 120 minutes and choose **Start shadow**. Compare the displayed application, destination, scope, operator and deadline with your plan. The earlier of the requested deadline and policy expiry applies.
3. Exercise a known benign workload and a separately identified test case. Maintain the eligible connection across two service samples. Use independent evidence to record what should happen. Protect rehearsals and imported reports do not populate this session.
4. Read **Would restrict** for eligible decisions and **Abstained** for rejected evidence or failed prerequisites. Look at the sample numbers, process identity or error before assigning a label. Eligibility alone cannot demonstrate traffic denial. A failed prerequisite can hide useful evidence.
5. Close and reopen the dashboard during the session. Choose **Latest session** to refresh. The controller runs separately. Closing a window is not a stop request. Select **Stop current observer** and wait for **Stopped**. A pending request can take an evaluation cycle. If the session ends first, check its final state and deadline.

**Unconfirmed** means the heartbeat is older than 15 seconds, in the future, or the deadline passed without a final record. Check the installed controller independently. **Interrupted** indicates an error or policy interruption. Do not infer that any other controller stopped. Desktop stop requests apply only to the current desktop observer. Console sessions started with `control.exe live shadow` use their own audit log and Ctrl+C.

## Review and compare

The observer checks again roughly five seconds after each evaluation. Consecutive identical outcomes collapse into one record. A change in sample numbers or eligibility reason can create a new record. These counts describe recorded decisions, never unique attacks, elapsed coverage or individual connections.

Choose **Benign** when the program should have remained unrestricted or **Threat** when your independent test evidence indicates a restriction was warranted. Leave uncertain events **Unreviewed**. Correct a label by changing the selection. If someone else edited it first, refresh and compare their review.

| Measure | Numerator | Denominator |
|---|---|---|
| False positives | Would restrict, labeled Benign | All Benign labels |
| Misses | Abstained, labeled Threat | All Threat labels |
| Abstentions | All abstentions | All recorded outcomes |
| Reviewed | Benign and Threat labels | All recorded outcomes |

For example, one eligible decision among ten benign outcomes yields a 10% false-positive rate. Two abstentions among five labeled threats yield a 40% miss rate. With zero threat labels, misses show **Insufficient evidence**. Missing events cannot be scored. Compare the log to the independent workload timeline before drawing conclusions.

Results are local to the machine in `secrets\shadow.db`. The selector lists the 30 latest desktop sessions. Each page contains up to 20 outcomes and the statistics cover the entire selected session. Records persist beyond the session and may contain paths, destinations, operator identities and error details. Restrict access and follow your organization’s retention rules. Labels never train a model or grant automatic authority.
