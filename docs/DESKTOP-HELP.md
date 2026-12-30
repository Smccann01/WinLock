# WinLock 0.32.9 · Desktop help and privacy

## Navigate with the keyboard

Select **Help** or press **F1** from the Windows dashboard or the idle control center. The guide is packaged with WinLock. It opens over the current view, so you can look up recovery instructions without leaving a review. Escape closes the top dialog and normally returns focus to the previous control. Finish or dismiss any native Windows prompt first.

| Key | Action |
|---|---|
| Tab and Shift+Tab | Move forward and backward through controls. |
| F6 in the control center | Move between the selected section button and the content region. Use Tab to enter its controls. |
| Arrow keys in the section list | Focus the adjacent button. The visible section stays open until you activate another button. |
| Home and End in the list | Focus the first or last section. |
| Enter or Space on a button | Activate the focused control. |
| Escape | Close the current guide or idle dialog. Closing a window does not revoke a separate controller. |

The selected section has a pressed state. With forced colors, it is underlined and keyboard focus uses a dashed outline. Narrow windows can scroll the section list horizontally. Read text status and timestamps before acting.

## Select the right file

**Help → Save redacted summary** opens a native save dialog. Select a new local JSON filename. The preview uses the sample that was current when Help opened. Reopen Help after refreshing to use a later sample. If there is no fresh local sample, check service status and coverage before trying again.

The file format is WinLock-counts-v1. It includes counts of processes, network rows, findings, collection issues, activity gaps and dropped events. A missing value is null. Zero means the collector supplied zero. Neither establishes complete coverage. The file contains no raw events, hostnames, addresses, paths, account names, notes, timestamps or policy settings. Review the counts and filename before sharing. A summary cannot be imported as a full investigation.

**Export report** saves the detailed snapshot and analyst note. Keep it private. Use a trusted destination and review the contents before transferring it. Both save operations refuse an existing filename. Cancel returns to the desktop without saving.

## Response and recovery

Read [Shadow Defense](SHADOW.md) before evaluating live evidence. Review [manual response](RESPONSE.md#incident-response) and [Arm once](ARM-ONCE.md) before a controlled pilot. Keep a separate administrator console available. If connectivity changes unexpectedly, follow [stop and recovery](RESPONSE.md#stop-or-recover). Check the matching receipt and verify traffic independently.
