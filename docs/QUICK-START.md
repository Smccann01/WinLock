# WinLock for Windows · Quick start

WinLock is free for local use. The optional HoneyMesh Exchange membership is separate. No subscription, enrollment or shared ban is required to monitor this computer.

1. **Check the package.** Use 64-bit Windows with Microsoft Edge WebView2. Download the Windows ZIP and extract it to a private folder. Compare the SHA-256 hash with the publisher's release record. For an Academy release, check the installer signature and publisher before opening it. Use unsigned candidates only in an isolated test VM.
2. **Install or upgrade.** Close any earlier dashboard. Run WinLock-Setup.exe, review the Windows administrator prompt and confirm installation. Setup registers the automatic LocalService agent. It leaves Windows audit policy unchanged.
3. **Open WinLock.** Select Yes when setup offers to launch the dashboard. Later, open dashboard.exe in the WinLock folder under Program Files and approve the administrator prompt. Click Refresh if needed. The first observation can take 75 seconds.
4. **Check coverage.** Look for Connected and a recent UTC timestamp. Partial data means some sources need attention. Read the warnings and see the [optional audit guide](AUDIT-SETUP.md). Disconnected or Stale sample means the displayed data may be old. Check the service under [Admin](ADMIN.md).
5. **Review activity.** Use [the workspace](ADMIN.md#using-the-new-desktop) to review collection, authorization and recovery independently. Switch between Findings, Activity, Processes, Network and Integrity. Search the active tab. Use **Investigate → Full review → Run review** for a deeper inventory. Read each coverage warning before approving any baseline. Create a case to retain the current review.
6. **Open Help.** Press F1 or select Help to compare response modes and review the recovery commands. In Admin use F6 to move between the section list and its contents. Press Escape to close Help.
7. **Choose an export.** For a counts-only JSON file open Help and choose **Save redacted summary**. Review the [privacy guide](DESKTOP-HELP.md) before sharing. For the full report follow the next step.
8. **Save evidence.** Add an optional session note and select Export report. Use a private folder and a new JSON filename. The note stays in memory across live refreshes until you edit it or close the dashboard. Clear the note before starting an unrelated review. Reports can contain sensitive host, account and network information.

Closing the dashboard leaves service monitoring running. Extra scheduled reviews require an open dashboard. OBSERVE mode does not automatically block connections. See [Investigations](WINDOWS-INVESTIGATIONS.md) and [upgrade, rollback and removal](RELEASE.md) for details.
