# WinLock Control Center privacy notice

Draft for publisher review • 19 December 2026 • version 1.32.9.0

WinLock Control Center helps administrators investigate activity on a Windows computer. The app requests administrator access. When an administrator starts monitoring, a local service records activity even after the dashboard closes. Closing the window does not stop collection. Use the monitoring controls in Admin to stop it. The service requires a new start after a Windows restart.

## What WinLock processes

WinLock uses the computer name, observation times, process and service details, network addresses and ports, listening connections, application paths and file identifiers to show changes and investigate alerts. Depending on your permissions and Windows auditing settings, it can also process account names, sessions, sign-in events, scheduled tasks, startup items and file activity. Network addresses and paths may identify people. Administrators can add notes, baselines, decisions, policy choices and reasons for response actions. WinLock records response status and recovery results.

Use WinLock only on systems you are authorized to administer. If you manage a shared computer, explain the monitoring to affected users and follow your organization's rules. People using the computer may be represented in these records even if they never open WinLock.

## Storage and removal

WinLock stores its machine data under the package family folder in Windows ProgramData. Machine administrators and the Windows service have different access rights. The observation database keeps a rolling history of up to 1,440 ordinary samples. This limit does not apply to saved cases, baselines, reports, audit records, configuration or backups. Stopping monitoring prevents new observations. Uninstalling can leave protected data and exported reports on the machine.

Ask the device administrator to review or remove local records. Before removing data, end active responses, confirm recovery, preserve required evidence and follow applicable retention rules. Copies sent elsewhere must be handled separately by their recipients.

## When information leaves the computer

- **Reports.** An administrator chooses when to export and where to save a report. Detailed reports may contain sensitive account, process, file and network information. Use a counts-only summary where possible. Review files before sharing or saving them to a synchronized folder.
- **Optional private reporting.** If an administrator configures a receiver, WinLock sends observation summaries to that receiver over an authenticated encrypted connection. These can include device and event identifiers, time, sequence, alert rules, severity, coverage status and optional diagnostic counts. Enabling peer reporting can include remote addresses, ports, process IDs, process names and start times. Ask the receiving administrator about storage and deletion.
- **Optional HoneyMesh Exchange.** Local monitoring works without an Exchange membership. Linking a membership contacts HoneyMesh and uses a node identifier and credentials. When you approve sharing a qualifying restriction, the submission includes the public IP address, restriction category, suggested duration, confidence, service label and a hashed evidence reference for moderation. It excludes raw event logs and process details. An approved indicator can be shared with other members. A restriction's expiration time is separate from record retention. The service can receive your connection IP address.
- **Store and support.** Microsoft handles Store account and transaction information. If you contact support, the recipient receives your contact details and the information you provide. Never email passwords, credentials, raw incident logs or full evidence databases.

## Questions and requests

For product privacy questions or requests concerning information provided to the publisher, contact [Tech Academy support](mailto:support@tech-academy.online). Include the app version and a short description of the request. The publisher cannot use a support email to access records kept only on your computer. For a managed device, contact your administrator first.

[Microsoft privacy statement](https://privacy.microsoft.com/privacystatement) · [HoneyMesh](https://honeymesh.io) · [Tech Academy website privacy notice](https://tech-academy.online/privacy)
