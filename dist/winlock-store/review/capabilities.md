# Microsoft capability review • engineering summary

We are evaluating Store distribution of WinLock Control Center, a Windows desktop monitoring and incident review application. Our current x64 desktop build uses a Go and WebView2 dashboard, a LocalService monitoring agent and an administrator-controlled response tool.

Can the following design qualify for a Microsoft Store MSIX submission?

- **runFullTrust** supports the desktop dashboard and its local interaction with Windows services, inventory and the monitoring agent.
- **packagedServices** declares a manually started LocalService agent for local observations while the dashboard is closed. The agent needs write access to its own observation database and read access to its protected configuration. We do not propose a LocalSystem service.
- **allowElevation** supports protected evidence access and explicit administrator actions including service management, policy changes and time-limited outbound network restrictions. The existing dashboard requests elevation at startup. The current observer pipe limits read access to administrators. Observation is the default and installation does not enable automatic blocking.

The submitted Store package launches the dashboard directly and uses package-managed service registration and removal. It contains no secondary setup program.

The test-signed MSIX passed two hours of monitoring, controlled network restrictions, rollback, reboot and removal on Windows Server 2025 x64. The publisher reported a Windows 11 pass. Upgrade and coexistence remain unverified. Partner Center flagged all three capabilities for approval. Submission 1 includes the justifications. Microsoft has received the submission and approval is pending.
