# WinLock 0.32.9 · Azure private image test

20 December 2026 · Revelation · East US · Windows Server 2025 Datacenter x64, generation 2 · Standard_D2s_v4

## Scope

One build and one independent deployment from the private gallery. Both ran sequentially with the inbound deny rule at priority 100. Windows commands ran through Azure Run Command. No interactive desktop or public RDP endpoint was used.

The source was MicrosoftWindowsServer / WindowsServer / 2025-datacenter-g2 / 26100.34034.261209. The self-contained desktop release was used separately from the Store MSIX. Setup SHA-256 was 37a9fb14d065efb4a2b0b66681632ffcd9c8313d3b3cd797d82c65a0d72faaca.

## Observations

| Check | Result |
|---|---|
| Local hashes | All seven release inventory entries matched |
| Local build checks | WinLock cmd and internal tests passed. Production Windows amd64 vet passed |
| Linux signature check | Local issuer unavailable in osslsigncode. Windows Authenticode verification was required |
| Windows staging | Installer signature, hash and embedded payload passed. WebView2 158.0.4370.61 detected |
| Generalization | No preinstalled WinLock service or evidence directory. Sysprep shutdown followed by capture |
| Fresh VM | First boot installed the package, verified all three executable signatures and hashes, created Start menu link and removed the startup task |
| Service and evidence | Running as LocalService. Inventory fields present and evidence audit passed |
| Reboot | Service and audit passed again with advancing sequence numbers |

Guest output

    PASS WinLock 0.32.9 package, service and evidence sequences 1 to 2
    PASS WinLock 0.32.9 package, service and evidence sequences 4 to 5

The repository-wide make test also discovered unrelated Sentinel packages in dist that failed dependency resolution. See tests.log and the separate winlock-tests.log in this folder.

## Limits

This qualifies a private image for further evaluation. Interactive dashboard rendering, larger VM sizes, prolonged observation, live response, elevated Security log access, network recovery, image vulnerability scanning, Partner Center certification, checkout and billing were outside these checks. The startup task needs Windows certificate validation to succeed. The two VM test used outbound access. Do not infer an offline deployment guarantee.

## Image

Private Azure Compute Gallery winlock6481796d4c, definition winlock-server, version 0.32.9. One East US replica with Standard LRS storage. Gallery storage incurs charges. No Marketplace reader grant or public offer was created.

## Cleanup

Azure confirmed that resource group wl-test-6481796d4c no longer exists. Only the gallery, definition and private image remain from this lab. The three approved Azure provider registrations remain enabled.
