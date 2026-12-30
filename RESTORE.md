# WinLock recovery • 2026-12-30

This snapshot contains Windows source, manuals, the signed 0.32.9 distribution under bin/signed-0.32.9, the unsigned Store package and Azure build instructions. The AWS 0.32.9 Windows Server 2025 build scripts live under packaging/aws. See dist/aws-marketplace/winlock for build.zip, image reference, validation and catalog records. Prefer release-confirmation.json over earlier draft notes.

## Restore

Clone Smccann01/WinLock at tag backup/2026-12-30. From the clone run these commands on Linux. Use a clean directory for the historical files.

~~~sh
git fsck --full
sha256sum -c BACKUP.sha256
gh release download backup/2026-12-30 --repo Smccann01/WinLock --pattern WinLock-history.tar
sha256sum -c ARCHIVE.sha256
mkdir history
tar -xf WinLock-history.tar -C history
(cd history && sha256sum -c ../HISTORICAL.sha256)
~~~

The historical archive contains earlier packages and supplementary distribution files. Keep it private. The backup tag identifies a snapshot, not a release approval. Credentials, private signing keys, live case data, transient lab output and VM disks are outside this backup. Restore credentials separately. AMI and snapshot identifiers are historical references only. Check them in AWS before use. Review local paths, cloud settings and billing before running any deployment scripts.
