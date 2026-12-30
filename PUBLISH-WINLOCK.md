# Codex CLI handoff · WinLock 0.25.0 for Tech Academy

Sign and publish WinLock 0.25.0 as a free Windows x64 pilot on the Academy site. Work from /home/r2d2/Documents/ChatGPT/WinLock. The likely site checkout is /home/r2d2/Desktop/tech-academy and its README identifies https://tech-academy.online. Confirm the active deployment and current production source before making site changes. Preserve unrelated edits, courses, student access and billing. Use only the Academy site. Do not deploy to NetTools Cloud.

## File locations

All relative paths below start at `/home/r2d2/Documents/ChatGPT/WinLock`. Use the versioned folders. Older downloads also exist directly under `bin/`.

| Purpose | Location |
|---|---|
| Tested unsigned release | `bin/candidate-0.25.0/` contains `WinLock-Setup.exe`, `WinLock-windows-amd64.zip`, `agent.exe`, `dashboard.exe`, `control.exe`, `manifest.json`, `inventory-windows.json`, `SOURCE.sha256` and `SHA256SUMS.windows` |
| Build and test | `VERSION`, `Makefile`, `cmd/`, `internal/`, `ui/`, `scripts/release.py`, `scripts/Test-WinLock.ps1`, `scripts/Set-WinLockAudit.ps1`, `.github/workflows/` |
| Pilot evidence | `bin/WinLock-0.25.0-validation.md` and private logs in `bin/aws-lab-0.25.0/` |
| Synthetic previews | `bin/desktop-0.25.0/Dashboard-synthetic.png`, `bin/desktop-0.25.0/Admin-synthetic.png`, `bin/desktop-0.25.0/Investigate-synthetic.png` |
| Manual sources | `README.md` and the files under `docs/` listed in the download section below |
| Previous installer for upgrade tests only | `bin/candidate-0.24.0/WinLock-Setup.exe` and its adjacent `SHA256SUMS.windows` |
| Publisher tools | `/home/r2d2/Desktop/Windows-publisher-signing/windows-publisher` and its adjacent `README.md` |
| Academy checkout | `/home/r2d2/Desktop/tech-academy/` with `README.md`, `docs/HOSTINGER-DEPLOYMENT.md`, `server/`, `views/`, `public/` and `tests/` |
| Signed outputs to generate | `bin/signed-0.25.0/WinLock-Setup.exe`, `bin/signed-0.25.0/WinLock-windows-amd64.zip` and `bin/signed-0.25.0/SHA256SUMS.windows`. Keep `bin/signed-0.25.0/receipts/` private. |

## Release checks and signing

1. Read VERSION, docs/RELEASE.md and the validation report. Check the tested inputs before signing. Stop release on mismatch, investigate and requalify any changed build. Check for added source files as well as changed files using the source list in Makefile.

```bash
set -eu
cd /home/r2d2/Documents/ChatGPT/WinLock
test "$(cat VERSION)" = 0.25.0
sha256sum -c - <<'HASHES'
827bc57ebd60438669be566dfd14d132809cb56375980af4b6b923065c8d1cef  bin/candidate-0.25.0/SOURCE.sha256
484e7100cc6978ff91a7aadc54510de30cc13786800d6adb98b31ae2a5a98646  bin/candidate-0.25.0/SHA256SUMS.windows
HASHES
sha256sum -c --quiet bin/candidate-0.25.0/SOURCE.sha256
(cd bin/candidate-0.25.0 && sha256sum -c SHA256SUMS.windows)
```

2. Run `make check` from the WinLock root. Review the publisher README and confirm Steven McCann as publisher. If authentication is required, run `"$HOME/Desktop/Windows-publisher-signing/windows-publisher" login` and let the owner complete Microsoft sign-in. Keep credentials out of chat and logs. If signed output already exists, inspect it and resume from the last verified step. For a fresh release run the following from the WinLock root.

```bash
set -eu
publisher="$HOME/Desktop/Windows-publisher-signing/windows-publisher"
test -x "$publisher"
test ! -e bin/signed-0.25.0
python3 scripts/release.py --windows-only --publisher "$publisher"
cd bin/signed-0.25.0
sha256sum -c SHA256SUMS.windows
for exe in agent.exe dashboard.exe control.exe WinLock-Setup.exe
do
  "$publisher" verify "$exe"
done
sha256sum WinLock-Setup.exe WinLock-windows-amd64.zip
```

3. The builder signs the three binaries before embedding the manifest, then signs setup. Never sign only the outer installer. Keep signing credentials, receipts, logs and source private. Do not overwrite an existing signed release. Confirm the three inner input hashes against the tested candidate and investigate any differences. The outer installer changes because it embeds signed files. Verify all four signatures, timestamps, publisher, package integrity, version and signed hashes. Use only bin/signed-0.25.0/ for distribution.
4. The unsigned Windows Server 2025 administrator pilot passed. The AWS lab was deleted. Use an available authorized Windows desktop or request approval for any new billable lab. Validate the final signed ZIP in an isolated, interactive Windows x64 test environment. Extract the ZIP and install. Confirm the launch prompt, WebView2 desktop and version. Close the dashboard. Run Test-WinLock.ps1 from the extracted folder using elevated 64-bit Windows PowerShell. The standalone dialog automation probe was unreliable. Interactively verify the native Save dialog, cancel, existing-name rejection and saved JSON with a fictional note. Test the signed upgrade from a previous release on a clean snapshot. Never publish a failed, unsigned or unverified build. If native testing or publisher access is unavailable, finish the page locally and report the precise blocker.

## Free Academy download

Read the Academy deployment guide and confirm the live target and rollback method. Stage a versioned release. Copy only the two verified signed downloads from the signed folder, generate a public two-file SHA-256 list, and publish the reviewed documentation and screenshots separately. Preserve the signed ZIP byte for byte. Never recursively upload the build folder. Keep the existing download available until the replacement passes verification.

- Follow the Academy's existing free software patterns. Make a page, link it from the relevant catalog, and include an accessible primary installer button, ZIP and accompanying documentation, checksums for the two signed downloads and a visible version and pilot scope. Require no account, purchase or course enrollment. Keep optional HoneyMesh Exchange membership independent. Link https://honeymesh.io/subscribe and confirm current availability and terms before making subscription claims.
- Use docs/QUICK-START.md, docs/ADMIN.md, docs/WINDOWS-INVESTIGATIONS.md, docs/AUDIT-SETUP.md, docs/RESPONSE.md and docs/RELEASE.md. Provide a quick start, user manual, administrator and recovery manual, and concise test results in HTML and printable PDFs. Show OBSERVE defaults, permissions, partial coverage, privacy, recovery and uninstall instructions.
- Include at least three real, sanitized captures of the app. Local synthetic examples are in bin/desktop-0.25.0. Prefer the approved version's dashboard, Admin and Investigate screens. Label synthetic previews and previous versions accurately. Never publish operator SIDs, live device names, private paths, raw logs, case data or unredacted addresses.
- Keep native, simulated and signed results separate. No Windows 11, 24-hour or production readiness claim without direct evidence. Do not transfer 0.24.0 results to 0.25.0.
- Test mobile and desktop layout, anonymous downloads, PDFs, accessibility and existing course flows. Preserve rollback capability. Deploy only the verified Academy changes. Download and hash both production files and confirm signed publisher identity again. Report live links, hashes, deployment ID, rollback steps and limitations. Keep all private files out of public routes.
