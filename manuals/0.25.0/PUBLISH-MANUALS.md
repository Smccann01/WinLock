# Codex CLI • Publish only the expanded WinLock 0.25.0 manuals

Update the two online manuals and PDFs on https://tech-academy.online. Keep the signed Windows release, quick start, validation, payment, membership and unrelated site content unchanged. No Windows rebuild, signing, VM or Azure login is needed.

Work from /home/r2d2/Documents/ChatGPT/WinLock/manuals/0.25.0. Run sha256sum -c SHA256SUMS here. The reference checkout used for this edition is /home/r2d2/Desktop/tech-academy-winlock-025. Verify the latest Academy production source and deployment first. If newer work exists, integrate into that source and preserve unrelated changes. If the site has a newer WinLock release, keep these manuals scoped to 0.25.0 and do not downgrade the site. Follow applicable Academy project instructions.

## Four replacement files

Use these exact relative paths under the active Academy checkout. Compare with current files first and preserve relevant later corrections.

- views/winlock/user-manual.ejs
- views/winlock/administrator-recovery.ejs
- content/winlock/0.25.0/user-manual.pdf
- content/winlock/0.25.0/administrator-recovery.pdf

Keep the existing figure partial and three approved WinLock preview images. The two standalone HTML files are local reading copies. Do not mount the manuals workspace as a public folder. The root-level EJS files here are the short source chapters retained for the local builder. Only the expanded templates under views/winlock go on the site.

For reproducible PDF updates, merge the print rules in manual.css into scripts/winlock-print.css scoped to these two manuals. Preserve the other guide styles. If rebuilding, verify page counts, internal links, chapter starts and visually inspect the rendered PDFs. Keep downloads outside any existing authentication gate without exposing private storage.

## Navigation and acceptance

Make both manuals easy to find on /downloads and /winlock. Give each an accessible Read online link and a PDF link beside Quick Start and Validation. Update descriptions and remove obsolete six-page references. Check both light and dark themes, keyboard access, contents anchors, code blocks, image enlargement and mobile wrapping. The user manual has 27 numbered chapters plus contents. The administrator manual has 26 plus contents. Validate links for anonymous users at /winlock/user-manual and /winlock/administrator-recovery and at those paths with .pdf appended.

Run the Academy WinLock tests, relevant site checks and deployment preflight. Keep existing signed download hashes identical. Review the diff and record a targeted rollback plan. Use the established Academy deployment process. Verify both live PDFs by page count, exact digest and media type, then verify chapter text and links on the live pages. Report public URLs, checksums, test results and deployment ID. If deployment is unavailable, preserve the staged work and report the specific blocker.
