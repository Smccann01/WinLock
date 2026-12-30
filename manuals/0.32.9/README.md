# WinLock 0.32.9 illustrated manual

The published user manual covers the Windows Server 2025 x64 pilot. Windows 11 remains untested. All screenshots use synthetic data. No lab capture, operator credential or machine identifier is needed.

## Rebuild from the WinLock project root

The archived Academy staging tree is bin/academy-0329. It contains the print stylesheet, shared EJS templates, Markdown renderer, dependencies and browser test harness. Use the existing 0.32.9 images or rebuild the matching UI fixtures before refreshing the pictures. Capture uses the desktop UI bundle and simulated bindings. Review synthetic values in capture.py before changing versions.

1. Edit chapters.md for the feature pages or foundations.ejs for the original chapters. Keep the order and index in build.cjs in sync.
2. Optionally run python3 manuals/0.32.9/capture.py to refresh the synthetic inventories and investigation examples. Six other response views plus the policy and incident response examples originate from the versioned UI fixtures.
3. Run node manuals/0.32.9/build.cjs. From bin/academy-0329 run bash render-manual.sh. This prints only the user manual.
4. Return to the project root. Run python3 manuals/0.32.9/verify.py bin/academy-0329/content/winlock/0.32.9/user-manual.pdf and review the rendered pages. Every indexed destination must land on its printed page.
5. From bin/academy-0329 run node check-book.mjs and node --test tests/winlock.test.mjs. The browser checks exercise the manual in a local test database for both guests and members. The Academy release directory excludes tests, local fixtures and build scripts created solely for this handbook.

The signed WinLock package is a separate artifact. A handbook update never requires repacking the ZIP.
