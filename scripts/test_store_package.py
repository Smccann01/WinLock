import runpy
import unittest
from pathlib import Path

package = runpy.run_path(str(Path(__file__).with_name("store-package.py")))
xml = (package["SRC"] / "AppxManifest.xml").read_bytes()


class StoreManifestTests(unittest.TestCase):
    def test_valid(self):
        package["validate"](xml)

    def test_reject_unsafe_changes(self):
        changes = [
            (b"dashboard.exe", b"WinLock-Setup.exe"),
            (b"agent.exe", b"control.exe"),
            (b"WinLockStoreObserver", b"WinLock"),
            (b"localService", b"localSystem"),
            (b'manual', b'auto'),
            (b"WinLockStoreCtl.exe", b"WinLock.exe"),
            (b"StevenMcCann.WinLockControlCenter", b"Other.Product"),
            (b"allowElevation", b"unrelated"),
            (b"1.32.9.0", b"0.32.9.0"),
            (b"1.32.9.0", b"1.32.9.1")
        ]
        for before, after in changes:
            with self.subTest(change=after):
                self.assertIn(before,xml)
                with self.assertRaises(ValueError):
                    package["validate"](xml.replace(before,after))


if __name__ == "__main__":
    unittest.main()
