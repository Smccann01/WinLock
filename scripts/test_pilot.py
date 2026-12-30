import datetime as dt
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import subprocess

from pilot import WEEK, render, summary


class PilotTests(unittest.TestCase):
    def test_compiled_rehearsal(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            subprocess.run(["bin/winlock-pilot", "demo", "--out", out], check=True)
            report = json.loads((out / "report.json").read_text())
            self.assertEqual(report["samples"], 100)
            self.assertTrue(report["rehearsal"]["revocation_rejected"])
            self.assertEqual(report["decision"], "Hold")
            self.assertEqual(len(report["synthetic_detection"]), 12)
            self.assertNotIn("lab.invite", (out / "report.html").read_text())

    def test_seven_days(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fleet.db"
            db = sqlite3.connect(path)
            self.addCleanup(db.close)
            db.executescript("""
              CREATE TABLE devices(id,serial,fixture,revoked,pending,pressure,lostThrough,heartbeat);
              CREATE TABLE records(device,seq,received,payload);
              CREATE TABLE arrivals(device,seq,received_ms,PRIMARY KEY(device,seq));
              CREATE TABLE pulses(device,at);
              CREATE TABLE incidents(payload);
            """)
            now = 1800000000
            device = "private-device"
            db.execute("INSERT INTO devices VALUES (?,1,0,0,0,0,0,?)", (device, now))
            db.executemany(
                "INSERT INTO pulses VALUES (?,?)",
                ((device, t) for t in range(now - WEEK, now + 1, 30)),
            )
            for seq, t in enumerate(range(now - WEEK + 30, now, 60), 1):
                event = dict(
                    Device=device,
                    Sequence=seq,
                    Observed=dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat(),
                    Partial=False,
                    Truncated=False,
                    EventID=str(seq),
                    Alerts=["secret"] if seq == 1 else [],
                    Pilot=dict(
                        Build="a" * 64,
                        WorkingBytes=50000,
                        DiskBytes=60000,
                        CPUMS=600,
                        IntervalMS=60000,
                        Gaps=0,
                        Dropped=0,
                    ),
                )
                db.execute(
                    "INSERT INTO records VALUES(?,?,?,?)",
                    (device, seq, t, json.dumps(event)),
                )
                db.execute(
                    "INSERT INTO arrivals VALUES(?,?,?)", (device, seq, t * 1000 + 50)
                )
            for key in ["Summary", "Match"]:
                case = {
                    "Device": device,
                    "EventID": "1",
                    "Fixture": False,
                    key: event,
                    "History": [{"Status": "Benign", "Note": "private-note"}],
                }
                db.execute("INSERT INTO incidents VALUES(?)", (json.dumps(case),))
            db.commit()
            doc = summary(path, device, path, now)
            self.assertEqual(doc["decision"], "Ready for operator review")
            self.assertFalse(doc["expansion_authorized"])
            self.assertEqual(doc["hours_with_samples"], 168)
            self.assertEqual(doc["delivery_ms"]["p95"], 50)
            self.assertEqual(doc["cpu_pct_one_core"], 1)
            self.assertEqual(doc["benign_samples"], 1)
            self.assertNotIn("private", json.dumps(doc) + render(doc))
            self.assertEqual(summary(path, device, None, now)["decision"], "Hold")
            db.execute("UPDATE devices SET fixture=1")
            db.commit()
            self.assertEqual(summary(path, device, path, now)["decision"], "Hold")
            db.execute("UPDATE devices SET fixture=0")
            db.execute("DELETE FROM records WHERE seq=101")
            db.execute(
                "DELETE FROM pulses WHERE at BETWEEN ? AND ?", (now - 300, now - 90)
            )
            db.execute("UPDATE arrivals SET received_ms=0 WHERE seq=1")
            db.commit()
            broken = summary(path, device, path, now)
            self.assertEqual(broken["internal_sequence_gaps"], 1)
            self.assertEqual(broken["clock_anomalies"], 1)
            self.assertEqual(broken["heartbeat_silences_90s"], 1)
            self.assertEqual(broken["decision"], "Hold")


if __name__ == "__main__":
    unittest.main()
