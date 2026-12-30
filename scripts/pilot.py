#!/usr/bin/env python3
"""Aggregate one enrolled device's evidence or rehearse delivery on loopback."""

import argparse
import contextlib
import datetime as dt
import hashlib
import html
import json
import math
import os
from pathlib import Path
import resource
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time

BIN = Path(__file__).resolve().parent
WEEK = 7 * 86400


def read(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("BEGIN")
    return db


def epoch(value):
    return dt.datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


def stats(values):
    if not values:
        return None
    values = sorted(values)
    return {
        "median": values[(len(values) - 1) // 2],
        "p95": values[math.ceil(0.95 * len(values)) - 1],
        "max": values[-1],
    }


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def summary(path, device, cases=None, now=None):
    now = time.time() if now is None else now
    start = now - WEEK
    latencies, times, hits, builds = [], [], set(), set()
    partial = truncated = alerts = skew = missing = previous = 0
    hourly = [0] * 168
    cpu = wall = drops = gaps = measured = 0
    rss, disk = [], []
    with contextlib.closing(read(path)) as db:
        d = db.execute(
            """SELECT fixture,revoked,pending,pressure,lostThrough,heartbeat
            FROM devices WHERE id=? AND serial IS NOT NULL""",
            (device,),
        ).fetchone()
        if not d:
            raise ValueError("Choose an enrolled device ID from the receiver")
        fixture, revoked, pending, pressure, lost, last = d
        scope = db.execute("""SELECT count(*) FROM devices
            WHERE fixture=0 AND revoked=0 AND serial IS NOT NULL""").fetchone()[0]
        pulses = [
            r[0]
            for r in db.execute(
                "SELECT at FROM pulses WHERE device=? AND at BETWEEN ? AND ? ORDER BY at",
                (device, start, now),
            )
        ]
        rows = db.execute(
            """SELECT seq,payload,received_ms FROM records
            LEFT JOIN arrivals USING(device,seq)
            WHERE device=? AND received>=? ORDER BY seq""",
            (device, int(start)),
        )
        for seq, payload, arrival in rows:
            record = json.loads(payload)
            if record["Device"] != device or record["Sequence"] != seq:
                raise ValueError("Inconsistent device or sequence")
            observed = epoch(record["Observed"])
            if observed > now + 1:
                skew += 1
                continue
            if observed < start:
                continue
            if previous:
                missing += max(0, seq - previous - 1)
            previous = seq
            times.append(observed)
            hourly[min(167, int((observed - start) // 3600))] += 1
            if arrival is not None:
                delay = arrival - int(observed * 1000)
                if delay < 0:
                    skew += 1
                else:
                    latencies.append(delay)
            partial += int(record["Partial"])
            truncated += int(record["Truncated"])
            if record["Alerts"]:
                hits.add(record["EventID"])
                alerts += len(record["Alerts"])
            if p := record.get("Pilot"):
                measured += 1
                builds.add(p["Build"])
                drops += p["Dropped"]
                gaps += p["Gaps"]
                rss.append(p["WorkingBytes"])
                disk.append(p["DiskBytes"])
                if p["IntervalMS"] > 0:
                    cpu += p["CPUMS"]
                    wall += p["IntervalMS"]

    verdicts = {}
    matched = set()
    if cases:
        with contextlib.closing(read(cases)) as db:
            for (payload,) in db.execute("SELECT payload FROM incidents"):
                case = json.loads(payload)
                if case["Device"] != device or bool(case["Fixture"]) != bool(fixture):
                    continue
                if (
                    case.get("Match")
                    and start <= epoch(case["Match"]["Observed"]) <= now
                ):
                    matched.add(case["EventID"])
                if case.get("Summary") and case["EventID"] in hits:
                    verdicts[case["EventID"]] = case["History"][-1]["Status"]

    benign = sum(v == "Benign" for v in verdicts.values())
    confirmed = sum(v == "Confirmed" for v in verdicts.values())
    reviewed = benign + confirmed
    n = len(times)
    times.sort()
    silences = [b - a for a, b in zip(pulses, pulses[1:]) if b - a >= 90]
    timely = sum(ms <= 30000 for ms in latencies)
    holds = []

    def hold(condition, reason):
        if condition:
            holds.append(reason)

    hold(fixture, "Synthetic fixture excluded from live qualification")
    hold(revoked or scope != 1, "Requires one active non-fixture Windows enrollment")
    hold(
        not last or now - last >= 90 or last > now + 1,
        "Heartbeat missing, stale or in the future",
    )
    hold(
        not n or min(hourly) < 1 or times[0] > start + 90 or times[-1] < now - 90,
        "Seven consecutive days of sample coverage incomplete",
    )
    hold(
        not pulses or pulses[0] > start + 90 or silences,
        "Review missing heartbeat coverage or outages",
    )
    hold(
        any(b - a > 120 for a, b in zip(times, times[1:])),
        "Review observation intervals over two minutes",
    )
    hold(
        missing or lost or pending or pressure,
        "Review sequence gaps, evictions or backlog",
    )
    hold(
        not n or len(latencies) != n or skew or timely * 100 < 95 * n,
        "Delivery timing incomplete or below 95% within 30 seconds",
    )
    hold(
        not wall or measured != n or len(builds) != 1,
        "Single-build resource measurements incomplete",
    )
    hold(
        partial or truncated or drops or gaps,
        "Review incomplete collection or event loss",
    )
    hold(not matched, "No saved authenticated HoneyMesh match in this window")
    hold(len(hits) > reviewed, "Unreviewed alert samples remain")
    return {
        "source": "Synthetic fixture" if fixture else "Enrolled endpoint",
        "generated_utc": dt.datetime.fromtimestamp(now, dt.timezone.utc).isoformat(),
        "decision": "Hold" if holds else "Ready for operator review",
        "expansion_authorized": False,
        "review_reasons": holds,
        "active_nonfixture_devices": scope,
        "agent_sha256": sorted(builds),
        "hours_with_samples": sum(bool(x) for x in hourly),
        "samples_by_hour": hourly,
        "samples": n,
        "internal_sequence_gaps": missing,
        "evictions_through": lost,
        "partial": partial,
        "truncated": truncated,
        "pending": pending,
        "delivery_ms": stats(latencies),
        "clock_anomalies": skew,
        "within_30s_pct": round(timely * 100 / n, 2) if n else None,
        "heartbeat_silences_90s": len(silences),
        "longest_recovered_silence_seconds": max(silences, default=None),
        "last_heartbeat_age_seconds": int(now - last) if last else None,
        "longest_sample_interval_seconds": round(
            max((b - a for a, b in zip(times, times[1:])), default=0), 2
        )
        if n > 1
        else None,
        "resource_samples": measured,
        "cpu_pct_one_core": round(cpu * 100 / wall, 3) if wall else None,
        "working_set_bytes": stats(rss),
        "database_bytes": stats(disk),
        "collector_drops": drops if measured else None,
        "collector_gaps": gaps if measured else None,
        "alerts": alerts,
        "alert_samples": len(hits),
        "benign_samples": benign,
        "confirmed_samples": confirmed,
        "unreviewed_samples": len(hits) - reviewed,
        "benign_pct_of_reviewed": round(100 * benign / reviewed, 2)
        if reviewed
        else None,
        "matched_samples_saved": len(matched),
    }


def demo(outage_seconds):
    baseline = resource.getrusage(resource.RUSAGE_CHILDREN)
    with tempfile.TemporaryDirectory(prefix="winlock-pilot-") as folder:
        root = Path(folder)

        def command(name, *args, fail=False):
            proc = subprocess.run(
                [BIN / ("winlock-" + name), *args],
                cwd=root,
                text=True,
                capture_output=True,
                timeout=30,
            )
            if (proc.returncode != 0) != fail:
                raise RuntimeError(
                    "Unexpected " + name + " result: " + proc.stderr[:200]
                )
            return proc.stderr if fail else proc.stdout.strip()

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(sock.getsockname()[1])
        command("receiver", "-init", address)
        device = command(
            "receiver", "-fixture", "-label", "Rehearsal", "-invite", "lab.invite"
        )
        fleet = root / "winlock-state/fleet.db"

        @contextlib.contextmanager
        def online():
            p = subprocess.Popen(
                [BIN / "winlock-receiver", "-serve"], cwd=root, stderr=subprocess.PIPE
            )
            try:
                for _ in range(100):
                    if p.poll() is not None:
                        raise RuntimeError("Receiver startup failed")
                    try:
                        socket.create_connection(
                            ("127.0.0.1", int(address.split(":")[1])), timeout=0.2
                        ).close()
                        break
                    except OSError:
                        time.sleep(0.03)
                else:
                    raise RuntimeError("Receiver did not listen")
                yield
            finally:
                p.terminate()
                p.wait(timeout=5)
                p.stderr.close()

        with online():
            command("fixture", "-enroll", "lab.invite", "-samples", "10")
        connected = summary(fleet, device)
        start = time.monotonic()
        command("fixture", "-samples", "90", fail=True)
        with contextlib.closing(read(root / "winlock-fixture/fixture.db")) as db:
            queued = db.execute("SELECT count(*) FROM outbox").fetchone()[0]
        if queued != 90:
            raise RuntimeError("Failed to retain 90 queued records")
        # Preserve a disposable copy to simulate replay after an acknowledgment loss.
        shutil.copytree(root / "winlock-fixture", root / "retry")
        time.sleep(outage_seconds)
        with online():
            restart = time.monotonic()
            command("fixture")
            drained = time.monotonic()
            command("fixture", "-state", "retry")
            result = summary(fleet, device)
            if (
                result["samples"] != 100
                or result["internal_sequence_gaps"]
                or result["pending"]
            ):
                raise RuntimeError("Delivery reconciliation failed")
            command("receiver", "-revoke", device)
            if "403" not in command("fixture", "-samples", "1", fail=True):
                raise RuntimeError("Revocation was not enforced")
        scenarios = json.loads(command("fixture", "-evaluate"))
        for item in scenarios:
            item["exact"] = sorted(item["Observed"] or []) == sorted(
                item["Expected"] or []
            )
        result["synthetic_detection"] = scenarios
        usage = resource.getrusage(resource.RUSAGE_CHILDREN)
        result["rehearsal"] = {
            "connected_samples": connected["samples"],
            "connected_delivery_ms": connected["delivery_ms"],
            "outage_ms": round((restart - start) * 1000),
            "backlog": queued,
            "drain_ms": round((drained - restart) * 1000),
            "replayed_records": 90,
            "unique_records": 100,
            "revocation_rejected": True,
            "child_cpu_seconds": round(
                usage.ru_utime + usage.ru_stime - baseline.ru_utime - baseline.ru_stime,
                4,
            ),
            "max_child_rss_kib": usage.ru_maxrss
            if usage.ru_maxrss > baseline.ru_maxrss
            else None,
            "temporary_lab_bytes": sum(
                f.stat().st_size for f in root.rglob("*") if f.is_file()
            ),
            "sha256": {
                name: sha(BIN / name)
                for name in ["winlock-receiver", "winlock-fixture", "winlock-pilot"]
            },
        }
        return result


def render(r):
    def show(value):
        return "Unmeasured" if value is None else html.escape(str(value))

    def metric(title, value, note):
        return f"<article><span>{title}</span><b>{show(value)}</b><small>{note}</small></article>"

    def table(title, rows):
        return (
            "<section><h2>"
            + title
            + "</h2>"
            + "".join(f"<div>{k}<strong>{show(v)}</strong></div>" for k, v in rows)
            + "</section>"
        )

    lab = r.get("rehearsal")
    delay = r["delivery_ms"] or {}
    htmlout = (
        """<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>WinLock • Pilot review</title><style>
*{box-sizing:border-box}body{margin:auto;padding:36px 5%;max-width:1200px;background:#0b1320;color:#f3f8ff;font:15px/1.5 system-ui}
header,div{display:flex;align-items:center;justify-content:space-between;gap:12px}header{color:#60dbc7;font-weight:700;letter-spacing:1px}
em{color:#ffd292;background:#342b22;padding:6px 12px;border-radius:6px;font-style:normal}
h1{font-size:clamp(28px,4vw,42px);margin:32px 0 0;letter-spacing:-1px}
p,li,small,span{color:#acbfd4}p{margin-top:6px}
main,aside{display:grid;gap:14px;grid-template-columns:repeat(auto-fit,minmax(min(100%,210px),1fr));margin:22px 0}
section,article{background:#111e30;border:1px solid #263950;padding:20px;border-radius:12px;min-width:0}
aside{grid-template-columns:repeat(auto-fit,minmax(min(100%,390px),1fr))}
b{font-size:29px;color:#68e4cf;display:block;margin:8px 0}h2{font-size:18px;margin:0 0 14px}
div{padding:9px 0;border-top:1px solid #263950;color:#baccdf}strong{color:white;text-align:right}
li{margin:5px 0}footer{font-size:13px;color:#9bb3cc;overflow-wrap:anywhere}
@media print{body{background:white}*{color:black!important;background:white!important}section{break-inside:avoid}}
</style><header>WINLOCK &nbsp; / &nbsp; PILOT REVIEW<em>"""
        + show(r["decision"])
        + "</em></header>"
    )
    htmlout += (
        "<h1>"
        + ("Ubuntu delivery rehearsal" if lab else "Seven-day endpoint review")
        + "</h1>"
    )
    htmlout += "<p>" + show(r["source"]) + " · " + show(r["generated_utc"]) + "</p>"
    if lab:
        htmlout += "<p>Loopback only. The sender and receiver restarted during a short outage. The 100 transport alerts are placeholders. Rule checks use separate labeled examples. Windows, HoneyMesh and live billing were outside this drill.</p>"
    htmlout += (
        "<main>"
        + metric("Received", r["samples"], "Unique samples")
        + metric("Delivery p95", delay.get("p95"), "Milliseconds to receiver")
        + metric(
            "Sequence gaps", r["internal_sequence_gaps"], "Missing internal sequences"
        )
        + metric(
            "Coverage", str(r["hours_with_samples"]) + " / 168", "Hours with samples"
        )
        + "</main><aside>"
    )
    if lab:
        htmlout += table(
            "Recovery drill",
            [
                ("Initial online p95 (ms)", lab["connected_delivery_ms"]["p95"]),
                ("Offline interval (ms)", lab["outage_ms"]),
                ("Queued during outage", lab["backlog"]),
                ("Backlog drain (ms)", lab["drain_ms"]),
                ("Replayed after drain", lab["replayed_records"]),
                (
                    "After revocation",
                    "Rejected"
                    if lab["revocation_rejected"]
                    else "Unexpected acceptance",
                ),
            ],
        )
        htmlout += table(
            "Ubuntu test processes",
            [
                ("Total CPU seconds", lab["child_cpu_seconds"]),
                ("Peak single-process RSS (KiB)", lab["max_child_rss_kib"]),
                ("Temporary files (bytes)", lab["temporary_lab_bytes"]),
            ],
        )
        scenarios = r["synthetic_detection"]
        htmlout += table(
            "Synthetic rule checks",
            [
                (
                    "Exact rule sets",
                    f"{sum(x['exact'] for x in scenarios)} / {len(scenarios)}",
                ),
                (
                    "Unexpected alerts on quiet controls",
                    sum(bool(x["Observed"]) for x in scenarios if not x["Expected"]),
                ),
                (
                    "Missing expected rules",
                    sum(
                        len(set(x["Expected"] or []) - set(x["Observed"] or []))
                        for x in scenarios
                    ),
                ),
            ],
        )
    htmlout += table(
        "Delivery and coverage",
        [
            ("Within 30 seconds (%)", r["within_30s_pct"]),
            ("Pending at last report", r["pending"]),
            ("Clock anomalies", r["clock_anomalies"]),
            ("Recovered gaps ≥ 90s", r["heartbeat_silences_90s"]),
            ("Longest recovered gap (s)", r["longest_recovered_silence_seconds"]),
            ("Partial / truncated", f"{r['partial']} / {r['truncated']}"),
        ],
    )
    htmlout += table(
        "Detection review",
        [
            ("Alert samples", r["alert_samples"]),
            ("Unreviewed", r["unreviewed_samples"]),
            ("Benign / confirmed", f"{r['benign_samples']} / {r['confirmed_samples']}"),
            ("Benign share of reviewed (%)", r["benign_pct_of_reviewed"]),
            ("Saved HoneyMesh matches", r["matched_samples_saved"]),
        ],
    )
    if not lab:
        htmlout += table(
            "Windows agent",
            [
                ("CPU (% of one core)", r["cpu_pct_one_core"]),
                (
                    "Peak sampled working set (bytes)",
                    (r["working_set_bytes"] or {}).get("max"),
                ),
                ("Peak database size (bytes)", (r["database_bytes"] or {}).get("max")),
                ("Collector drops", r["collector_drops"]),
                ("Collector gaps", r["collector_gaps"]),
            ],
        )
    htmlout += (
        "</aside><section><h2>Before expansion</h2><ul>"
        + "".join("<li>" + show(reason) + "</li>" for reason in r["review_reasons"])
        + "</ul><p>Operator review and explicit approval are required. No device was added by this report.</p></section>"
    )
    return (
        htmlout
        + "<footer><p>Delivery measures observation to receiver acceptance, including queued samples. A benign disposition describes a reviewed sample, not a population false-positive rate.</p></footer></html>"
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["demo", "report"])
    p.add_argument("--fleet", type=Path, default=Path("winlock-state/fleet.db"))
    p.add_argument(
        "--outage-seconds",
        type=int,
        default=1,
        help="demo outage duration, 1 to 1800 seconds",
    )
    p.add_argument("--device")
    p.add_argument("--cases", type=Path)
    p.add_argument(
        "--out", type=Path, required=True, help="new private report directory"
    )
    a = p.parse_args()
    if a.mode == "report" and not a.device:
        p.error("report requires --device")
    if a.mode == "demo" and (a.device or a.cases):
        p.error("demo uses only temporary fixture evidence")
    os.umask(0o077)
    if a.out.exists():
        p.error("choose a new report directory")
    if not 1 <= a.outage_seconds <= 1800:
        p.error("outage must be 1 to 1800 seconds")
    r = (
        demo(a.outage_seconds)
        if a.mode == "demo"
        else summary(a.fleet, a.device, a.cases)
    )
    a.out.mkdir(mode=0o700)
    (a.out / "report.json").write_text(json.dumps(r, indent=2) + "\n")
    (a.out / "report.html").write_text(render(r))
    (a.out / "SHA256SUMS").write_text(
        "".join(
            f"{sha(a.out / name)}  {name}\n" for name in ["report.json", "report.html"]
        )
    )
    if a.mode == "demo" and a.outage_seconds >= 90 and not r["heartbeat_silences_90s"]:
        raise SystemExit("Expected a recorded outage")
    if a.mode == "demo" and not all(x["exact"] for x in r["synthetic_detection"]):
        raise SystemExit("Detection regression. Inspect report.json")
    print(
        r["source"],
        "·",
        r["samples"],
        "samples ·",
        r["decision"],
        "·",
        a.out / "report.html",
    )


if __name__ == "__main__":
    main()
