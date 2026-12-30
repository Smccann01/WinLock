"""Build only from named inputs. Keep generated metadata and signatures out of source."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
os.chdir(ROOT)
OUT = Path("bin")
OUT.mkdir(exist_ok=True)
VERSION = Path("VERSION").read_text().strip()
WINDOWS = ["agent.exe", "dashboard.exe", "control.exe"]
LINUX = ["winlock-console", "winlock-receiver", "winlock-fixture"]
DOCS = [Path("README.md"), Path("VERSION"), *sorted(Path("docs").glob("*.md"))]


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    path.write_bytes((json.dumps(value, indent=2, sort_keys=True) + "\n").encode())


def sign(path):
    if args.publisher:
        receipts = OUT / "receipts"
        receipts.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=OUT) as stage:
            signed = Path(stage) / path.name
            receipt = json.loads(subprocess.check_output([
                args.publisher, "sign", path, signed, "--sha256", digest(path)
            ]))
            if receipt["inputSha256"] != digest(path) or receipt["sha256"] != digest(signed):
                raise ValueError("Publisher receipt mismatch")
            run(args.publisher, "verify", signed)
            write_json(receipts / (path.name + ".json"), receipt)
            signed.replace(path)
        return
    if not args.sign:
        return
    cert = os.environ["WINLOCK_CERT_SHA1"]
    timestamp = os.environ["WINLOCK_TIMESTAMP_URL"]
    if not re.fullmatch(r"[a-fA-F0-9]{40}", cert) or not timestamp.startswith("https://"):
        raise ValueError("Set certificate thumbprint and HTTPS timestamp URL")
    tool = os.environ.get("WINLOCK_SIGNTOOL", "signtool.exe")
    run(tool, "sign", "/sha1", cert, "/fd", "SHA256", "/tr", timestamp, "/td", "SHA256", path)
    run(tool, "verify", "/pa", "/all", "/v", path)


def windows():
    if args.sign and os.name != "nt":
        raise SystemExit("Signing requires a Windows signing host")
    env = dict(os.environ, GOOS="windows", GOARCH="amd64", CGO_ENABLED="0")
    def build(target, package, flags):
        run("go", "build", "-trimpath", "-tags", "production", "-ldflags", flags,
            "-o", target, "./cmd/" + package, env=env)
        sign(target)

    for name in WINDOWS:
        flags = "-H windowsgui -X main.version=" + VERSION if name == "dashboard.exe" else ""
        if name == "control.exe":
            flags = "-X main.version=" + VERSION
        build(OUT / name, name[:-4], flags)

    inputs = [OUT / name for name in WINDOWS] + [Path("policy.json"), Path("canary.txt")]
    manifest = OUT / "manifest.json"
    write_json(manifest, {"Schema": 1, "Version": VERSION, "Files": {p.name: digest(p) for p in inputs}})
    setup = OUT / "WinLock-Setup.exe"
    payload = Path("cmd/setup/payload")
    if {p.name for p in payload.iterdir()} != {"NOTICE"}:
        raise SystemExit("Unexpected files in setup payload. Check interrupted builds.")
    generated = []
    try:
        for p in [*inputs, manifest]:
            target = payload / p.name
            generated.append(target)
            shutil.copyfile(p, target)
        flags = "-X main.manifestID=" + digest(manifest)
        build(setup, "setup", flags)
        if os.name == "nt":
            run(setup.resolve(), "verify-package")
        else:
            run("go", "run", "-ldflags", flags, "./cmd/setup", "verify-package")
    finally:
        for path in generated:
            path.unlink(missing_ok=True)
    binaries = [*WINDOWS, setup.name]
    inventory(binaries, "windows")
    with zipfile.ZipFile(OUT / "WinLock-windows-amd64.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for path in [setup, manifest, OUT / "inventory-windows.json", Path("install.cmd"), Path("scripts/Test-WinLock.ps1"), Path("scripts/Set-WinLockAudit.ps1"), *DOCS]:
            z.write(path, path.name if path.parent in (OUT, Path("scripts")) else path)
    return [*binaries, "manifest.json", "inventory-windows.json", "WinLock-windows-amd64.zip"]


def inventory(binaries, platform):
    modules = {}
    for name in binaries:
        lines = subprocess.check_output(["go", "version", "-m", OUT / name], text=True).splitlines()
        modules[name] = {"sha256": digest(OUT / name), "go": lines[0].split()[-1],
                         "modules": [line.strip().split()[1:] for line in lines if line.startswith("\tdep\t")]}
    lock = json.loads(Path("ui/package-lock.json").read_text())
    packages = {k: {field: v.get(field) for field in ("version", "license", "integrity")}
                for k, v in lock["packages"].items() if k and not v.get("dev")}
    write_json(OUT / ("inventory-" + platform + ".json"),
               {"version": VERSION, "authenticode": bool((args.sign or args.publisher) and platform == "windows"),
                "binaries": modules, "frontend": packages})


def ubuntu():
    inventory(LINUX, "ubuntu")
    assets = [OUT / n for n in ["REVISION", "SOURCE.sha256", "inventory-ubuntu.json"]]
    with tarfile.open(OUT / "WinLock-ubuntu-amd64.tar.gz", "w:gz") as archive:
        for p in [*DOCS, *assets, *(OUT / n for n in [*LINUX,"winlock-pilot"])]:
            archive.add(p, arcname=p.name if p.parent == OUT else str(p))
    deb = f"winlock-tools_{VERSION}_amd64.deb"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for folder in ["usr/bin", "usr/share/doc/winlock-tools/docs", "DEBIAN"]:
            (root / folder).mkdir(parents=True)
        root.chmod(0o755)
        for name in [*LINUX, "winlock-pilot"]:
            shutil.copy(OUT / name, root / "usr/bin")
        for p in [*DOCS, *assets]:
            shutil.copy(p, root / "usr/share/doc/winlock-tools" / (p.name if p.parent == OUT else p))
        (root / "DEBIAN/control").write_text(
            f"Package: winlock-tools\nVersion: {VERSION}\nArchitecture: amd64\nDepends: python3 (>= 3.11)\n"
            "Maintainer: WinLock Team <maintainer@winlock.invalid>\n"
            "Description: WinLock local console, receiver, pilot review and simulation tools\n")
        run("dpkg-deb", "--root-owner-group", "-Zgzip", "--build", root, OUT / deb)
    return [*LINUX, "winlock-pilot", "inventory-ubuntu.json", deb, "WinLock-ubuntu-amd64.tar.gz",
            "WinLock-Lab.html", "REVISION", "SOURCE.sha256"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate", action="store_true", help="Keep an unsigned Windows pilot in its own version directory")
    parser.add_argument("--windows-only", action="store_true")
    signing = parser.add_mutually_exclusive_group()
    signing.add_argument("--sign", action="store_true")
    signing.add_argument("--publisher", type=Path, help="Verified windows-publisher launcher")

    parser.add_argument("--ci-baseline", action="store_true")
    args = parser.parse_args()
    if args.publisher:
        if not re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+",VERSION): parser.error("Invalid version")
        if not args.windows_only:
            parser.error("use --windows-only for publisher staging")
        OUT = OUT / ("signed-" + VERSION)
        OUT.mkdir(exist_ok=False)
    if args.ci_baseline:
        if not args.windows_only or args.sign or args.publisher:
            parser.error("baseline is only for unsigned Windows lifecycle tests")
        VERSION = "0.0.1"
        OUT = OUT / "baseline"
        OUT.mkdir(exist_ok=True)
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2}", VERSION):
        raise ValueError("VERSION must be major.minor.patch")
    if args.candidate:
        if not args.windows_only or args.sign or args.publisher or args.ci_baseline:
            parser.error("candidate requires an unsigned --windows-only build")
        OUT = OUT / ("candidate-" + VERSION)
        OUT.mkdir(exist_ok=True)
    names = windows()
    if not args.windows_only:
        names += ubuntu()
    sums = OUT / ("SHA256SUMS.windows" if args.windows_only else "SHA256SUMS")
    sums.write_bytes("".join(f"{digest(OUT / name)}  {name}\n" for name in names).encode())
    print("Built WinLock", VERSION, "·", sums)
