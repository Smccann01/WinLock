"""Manage a single disposable Windows lab from the WinLock checkout."""

import hashlib
import json
import pathlib
import subprocess
import sys
import time
import uuid
import zipfile

P = pathlib.Path
out = P("bin/aws-lab")
stack = (out / "stack-id").read_text().strip()
if ":stack/winlock-lab-" not in stack:
    raise SystemExit("Expected a WinLock lab stack ARN")


def aws(service, cmd, *args):
    raw = subprocess.check_output(
        [
            "aws",
            service,
            cmd,
            *args,
            "--region",
            "us-east-1",
            "--output",
            "json",
            "--no-cli-pager",
        ]
    )
    return json.loads(raw) if raw.strip() else {}


def resources():
    rows = aws("cloudformation", "list-stack-resources", "--stack-name", stack)[
        "StackResourceSummaries"
    ]
    return {r["LogicalResourceId"]: r.get("PhysicalResourceId") for r in rows}


def send(instance, script, timeout=300):
    params = {
        "commands": ["$ErrorActionPreference='Stop'\n" + script],
        "executionTimeout": [str(timeout)],
    }
    cmd = aws(
        "ssm",
        "send-command",
        "--instance-ids",
        instance,
        "--document-name",
        "AWS-RunPowerShellScript",
        "--parameters",
        json.dumps(params),
        "--timeout-seconds",
        "60",
    )["Command"]["CommandId"]
    print(cmd, flush=True)
    for _ in range(timeout // 4 + 20):
        time.sleep(4)
        result = aws(
            "ssm", "list-command-invocations", "--command-id", cmd, "--details"
        )["CommandInvocations"]
        if result and result[0]["Status"] not in ("Pending", "InProgress", "Delayed"):
            r = aws(
                "ssm",
                "get-command-invocation",
                "--command-id",
                cmd,
                "--instance-id",
                instance,
            )
            log = r["StandardOutputContent"] + r["StandardErrorContent"]
            (out / (cmd + ".log")).write_text(log)
            print(log, flush=True)
            if r["Status"] != "Success":
                raise SystemExit(r["Status"])
            return
    raise SystemExit("Command timed out")


def pack():
    with zipfile.ZipFile(
        out / "lab.zip", "w", zipfile.ZIP_DEFLATED, compresslevel=2
    ) as z:
        for name in (
            "control",
            "dashboard",
            "setup",
            "lab",
            "activity",
            "evidence",
            "inbox",
            "operations",
            "exchange",
            "telemetry",
            "watch",
        ):
            p = out / "tests" / (name + ".test.exe")
            z.write(p, p.name)
        z.write(out / "tests/receiver.exe", "receiver.exe")
        z.write("bin/baseline/WinLock-Setup.exe", "baseline.exe")
        for p in ["WinLock-Setup.exe", "inventory-windows.json", "manifest.json"]:
            z.write("bin/" + p, p)
        z.write("scripts/Test-WinLock.ps1", "Test-WinLock.ps1")
        z.write("scripts/Set-WinLockAudit.ps1", "Set-WinLockAudit.ps1")


if __name__ == "__main__":
    op = sys.argv[1]
    if op == "pack":
        pack()
        sys.exit()
    res = resources()
    instance = res.get("Windows")
    bucket = res.get("Transfer")
    if op == "status":
        print(
            aws(
                "cloudformation",
                "describe-stack-events",
                "--stack-name",
                stack,
                "--query",
                "StackEvents[:6].[LogicalResourceId,ResourceStatus,ResourceStatusReason]",
            )
        )
        if instance:
            print(
                instance,
                aws(
                    "ssm",
                    "describe-instance-information",
                    "--filters",
                    "Key=InstanceIds,Values=" + instance,
                    "--query",
                    "InstanceInformationList[].[PingStatus,PlatformName,AgentVersion]",
                ),
            )
    elif op == "test":
        for stage in sys.argv[2:]:
            if stage not in (
                "unit",
                "install",
                "observe",
                "review",
                "management",
                "incidents",
                "audit",
                "delivery",
                "reboot",
                "firewall",
                "rollback",
                "remove",
            ):
                raise ValueError(stage)
            print(stage, flush=True)
            send(
                instance,
                f"$env:WINLOCK_TEST_STAGE='{stage}'\n"
                f"$env:WINLOCK_TEST_RUN='{uuid.uuid4().hex}'\n"
                + P("scripts/windows-lab-tests.ps1").read_text(),
                600 if stage in ("audit","reboot") else 480 if stage == "incidents" else 300,
            )
    elif op == "send":
        send(instance, sys.stdin.read(), int(sys.argv[2]) if len(sys.argv) > 2 else 300)
    elif op == "transfer":
        path = out / "lab.zip"
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        aws(
            "s3api",
            "put-object",
            "--bucket",
            bucket,
            "--key",
            "lab.zip",
            "--body",
            str(path),
            "--server-side-encryption",
            "AES256",
        )
        try:
            send(
                instance,
                rf"""
New-Item -ItemType Directory -Force C:\WinLockLab | Out-Null
cd C:\WinLockLab
Import-Module AWS.Tools.S3
Read-S3Object -BucketName '{bucket}' -Key lab.zip -File C:\WinLockLab\lab.zip -Region us-east-1 | Out-Null
if ((Get-FileHash lab.zip).Hash -ne '{sha}') {{ throw 'Unexpected package' }}
Expand-Archive lab.zip -DestinationPath . -Force
.\WinLock-Setup.exe verify-package
if ($LASTEXITCODE) {{throw 'Bad payload'}}
""",
                540,
            )
        finally:
            aws("s3api", "delete-object", "--bucket", bucket, "--key", "lab.zip")
    elif op == "cleanup":
        if bucket:
            aws("s3api", "delete-object", "--bucket", bucket, "--key", "lab.zip")
        aws("cloudformation", "delete-stack", "--stack-name", stack)
        aws("cloudformation", "wait", "stack-delete-complete", "--stack-name", stack)
        print("Stack deleted")
    else:
        raise SystemExit("Expected pack, status, transfer, test, send or cleanup")
