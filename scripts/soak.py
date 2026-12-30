"""Submit and collect the bounded Windows soak via Systems Manager."""

import json
import runpy
import sys
from pathlib import Path

lab = runpy.run_path("scripts/windows-lab.py")
out = lab["out"]
aws = lab["aws"]
stack = lab["stack"]
name = stack.split("/")[1]
if not name.startswith("winlock-lab-soak-"):
    raise SystemExit("Expected the dedicated soak stack")
job = out / "soak-job.json"
op = sys.argv[1]
if op in ("preview", "start"):
    if job.exists():
        raise SystemExit("Existing soak job found")
    instance = lab["resources"]()["Windows"]
    script = (
        f"$env:WINLOCK_SOAK_STACK='{name}'\n"
        + Path("scripts/windows-soak.ps1").read_text()
    )
    if op == "preview":
        lab["send"](instance, "$env:WINLOCK_SHORT_RUN='yes'\n" + script, 420)
    else:
        state = aws("cloudformation", "describe-stacks", "--stack-name", stack)[
            "Stacks"
        ][0]
        if (
            state["StackStatus"] != "CREATE_IN_PROGRESS"
            or state["TimeoutInMinutes"] != 1620
        ):
            raise SystemExit("Unexpected deadline")
        params = {"commands": [script], "executionTimeout": ["90000"]}
        with job.open("x") as handle:
            command = aws(
                "ssm",
                "send-command",
                "--instance-ids",
                instance,
                "--document-name",
                "AWS-RunPowerShellScript",
                "--timeout-seconds",
                "120",
                "--comment",
                "WinLock 24 hour validation",
                "--parameters",
                json.dumps(params),
            )["Command"]
            json.dump(
                {
                    "stack": stack,
                    "instance": instance,
                    "command": command["CommandId"],
                    "started": command["RequestedDateTime"],
                },
                handle,
                indent=2,
            )
            print(command["CommandId"], command["RequestedDateTime"])
elif op == "result":
    ref = json.loads(job.read_text())
    r = aws(
        "ssm",
        "get-command-invocation",
        "--instance-id",
        ref["instance"],
        "--command-id",
        ref["command"],
    )
    print(r["Status"])
    if r["Status"] in ("InProgress", "Pending", "Delayed"):
        lab["send"](
            ref["instance"], r"Get-Content C:\WinLockLab\soak-summary.json -Raw"
        )
    else:
        (out / "soak-completed.json").write_text(json.dumps(r, indent=2))
        print(r["StandardOutputContent"], r["StandardErrorContent"])
        if r["Status"] != "Success":
            sys.exit(1)
else:
    raise SystemExit("Use preview, start or result")
