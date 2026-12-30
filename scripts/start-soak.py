"""Start an isolated WinLock lab with bounded checkpoints for one 24-hour run."""

import os
import subprocess
import time
from pathlib import Path


def aws(*args):
    return subprocess.check_output(
        ["aws", *args, "--region", "us-east-1", "--output", "text", "--no-cli-pager"],
        text=True,
    ).strip()


out = Path("bin/aws-lab")
if not os.environ.get("AWS_PROFILE") or (out / "stack-id").exists():
    raise SystemExit("Choose a lab profile and archive the previous lab state first")
out.mkdir(parents=True, exist_ok=True)
template = Path("scripts/windows-lab.yaml").read_text()
assert template.count("Action: s3:GetObject") == 1 and template.count("PT90M") == 1
template = (
    template.replace(
        "Action: s3:GetObject",
        """Action: cloudformation:SignalResource
                Resource: !Ref 'AWS::StackId'
              - Effect: Allow
                Action: s3:GetObject""",
    )
    .replace("PT90M", "PT12H")
    .replace("90 minutes", "12 hours")
)
for name, prior in [("SecondWindow", "Deadline"), ("LastWindow", "SecondWindow")]:
    template += f"""
  {name}:
    Type: AWS::CloudFormation::WaitCondition
    DependsOn: {prior}
    CreationPolicy:
      ResourceSignal: {{Count: 1, Timeout: PT12H}}
"""
path = out / "soak.yaml"
path.write_text(template)
ami = aws(
    "ssm",
    "get-parameter",
    "--name",
    "/aws/service/ami-windows-latest/Windows_Server-2025-English-Full-Base",
    "--query",
    "Parameter.Value",
)
if (
    aws(
        "ec2",
        "describe-images",
        "--image-ids",
        ami,
        "--owners",
        "amazon",
        "--query",
        "Images[0].Architecture",
    )
    != "x86_64"
):
    raise SystemExit("Unexpected image")
name = "winlock-lab-soak-" + time.strftime("%Y%m%d%H%M%S", time.gmtime())
(out / "stack").write_text(name)
stack = aws(
    "cloudformation",
    "create-stack",
    "--stack-name",
    name,
    "--template-body",
    "file://" + str(path),
    "--parameters",
    "ParameterKey=Image,ParameterValue=" + ami,
    "--capabilities",
    "CAPABILITY_IAM",
    "--timeout-in-minutes",
    "1620",
    "--on-failure",
    "DELETE",
    "--tags",
    "Key=Project,Value=WinLock",
    "--query",
    "StackId",
)
(out / "stack-id").write_text(stack)
print(name, ami)
