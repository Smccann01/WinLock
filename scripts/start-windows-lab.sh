#!/usr/bin/env bash
# One disposable Windows runner in the current AWS profile. Run at repo root.
set -eu
: "${AWS_PROFILE:?Select the intended AWS lab profile first}"
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
out=bin/aws-lab
mkdir -p "$out/tests"
if test -s "$out/stack-id"; then
  echo "Existing lab state in $out. Verify deletion before archiving that directory." >&2
  exit 1
fi
(cd bin && sha256sum --check --quiet SHA256SUMS)
for pkg in cmd/control cmd/dashboard cmd/setup cmd/lab internal/activity internal/evidence internal/inbox internal/operations internal/exchange internal/telemetry internal/watch; do
  GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go test -c -tags production -o "$out/tests/${pkg#*/}.test.exe" "./$pkg"
done
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$out/tests/receiver.exe" ./cmd/receiver
python3 scripts/release.py --windows-only --ci-baseline
image=$(aws ssm get-parameter --name /aws/service/ami-windows-latest/Windows_Server-2025-English-Full-Base --query Parameter.Value --output text)
test "$(aws ec2 describe-images --image-ids "$image" --owners amazon --query 'Images[0].Architecture' --output text)" = x86_64
name=winlock-lab-$(date -u +%Y%m%d%H%M%S)
echo "$name" >"$out/stack"
aws cloudformation create-stack --stack-name "$name" --template-body file://scripts/windows-lab.yaml \
  --parameters ParameterKey=Image,ParameterValue="$image" --capabilities CAPABILITY_IAM \
  --timeout-in-minutes 110 --on-failure DELETE --tags Key=Project,Value=WinLock \
  --query StackId --output text >"$out/stack-id"
echo "Created $name. Run python3 scripts/windows-lab.py cleanup after testing."
python3 scripts/windows-lab.py pack
