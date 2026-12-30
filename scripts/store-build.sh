#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(cat VERSION)
mkdir -p bin
python3 -B scripts/test_store_package.py
target=$(mktemp -d "$PWD/bin/storebuild.XXXXXXXX")
echo "Staging in $target"
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0
mkdir -p "$target/src/cmd/dashboard/dist" "$target/package"
cp go.mod go.sum "$target/src/"
cp -R internal "$target/src/"
for name in agent control dashboard; do
  mkdir -p "$target/src/cmd/$name"
  cp "cmd/$name/"*.go "$target/src/cmd/$name/"
done
cp cmd/dashboard/dist/index.html "$target/src/cmd/dashboard/dist/"
(
  cd ui
  node_modules/.bin/tsc --noEmit
  node_modules/.bin/esbuild main.tsx --bundle --minify --define:WINLOCK_STORE=true --outfile="$target/src/cmd/dashboard/dist/app.js"
)
(
  cd "$target/src"
  for name in agent control dashboard; do
    flags="-s -w -X main.version=$version"
    if [[ "$name" = dashboard ]]; then flags="-H windowsgui $flags"; fi
    go build -buildvcs=false -trimpath -tags production,winlockstore -ldflags "$flags" -o "$target/package/$name.exe" "./cmd/$name"
  done
)
python3 scripts/store-package.py "$target/package"
