#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
target="$(realpath "$1")"
[[ "$target" == "$root"/bin/storebuild.* && -f "$target/src/cmd/dashboard/dist/app.js" ]]
cd "$target/src"
grep -q 'WinLockStoreCtl.exe' cmd/dashboard/dist/app.js
mkdir -p bin
for suite in admin desktop center response arm shadow policy inbox watch manage; do
  echo "Suite $suite"
  node "$root/ui/$suite-check.cjs"
done
