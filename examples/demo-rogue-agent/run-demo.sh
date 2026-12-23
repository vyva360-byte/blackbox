#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# BLACKBOX rogue-agent rescue demo — macOS / Linux wrapper around run-demo.ps1.
set -euo pipefail
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if ! command -v pwsh >/dev/null 2>&1; then
  echo "BLACKBOX demo: PowerShell 7 (pwsh) is required. Install it from https://aka.ms/powershell" >&2
  exit 1
fi
exec pwsh -NoLogo -NoProfile -File "$DIR/run-demo.ps1" "$@"
