#!/usr/bin/env bash
set -euo pipefail
DEB_SRC="${1:-../../arcadia-cli/orchestrator-bridge}"
cp "$DEB_SRC"/../arcadia-orchestrator_*_amd64.deb config/packages.chroot/
