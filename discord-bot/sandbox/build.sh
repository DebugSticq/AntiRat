#!/usr/bin/env bash
# Builds the two sandbox images. Run on the bot server (Linux + Docker). Needs internet during the build only.
#   ./build.sh                 Minecraft 26.3
#   MC_VERSION=26.3 FULL_ASSETS=1 ./build.sh   (with sounds/languages, ~500 MB more)
set -euo pipefail
cd "$(dirname "$0")"
docker build -t antirat-sandbox-sinkhole:latest sinkhole
docker build -t antirat-sandbox-runner:latest --label antirat.mc="${MC_VERSION:-26.3}" \
  --build-arg MC_VERSION="${MC_VERSION:-26.3}" --build-arg FULL_ASSETS="${FULL_ASSETS:-0}" runner
echo "Done. Test with:  python3 -m sandbox.orchestrator /path/to/mod.jar --runtime runsc"
