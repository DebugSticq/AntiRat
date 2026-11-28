#!/usr/bin/env bash
# Builds the sandbox images. Run on the host (Linux + Docker). Needs internet during the build only.
#   ./build.sh                                   Minecraft 26.3 and 26.1.2
#   MC_VERSIONS="26.3 26.2 26.1.2" ./build.sh    choose the versions (first = default)
# Assets (textures, sounds, languages) are included - Minecraft 26.x needs them (~600 MB per version).
# The sandbox picks the image that matches the "minecraft" dependency in the mod's fabric.mod.json.
set -euo pipefail
cd "$(dirname "$0")"
docker build -t antirat-sandbox-sinkhole:latest sinkhole
VERSIONS="${MC_VERSIONS:-${MC_VERSION:-26.3 26.1.2}}"
DEFAULT=""
for v in $VERSIONS; do
  echo "==> Minecraft $v"
  docker build -t "antirat-sandbox-runner:$v" --label antirat.mc="$v" \
    --build-arg MC_VERSION="$v" runner
  [ -z "$DEFAULT" ] && DEFAULT="$v"
done
docker tag "antirat-sandbox-runner:$DEFAULT" antirat-sandbox-runner:latest
echo "Done. Test with:  python3 -m sandbox.orchestrator /path/to/mod.jar --runtime runsc"
