#!/usr/bin/env bash
# Isolated session/config; never writes the user's KDE settings.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
VERSION="${KDE_TEST_VERSION:-5}"
[[ "$VERSION" == 5 || "$VERSION" == 6 ]]
cmake -S "$ROOT/scripts/tests/kde-probe" -B "$WORK/build" -DKDE_VERSION="$VERSION"
cmake --build "$WORK/build" -j2
if [[ $# -eq 1 ]]; then
  BIN="$(realpath "$1")"
else
  (cd "$ROOT" && cargo test --locked -p bratsk-platform --test kde --no-run --message-format=json) > "$WORK/build.json"
  BIN="$(python3 - "$WORK/build.json" <<'PY'
import json,sys
items=[json.loads(s) for s in open(sys.argv[1])]
bins=[i['executable'] for i in items if i.get('executable') and i.get('target',{}).get('name')=='kde']
assert len(bins)==1
print(bins[0])
PY
)"
fi
export XDG_CONFIG_HOME="$WORK/config" XDG_CONFIG_DIRS="$WORK/defaults" XDG_DATA_HOME="$WORK/data" XDG_CACHE_HOME="$WORK/cache" XDG_RUNTIME_DIR="$WORK/runtime"
mkdir -p "$XDG_CONFIG_HOME" "$XDG_CONFIG_DIRS"
mkdir -m 700 "$XDG_RUNTIME_DIR"
export LC_ALL=C.UTF-8
export XDG_CURRENT_DESKTOP=KDE KDE_SESSION_VERSION="$VERSION" BRATSK_KDE_TEST_ISOLATED=1
export BRATSK_KDE_PROBE="$WORK/build/kde-probe"
dbus-run-session -- "$BIN" --ignored --exact kde_integration --nocapture
