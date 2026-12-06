#!/usr/bin/env bash
# Проверка в отдельной базе dconf и D-Bus; текущий рабочий стол не изменяется.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if [[ $# -eq 1 ]]; then
  BIN="$(realpath "$1")"
else
  (cd "$ROOT" && cargo test --locked -p bratsk-platform --test gnome --no-run --message-format=json) > "$WORK/build.json"
  BIN="$(python3 - "$WORK/build.json" <<'PY'
import json,sys
items=[json.loads(s) for s in open(sys.argv[1])]
bins=[i['executable'] for i in items if i.get('executable') and i.get('target',{}).get('name')=='gnome']
assert len(bins)==1
print(bins[0])
PY
)"
fi
"$BIN" --list | grep -Fx 'gnome_integration: test' >/dev/null
export XDG_CONFIG_HOME="$WORK/config" XDG_DATA_HOME="$WORK/data" XDG_CACHE_HOME="$WORK/cache" XDG_RUNTIME_DIR="$WORK/runtime"
mkdir -m 700 "$XDG_RUNTIME_DIR"
export XDG_CURRENT_DESKTOP=GNOME GSETTINGS_BACKEND=dconf BRATSK_GNOME_TEST_ISOLATED=1
# Собственный профиль исключает пользовательские/административные dconf-базы хоста.
printf 'user-db:user\n' > "$WORK/profile"
export DCONF_PROFILE="$WORK/profile"
dbus-run-session -- "$BIN" --ignored --exact gnome_integration --nocapture
