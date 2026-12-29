#!/usr/bin/env bash
# Изолированный keyring; не использует хранилище паролей пользователя.
# Можно передать готовый Rust test binary для запуска в контейнере без Rust.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if [[ $# -eq 1 ]]; then
  BIN="$(realpath "$1")"
else
  (cd "$ROOT" && cargo test --locked -p bratsk-app --test credentials_linux --no-run --message-format=json) > "$WORK/build.json"
  BIN="$(python3 - "$WORK/build.json" <<'PY'
import json, sys
artifacts = [json.loads(line) for line in open(sys.argv[1])]
binaries = [a['executable'] for a in artifacts if a.get('reason') == 'compiler-artifact' and a.get('target', {}).get('name') == 'credentials_linux' and a.get('executable')]
assert len(binaries) == 1, binaries
print(binaries[0])
PY
)"
fi
"$BIN" --list | grep -Fx "secret_service_integration: test" >/dev/null
export XDG_DATA_HOME="$WORK/data" XDG_CONFIG_HOME="$WORK/config" XDG_CACHE_HOME="$WORK/cache" XDG_RUNTIME_DIR="$WORK/runtime"
mkdir -m 700 "$XDG_RUNTIME_DIR"
export BRATSK_SECRET_TEST_KEY="Bratsk/тест-$(basename "$WORK")"
# Каждый этап — новый D-Bus, новый процесс приложения и новый процесс keyring.
# Одинаковый XDG_DATA_HOME позволяет проверить сохранение на диске после перезапуска.
for phase in write replace delete locked after-lock repeat no-default; do
  printf "Secret Service phase: %s\n" "$phase"
  export BRATSK_SECRET_TEST_PHASE="$phase"
  dbus-run-session -- bash -c '
    set -euo pipefail
    gnome-keyring-daemon --foreground --unlock --components=secrets < <(printf %s bratsk-integration-fixture) >"$2/keyring.log" 2>&1 &
    pid=$!
    trap '\''kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true'\'' EXIT
    if ! timeout 15 gdbus wait --session org.freedesktop.secrets; then
      cat "$2/keyring.log" >&2; exit 1
    fi
    "$1" --ignored --exact secret_service_integration --nocapture
  ' _ "$BIN" "$WORK"
done
BRATSK_SECRET_TEST_PHASE=unavailable DBUS_SESSION_BUS_ADDRESS="unix:path=$WORK/missing-bus" \
  "$BIN" --ignored --exact secret_service_integration --nocapture
