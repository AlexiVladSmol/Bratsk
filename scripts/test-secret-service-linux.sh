#!/usr/bin/env bash
# Изолированный keyring; не использует хранилище паролей пользователя.
# Можно передать готовые Rust test binary для запуска в контейнере без Rust:
# credentials_linux и, вторым аргументом, secret_service_write_recovery.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BIN=""
RECOVERY_BIN=""
case $# in
  0)
    (cd "$ROOT" && cargo test --locked -p bratsk-app \
      --test credentials_linux --test secret_service_write_recovery \
      --no-run --message-format=json) > "$WORK/build.json"
    mapfile -t BINARIES < <(python3 - "$WORK/build.json" <<'PY'
import json
import sys

names = ("credentials_linux", "secret_service_write_recovery")
binaries = {name: [] for name in names}
with open(sys.argv[1], encoding="utf-8") as stream:
    for line in stream:
        try:
            artifact = json.loads(line)
        except json.JSONDecodeError:
            continue
        if artifact.get("reason") != "compiler-artifact":
            continue
        name = artifact.get("target", {}).get("name")
        executable = artifact.get("executable")
        if name in binaries and executable:
            binaries[name].append(executable)
for name in names:
    assert len(binaries[name]) == 1, (name, binaries[name])
print("\n".join(binaries[name][0] for name in names))
PY
)
    if [[ ${#BINARIES[@]} -ne 2 ]]; then
      echo "Не удалось определить тестовые бинарники Secret Service" >&2
      exit 1
    fi
    BIN="${BINARIES[0]}"
    RECOVERY_BIN="${BINARIES[1]}"
    ;;
  1)
    BIN="$(realpath "$1")"
    ;;
  2)
    BIN="$(realpath "$1")"
    RECOVERY_BIN="$(realpath "$2")"
    ;;
  *)
    echo "Использование: $0 [credentials_linux_bin [secret_service_write_recovery_bin]]" >&2
    exit 2
    ;;
esac
"$BIN" --list | grep -Fx "secret_service_integration: test" >/dev/null
if [[ -n "$RECOVERY_BIN" ]]; then
  "$RECOVERY_BIN" --list | grep -Fx "write_failure_confirms_state_without_blind_rewrite: test" >/dev/null
fi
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

# Проверка восстановления соединения и подтверждения записи. Тест сам поднимает
# приватные D-Bus и keyring; на всякий случай он получает заведомо недоступный
# внешний адрес, отдельные XDG-каталоги и только синтетические данные.
if [[ -z "$RECOVERY_BIN" ]]; then
  echo "Secret Service write recovery: пропущено (бинарник не передан)" >&2
else
  missing=()
  for tool in dbus-daemon gdbus timeout gnome-keyring-daemon python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      missing+=("$tool")
    fi
  done
  if (( ${#missing[@]} == 0 )) && ! python3 -c '
import gi
gi.require_version("Gio", "2.0")
gi.require_version("GLib", "2.0")
from gi.repository import Gio, GLib  # noqa: F401
' >/dev/null 2>&1; then
    missing+=("python3-gi")
  fi
  if (( ${#missing[@]} > 0 )); then
    printf 'Secret Service write recovery: пропущено (нет: %s)\n' "${missing[*]}" >&2
  else
    printf "Secret Service write recovery\n"
    mkdir -p \
      "$WORK/recovery-home" "$WORK/recovery-data" "$WORK/recovery-config" \
      "$WORK/recovery-cache" "$WORK/recovery-runtime" "$WORK/recovery-tmp"
    chmod 700 "$WORK/recovery-runtime"
    timeout --kill-after=5 120 \
      env -u BRATSK_SECRET_TEST_KEY -u BRATSK_SECRET_TEST_PHASE \
        DBUS_SESSION_BUS_ADDRESS="unix:path=$WORK/recovery-no-bus" \
        HOME="$WORK/recovery-home" \
        XDG_DATA_HOME="$WORK/recovery-data" \
        XDG_CONFIG_HOME="$WORK/recovery-config" \
        XDG_CACHE_HOME="$WORK/recovery-cache" \
        XDG_RUNTIME_DIR="$WORK/recovery-runtime" \
        TMPDIR="$WORK/recovery-tmp" \
        "$RECOVERY_BIN" --ignored --exact write_failure_confirms_state_without_blind_rewrite \
        --nocapture --test-threads=1
  fi
fi
