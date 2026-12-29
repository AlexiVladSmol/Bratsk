#!/usr/bin/env bash
# Изолированный keyring; не использует хранилище паролей пользователя.
# Можно передать готовый Rust test binary для запуска в контейнере без Rust.
# Необязательные изолированные параметры:
#   BRATSK_SECRET_TEST_PHASES="write replace write-stress verify-stress" (или KWALLET_TEST_PHASES)
#   BRATSK_KWALLET_STRESS_CYCLES=10 (1..50)
#   BRATSK_KWALLET_DIAGNOSTICS=1 (диагностическая сборка; по умолчанию выключено)
#   KWALLET_TEST_DIAGNOSTIC_BUILD=0 (обычный бинарник при BRATSK_KWALLET_DIAGNOSTICS=1)
# Вывод сокращён до проверенных строк отчёта; сырой вывод теста и демона не печатается.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

diagnostics="${BRATSK_KWALLET_DIAGNOSTICS:-0}"
if [[ "$diagnostics" != "0" && "$diagnostics" != "1" ]]; then
  echo 'FAIL Secret Service configuration: invalid BRATSK_KWALLET_DIAGNOSTICS' >&2
  exit 2
fi
cycles="${BRATSK_KWALLET_STRESS_CYCLES:-${KWALLET_STRESS_CYCLES:-10}}"
if [[ ! "$cycles" =~ ^[1-9][0-9]*$ ]] || (( cycles > 50 )); then
  echo 'FAIL Secret Service configuration: BRATSK_KWALLET_STRESS_CYCLES must be 1..50' >&2
  exit 2
fi
export BRATSK_KWALLET_STRESS_CYCLES="$cycles"

if [[ $# -gt 1 ]]; then
  echo 'FAIL Secret Service configuration: expected at most one test binary' >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  BIN="$(realpath "$1" 2>/dev/null || true)"
  [[ -n "$BIN" && -x "$BIN" ]] || { echo 'FAIL Secret Service configuration: test binary is not executable' >&2; exit 2; }
  if [[ "$diagnostics" == "1" && "${KWALLET_TEST_DIAGNOSTIC_BUILD:-1}" != "0" ]]; then
    export KWALLET_TEST_EXPECT_DIAGNOSTICS=1
  else
    export KWALLET_TEST_EXPECT_DIAGNOSTICS=0
  fi
else
  features=()
  if [[ "$diagnostics" == "1" ]]; then
    features=(--features kwallet-diagnostics)
    export KWALLET_TEST_EXPECT_DIAGNOSTICS=1
  else
    export KWALLET_TEST_EXPECT_DIAGNOSTICS=0
  fi
  if ! (cd "$ROOT" && cargo test --locked -p bratsk-app --test credentials_linux --no-run \
      --message-format=json "${features[@]}") > "$WORK/build.json"; then
    echo 'FAIL Secret Service build' >&2
    exit 1
  fi
  BIN="$(python3 - "$WORK/build.json" <<'PY'
import json, sys
artifacts = [json.loads(line) for line in open(sys.argv[1], encoding='utf-8')]
binaries = [a['executable'] for a in artifacts if a.get('reason') == 'compiler-artifact' and a.get('target', {}).get('name') == 'credentials_linux' and a.get('executable')]
assert len(binaries) == 1, 'expected one credentials_linux test binary'
print(binaries[0])
PY
)" || { echo 'FAIL Secret Service build: test binary not found' >&2; exit 1; }
fi
"$BIN" --list | grep -Fx "secret_service_integration: test" >/dev/null || {
  echo 'FAIL Secret Service configuration: integration test is missing' >&2
  exit 2
}

if [[ -n "${BRATSK_SECRET_TEST_PHASES:-}" ]]; then
  phases_text="$BRATSK_SECRET_TEST_PHASES"
elif [[ -n "${KWALLET_TEST_PHASES:-}" ]]; then
  phases_text="$KWALLET_TEST_PHASES"
elif [[ "$diagnostics" == "1" ]]; then
  phases_text="write replace delete locked after-lock repeat write-stress verify-stress no-default unavailable"
else
  phases_text="write replace delete locked after-lock repeat no-default unavailable"
fi
read -r -a phases <<< "$phases_text"
if [[ ${#phases[@]} -eq 0 ]]; then
  echo 'FAIL Secret Service configuration: empty phase list' >&2
  exit 2
fi
for phase in "${phases[@]}"; do
  case "$phase" in
    write|replace|write-stress|verify-stress|delete|locked|after-lock|read-after-lock|repeat|no-default|missing-default|unavailable) ;;
    *)
      echo 'FAIL Secret Service configuration: invalid phase' >&2
      exit 2
      ;;
  esac
done

export XDG_DATA_HOME="$WORK/data" XDG_CONFIG_HOME="$WORK/config" XDG_CACHE_HOME="$WORK/cache" XDG_RUNTIME_DIR="$WORK/runtime"
mkdir -p "$XDG_DATA_HOME" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
mkdir -m 700 "$XDG_RUNTIME_DIR"
export BRATSK_SECRET_TEST_KEY="Bratsk/тест-$(basename "$WORK")"
export BRATSK_KWALLET_TEST_ROOT="$WORK"
if [[ -n "${KWALLET_TEST_SERIES:-}" ]]; then
  export BRATSK_SECRET_TEST_SERIES="$KWALLET_TEST_SERIES"
fi

phase_times() {
  local phase="$1"
  if [[ "$phase" == "repeat" ]]; then
    OUTER=330
    INNER=300
  elif [[ "$phase" == "write-stress" || "$phase" == "verify-stress" ]]; then
    OUTER=$((60 + 5 * cycles))
    INNER=$((OUTER - 30))
  else
    OUTER=120
    INNER=90
  fi
}

failed=0
for phase in "${phases[@]}"; do
  printf "Secret Service phase: %s\n" "$phase"
  phase_times "$phase"
  export KWALLET_TEST_CHILD_TIMEOUT="$INNER"
  rm -f "$WORK/$phase.out" "$WORK/$phase.err"
  if [[ "$phase" == "unavailable" ]]; then
    set +e
    timeout --kill-after=10 "$OUTER" env \
      BRATSK_SECRET_TEST_PHASE=unavailable \
      DBUS_SESSION_BUS_ADDRESS="unix:path=$WORK/missing-bus" \
      "$BIN" --ignored --exact secret_service_integration --nocapture \
      > "$WORK/$phase.out" 2> "$WORK/$phase.err"
    rc=$?
    set -e
  else
    # Каждый этап — новый D-Bus, новый процесс приложения и новый процесс keyring.
    # Одинаковый XDG_DATA_HOME позволяет проверить сохранение на диске после перезапуска.
    set +e
    timeout --kill-after=10 "$OUTER" dbus-run-session -- bash -c '
      set -euo pipefail
      gnome-keyring-daemon --foreground --unlock --components=secrets \
        < <(printf %s bratsk-integration-fixture) >"$2/keyring.log" 2>&1 &
      pid=$!
      trap '\''kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true'\'' EXIT
      if ! timeout 15 gdbus wait --session org.freedesktop.secrets >/dev/null 2>&1; then
        exit 17
      fi
      set +e
      timeout --kill-after=10 "$3" env BRATSK_SECRET_TEST_PHASE="$4" \
        "$1" --ignored --exact secret_service_integration --nocapture \
        > "$2/$4.out" 2> "$2/$4.err"
      rc=$?
      set -e
      exit "$rc"
    ' _ "$BIN" "$WORK" "$INNER" "$phase"
    rc=$?
    set -e
  fi
  [[ -f "$WORK/$phase.out" ]] || : > "$WORK/$phase.out"
  [[ -f "$WORK/$phase.err" ]] || : > "$WORK/$phase.err"
  set +e
  python3 "$ROOT/scripts/tests/kwallet_session.py" --analyze \
    "$phase" "$rc" "$WORK/$phase.out" "$WORK/$phase.err"
  analysis_rc=$?
  set -e
  if (( analysis_rc != 0 )); then
    failed=1
    printf "FAIL Secret Service phase: %s child_status=%s analysis_status=%s\n" "$phase" "$rc" "$analysis_rc"
    break
  fi
done

if (( failed != 0 )); then
  echo 'FAIL Secret Service isolated scenario'
  exit 1
fi
echo 'PASS Secret Service isolated scenario'
