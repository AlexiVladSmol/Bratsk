#!/usr/bin/env bash
# Isolated, password-protected KWallet; never opens the user's wallet or D-Bus.
# Accept a prebuilt credentials_linux test binary for containers without Rust.
#
# Optional isolated/manual controls:
#   BRATSK_KWALLET_DIAGNOSTICS=1   build with the kwallet-diagnostics feature and
#                                  pass the flag to the app (events only in that build)
#   BRATSK_SECRET_TEST_PHASES="write replace write-stress verify-stress" (or KWALLET_TEST_PHASES)
#   BRATSK_KWALLET_STRESS_CYCLES=10 (1..50)
#   KWALLET_TEST_DIAGNOSTIC_BUILD=0  force ordinary-build expectation for a prebuilt binary
# Output is reduced to validated report lines; raw child and daemon output is never printed.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

diagnostics="${BRATSK_KWALLET_DIAGNOSTICS:-0}"
if [[ "$diagnostics" != "0" && "$diagnostics" != "1" ]]; then
  echo 'FAIL KWallet configuration: invalid BRATSK_KWALLET_DIAGNOSTICS' >&2
  exit 2
fi

cycles="${BRATSK_KWALLET_STRESS_CYCLES:-${KWALLET_STRESS_CYCLES:-10}}"
if [[ ! "$cycles" =~ ^[1-9][0-9]*$ ]] || (( cycles > 50 )); then
  echo 'FAIL KWallet configuration: BRATSK_KWALLET_STRESS_CYCLES must be 1..50' >&2
  exit 2
fi
export BRATSK_KWALLET_STRESS_CYCLES="$cycles"

if [[ $# -gt 1 ]]; then
  echo 'FAIL KWallet configuration: expected at most one test binary' >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then
  BIN="$(realpath "$1" 2>/dev/null || true)"
  [[ -n "$BIN" && -x "$BIN" ]] || { echo 'FAIL KWallet configuration: test binary is not executable' >&2; exit 2; }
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
    echo 'FAIL KWallet build' >&2
    exit 1
  fi
  BIN="$(python3 - "$WORK/build.json" <<'PY'
import json, sys
artifacts = [json.loads(line) for line in open(sys.argv[1], encoding='utf-8')]
binaries = [a['executable'] for a in artifacts if a.get('reason') == 'compiler-artifact' and a.get('target', {}).get('name') == 'credentials_linux' and a.get('executable')]
assert len(binaries) == 1, 'expected one credentials_linux test binary'
print(binaries[0])
PY
)" || { echo 'FAIL KWallet build: test binary not found' >&2; exit 1; }
fi
"$BIN" --list | grep -Fx 'secret_service_integration: test' >/dev/null || {
  echo 'FAIL KWallet configuration: integration test is missing' >&2
  exit 2
}

export BRATSK_KWALLET_DAEMON
BRATSK_KWALLET_DAEMON="$(command -v "${KWALLET_TEST_DAEMON:-kwalletd6}" 2>/dev/null || true)"
if [[ -z "${BRATSK_KWALLET_DAEMON:-}" || ! -x "$BRATSK_KWALLET_DAEMON" ]]; then
  echo 'FAIL KWallet configuration: daemon is not executable' >&2
  exit 2
fi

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
  echo 'FAIL KWallet configuration: empty phase list' >&2
  exit 2
fi
for phase in "${phases[@]}"; do
  case "$phase" in
    write|replace|write-stress|verify-stress|delete|locked|after-lock|read-after-lock|repeat|no-default|missing-default|unavailable) ;;
    *)
      echo 'FAIL KWallet configuration: invalid phase' >&2
      exit 2
      ;;
  esac
done

export BRATSK_KWALLET_TEST_ROOT="$WORK"
export XDG_DATA_HOME="$WORK/data" XDG_CONFIG_HOME="$WORK/config" XDG_CACHE_HOME="$WORK/cache" XDG_RUNTIME_DIR="$WORK/runtime"
export GNUPGHOME="$WORK/gnupg"
mkdir -p "$XDG_DATA_HOME/dbus-1/services" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
mkdir -m 700 "$XDG_RUNTIME_DIR" "$GNUPGHOME"
export BRATSK_SECRET_TEST_KEY="Bratsk/тест-$(basename "$WORK")"
export XDG_CURRENT_DESKTOP=KDE QT_QPA_PLATFORM=xcb QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 NO_AT_BRIDGE=0 LC_ALL=C.UTF-8
if [[ -n "${KWALLET_TEST_SERIES:-}" ]]; then
  export BRATSK_SECRET_TEST_SERIES="$KWALLET_TEST_SERIES"
fi
cat > "$XDG_CONFIG_HOME/kwalletrc" <<'CONF'
[Wallet]
Enabled=true
First Use=false
[org.freedesktop.secrets]
apiEnabled=true
CONF
# Prefer our daemon even when GNOME Keyring is installed on the test machine.
printf '[D-BUS Service]\nName=org.freedesktop.secrets\nExec=%s\n' "$BRATSK_KWALLET_DAEMON" \
  > "$XDG_DATA_HOME/dbus-1/services/org.freedesktop.secrets.service"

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
  echo "KWallet phase: $phase"
  phase_times "$phase"
  export KWALLET_TEST_CHILD_TIMEOUT="$INNER"
  if [[ "$phase" == "unavailable" ]]; then
    set +e
    timeout --kill-after=10 "$OUTER" env \
      BRATSK_SECRET_TEST_PHASE=unavailable \
      DBUS_SESSION_BUS_ADDRESS="unix:path=$WORK/missing-bus" \
      "$BIN" --ignored --exact secret_service_integration --nocapture \
      > "$WORK/$phase.out" 2> "$WORK/$phase.err"
    rc=$?
    set -e
    set +e
    python3 "$ROOT/scripts/tests/kwallet_session.py" --analyze \
      "$phase" "$rc" "$WORK/$phase.out" "$WORK/$phase.err"
    analysis_rc=$?
    set -e
    if (( analysis_rc != 0 )); then
      failed=1
      echo "FAIL KWallet phase: $phase child_status=$rc analysis_status=$analysis_rc"
      break
    fi
  else
    set +e
    timeout --kill-after=10 "$OUTER" xvfb-run -a dbus-run-session -- \
      python3 "$ROOT/scripts/tests/kwallet_session.py" "$BIN" "$phase"
    rc=$?
    set -e
    if (( rc != 0 )); then
      failed=1
      echo "FAIL KWallet phase: $phase status=$rc"
      break
    fi
  fi
  echo "PASS KWallet phase: $phase"
done

if (( failed != 0 )); then
  echo 'FAIL KWallet isolated scenario'
  exit 1
fi
if [[ "$phases_text" == "write replace delete locked after-lock repeat no-default unavailable" ]]; then
  echo 'PASS KWallet persistence, replacement, deletion, locking, 500 DH connections and unavailable service'
else
  echo 'PASS KWallet isolated scenario'
fi
