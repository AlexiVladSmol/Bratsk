#!/usr/bin/env bash
# Isolated, password-protected KWallet; never opens the user's wallet or D-Bus.
# Accept a prebuilt credentials_linux test binary for containers without Rust.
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
export BRATSK_KWALLET_DAEMON
BRATSK_KWALLET_DAEMON="$(command -v "${KWALLET_TEST_DAEMON:-kwalletd6}")"
"$BIN" --list | grep -Fx 'secret_service_integration: test' >/dev/null
export BRATSK_KWALLET_TEST_ROOT="$WORK"
export XDG_DATA_HOME="$WORK/data" XDG_CONFIG_HOME="$WORK/config" XDG_CACHE_HOME="$WORK/cache" XDG_RUNTIME_DIR="$WORK/runtime"
export GNUPGHOME="$WORK/gnupg"
mkdir -p "$XDG_DATA_HOME/dbus-1/services" "$XDG_CONFIG_HOME" "$XDG_CACHE_HOME"
mkdir -m 700 "$XDG_RUNTIME_DIR" "$GNUPGHOME"
export BRATSK_SECRET_TEST_KEY="Bratsk/тест-$(basename "$WORK")"
export XDG_CURRENT_DESKTOP=KDE QT_QPA_PLATFORM=xcb QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 NO_AT_BRIDGE=0 LC_ALL=C.UTF-8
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
for phase in write replace delete locked after-lock repeat no-default; do
  echo "KWallet phase: $phase"
  # 500 DH connections take longer than the functional phases.
  phase_timeout=90
  [[ "$phase" == "repeat" ]] && phase_timeout=300
  # New client, daemon and bus each time; the same encrypted wallet stays on disk.
  timeout "$phase_timeout" xvfb-run -a dbus-run-session -- python3 "$ROOT/scripts/tests/kwallet_session.py" "$BIN" "$phase"
done
BRATSK_SECRET_TEST_PHASE=unavailable DBUS_SESSION_BUS_ADDRESS="unix:path=$WORK/missing-bus" \
  "$BIN" --ignored --exact secret_service_integration --nocapture
echo 'PASS KWallet persistence, replacement, deletion, locking, 500 DH connections and unavailable service'
