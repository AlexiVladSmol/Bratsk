#!/usr/bin/env bash
# Run as root ONLY inside a disposable Debian 13 container (see docs/gui-validation-linux.md).
set -euo pipefail
[[ "${BRATSK_GUI_TEST_ISOLATED:-}" == 1 && -f /.dockerenv && "$(id -u)" == 0 ]] || {
  echo 'Use a disposable Docker container with BRATSK_GUI_TEST_ISOLATED=1' >&2; exit 2;
}
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export BRATSK_GUI_REPO="$ROOT"
HARNESS="$ROOT/scripts/tests/desktop-session"
ARCHIVE="$(realpath "${1:?archive required}")"
OUT="${2:?output directory required}"
shift 2
CASES=("$@")
[[ ${#CASES[@]} -gt 0 ]] || CASES=(gnome-x11 gnome-wayland kde-x11 kde-wayland)
for desktop_case in "${CASES[@]}"; do
  case "$desktop_case" in gnome-x11|gnome-wayland|kde-x11|kde-wayland|kde-wayland-scaling) ;; *) exit 2 ;; esac
  if [[ "$desktop_case" == kde-wayland-scaling ]]; then
    command -v kscreen-doctor >/dev/null || { echo 'Install libkscreen-bin for scaling tests' >&2; exit 2; }
  fi
done
# Dependencies are installed separately, keeping this script usable offline.
for tool in gnome-shell kwin_x11 kwin_wayland plasmashell Xvfb xdotool wl-copy xclip squid openssl; do
  command -v "$tool" >/dev/null || { echo "Missing dependency: $tool" >&2; exit 2; }
done
export BRATSK_GUI_KGLOBALACCELD
BRATSK_GUI_KGLOBALACCELD="$(dpkg -L kglobalacceld | sed -n '\|/libexec/kglobalacceld$|p')"
[[ -x "$BRATSK_GUI_KGLOBALACCELD" ]] || { echo 'Install kglobalacceld' >&2; exit 2; }
id gui >/dev/null 2>&1 || useradd -m -s /bin/bash gui
dbus-uuidgen --ensure=/etc/machine-id
mkdir -p /run/dbus
if ! test -f /run/dbus/pid || ! kill -0 "$(cat /run/dbus/pid)" 2>/dev/null; then
  rm -f /run/dbus/pid
  dbus-daemon --system --fork
fi
if ! pgrep -x systemd-logind >/dev/null; then
  /usr/lib/systemd/systemd-logind >/tmp/bratsk-logind.log 2>&1 &
fi
# Debian KWin requests CAP_SYS_NICE. Copy without file capabilities to run with
# ordinary scheduling, without adding capabilities or using a privileged container.
cp /usr/bin/kwin_wayland /tmp/kwin_wayland
chmod 755 /tmp/kwin_wayland
export BRATSK_GUI_ROOT
BRATSK_GUI_ROOT="$(mktemp -d /home/gui/desktop-test.XXXXXX)"
chown gui:gui "$BRATSK_GUI_ROOT"
export BRATSK_GUI_BUNDLE
BRATSK_GUI_BUNDLE="$(mktemp -d /tmp/bratsk-bundle.XXXXXX)"
chmod 755 "$BRATSK_GUI_BUNDLE"
tar -xzf "$ARCHIVE" --strip-components=1 -C "$BRATSK_GUI_BUNDLE"
mkdir -p "$OUT"
sha256sum "$ARCHIVE" > "$OUT/archive.sha256"
dpkg-query -W gnome-shell mutter-common plasma-workspace kwin-wayland libkf6config-bin gnome-keyring > "$OUT/versions.txt"
SERVICES_PID=''
CASE_WORK=''
collect_evidence() {
  [[ -n "$CASE_WORK" && -d "$CASE_WORK" ]] || return 0
  for artifact in result.json scaling.json running.png stopped.png zoom.png failure.png proxy-before.json session.log desktop.log kwin.log; do
    [[ ! -f "$CASE_WORK/$artifact" ]] || cp "$CASE_WORK/$artifact" "$OUT/$desktop_case/"
  done
  for artifact in "$CASE_WORK"/scale-*.png; do
    [[ ! -f "$artifact" ]] || cp "$artifact" "$OUT/$desktop_case/"
  done
  if [[ -f "$CASE_WORK/app.log" ]]; then
    head -n 5000 "$CASE_WORK/app.log" > "$OUT/$desktop_case/app-start.log"
    tail -n 100 "$CASE_WORK/app.log" > "$OUT/$desktop_case/app-end.log"
  fi
}
cleanup() {
  collect_evidence || true
  pkill -TERM -u gui 2>/dev/null || true
  [[ -z "$SERVICES_PID" ]] || kill "$SERVICES_PID" 2>/dev/null || true
  [[ -z "$SERVICES_PID" ]] || wait "$SERVICES_PID" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
bash "$HARNESS/services.sh" > "$OUT/services.log" 2>&1 &
SERVICES_PID=$!
for i in {1..100}; do
  curl --silent --fail --max-time 1 --noproxy '' --proxy http://127.0.0.1:13128 \
    --proxy-user gui:bratsk-gui-fixture http://127.0.0.1:18000/ >/dev/null && break
  sleep .1
done
curl --silent --show-error --fail --max-time 5 --noproxy '' --proxy http://127.0.0.1:13128 \
  --proxy-user gui:bratsk-gui-fixture http://127.0.0.1:18000/ >/dev/null
for desktop_case in "${CASES[@]}"; do
  echo "Desktop case: $desktop_case"
  CASE_WORK="$BRATSK_GUI_ROOT/$desktop_case"
  mkdir -p "$CASE_WORK" "$OUT/$desktop_case"
  chown gui:gui "$CASE_WORK"
  runuser -u gui -- dbus-run-session -- bash "$HARNESS/session.sh" "$desktop_case" > "$CASE_WORK/session.log" 2>&1 &
  SESSION_PID=$!
  for i in {1..100}; do [[ -f "$CASE_WORK/session.json" ]] && break; sleep .1; done
  if [[ "$desktop_case" == gnome-* ]]; then DESKTOP_BUS=org.gnome.Shell; else DESKTOP_BUS=org.kde.KWin; fi
  runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" gdbus wait --session --timeout 30 "$DESKTOP_BUS"
  if [[ "$desktop_case" == gnome-* ]]; then
    # The D-Bus name appears before Shell finishes startup and opens Overview.
    for i in {1..300}; do
      grep -q 'GNOME Shell started' "$CASE_WORK/desktop.log" && break
      sleep .1
    done
    grep -q 'GNOME Shell started' "$CASE_WORK/desktop.log"
    sleep 1
  fi
  if [[ "$desktop_case" == kde-wayland-scaling ]]; then
    runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" python3 "$HARNESS/scaling.py" prepare
  fi
  runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" bash "$HARNESS/launch.sh" > "$CASE_WORK/app.log" 2>&1 &
  APP_LAUNCH_PID=$!
  runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" python3 "$HARNESS/flow.py" | tee "$OUT/$desktop_case/flow.log"
  if [[ "$desktop_case" == kde-wayland-scaling ]]; then
    runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" python3 "$HARNESS/scaling.py" | tee -a "$OUT/$desktop_case/flow.log"
  fi
  runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" python3 "$HARNESS/flow.py" close-idle
  wait "$APP_LAUNCH_PID" || true
  OLD_PID="$(cat "$CASE_WORK/app.pid")"
  runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" bash "$HARNESS/launch.sh" >> "$CASE_WORK/app.log" 2>&1 &
  APP_LAUNCH_PID=$!
  runuser -u gui -- python3 "$HARNESS/input.py" "$desktop_case" python3 "$HARNESS/flow.py" verify-restart | tee -a "$OUT/$desktop_case/flow.log"
  [[ "$(cat "$CASE_WORK/app.pid")" != "$OLD_PID" ]]
  wait "$APP_LAUNCH_PID" || true
  # Keep evidence bounded; do not export the test keyring or installed binaries.
  collect_evidence
  if [[ "$desktop_case" == *wayland* ]]; then
    python3 - "$ROOT/scripts" "$OUT/$desktop_case/app-start.log" <<'PY'
import sys
sys.path.insert(0,sys.argv[1])
from smoke_wayland import rendered_bratsk_frame
assert rendered_bratsk_frame(open(sys.argv[2]).read()), 'No native Wayland frame evidence'
print('PASS native Wayland frame and desktop app_id')
PY
    if pgrep -x Xwayland >/dev/null; then echo 'Unexpected Xwayland process' >&2; exit 1; fi
  fi
  pkill -TERM -u gui || true
  wait "$SESSION_PID" || true
  for i in {1..100}; do [[ ! -S /tmp/.X11-unix/X90 ]] && break; sleep .1; done
  echo "PASS $desktop_case"
done
echo "Desktop matrix passed; evidence: $OUT"
