#!/bin/bash
set -euo pipefail
[[ "${BRATSK_GUI_TEST_ISOLATED:-}" == 1 ]] || { echo 'Disposable test container required' >&2; exit 2; }
CASE="$1"
case "$CASE" in gnome-x11|gnome-wayland|kde-x11|kde-wayland|kde-wayland-scaling) ;; *) exit 2 ;; esac
WORK="$BRATSK_GUI_ROOT/$CASE"
mkdir -p "$WORK"/config "$WORK"/data "$WORK"/state "$WORK"/runtime "$WORK"/cache
chmod 700 "$WORK/runtime"
export XDG_CONFIG_HOME="$WORK/config" XDG_DATA_HOME="$WORK/data" XDG_STATE_HOME="$WORK/state" XDG_CACHE_HOME="$WORK/cache" XDG_RUNTIME_DIR="$WORK/runtime"
export DISPLAY=:90 LIBGL_ALWAYS_SOFTWARE=1 GALLIUM_DRIVER=llvmpipe LC_ALL=C.UTF-8 NO_AT_BRIDGE=0
case "$CASE" in
  gnome-*) export XDG_CURRENT_DESKTOP=GNOME XDG_SESSION_DESKTOP=gnome GSETTINGS_BACKEND=dconf ;;
  kde-*) export XDG_CURRENT_DESKTOP=KDE KDE_SESSION_VERSION=6 XDG_SESSION_DESKTOP=KDE XDG_MENU_PREFIX=plasma- ;;
esac
case "$CASE" in *wayland*) export XDG_SESSION_TYPE=wayland ;; *) export XDG_SESSION_TYPE=x11 ;; esac
dbus-update-activation-environment DISPLAY XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME XDG_RUNTIME_DIR XDG_CURRENT_DESKTOP XDG_SESSION_DESKTOP XDG_SESSION_TYPE XDG_MENU_PREFIX LIBGL_ALWAYS_SOFTWARE GALLIUM_DRIVER LC_ALL
XVFB_SIZE=1600x1100x24
[[ "$CASE" != kde-wayland-scaling ]] || XVFB_SIZE=4000x1600x24
Xvfb :90 -screen 0 "$XVFB_SIZE" -noreset > "$WORK/xvfb.log" 2>&1 &
for i in {1..100}; do xdpyinfo >/dev/null 2>&1 && break; sleep 0.1; done
printf bratsk-gui-fixture | gnome-keyring-daemon --foreground --unlock --components=secrets > "$WORK/keyring.log" 2>&1 &
timeout 15 gdbus wait --session org.freedesktop.secrets
# Save only fixture session locators, never a full environment dump.
export BRATSK_GUI_CASE="$CASE"
python3 - "$WORK/session.json" <<'PY'
import os,json,sys
names=['DISPLAY','DBUS_SESSION_BUS_ADDRESS','XDG_CONFIG_HOME','XDG_DATA_HOME','XDG_STATE_HOME','XDG_CACHE_HOME','XDG_RUNTIME_DIR','XDG_CURRENT_DESKTOP','XDG_SESSION_DESKTOP','XDG_SESSION_TYPE','XDG_MENU_PREFIX','KDE_SESSION_VERSION','GSETTINGS_BACKEND','LIBGL_ALWAYS_SOFTWARE','GALLIUM_DRIVER','LC_ALL','NO_AT_BRIDGE','BRATSK_GUI_CASE']
json.dump({k:os.environ[k] for k in names if k in os.environ},open(sys.argv[1],'w'))
PY
case "$CASE" in
  gnome-x11)
    gsettings set org.gnome.desktop.session idle-delay 0
    gsettings set org.gnome.desktop.screensaver lock-enabled false
    gnome-shell --x11 > "$WORK/desktop.log" 2>&1 & ;;
  gnome-wayland)
    gsettings set org.gnome.desktop.session idle-delay 0
    gsettings set org.gnome.desktop.screensaver lock-enabled false
    gnome-shell --nested --wayland --no-x11 --wayland-display=bratsk-wayland > "$WORK/desktop.log" 2>&1 & ;;
  kde-x11)
    "$BRATSK_GUI_KGLOBALACCELD" > "$WORK/kglobalacceld.log" 2>&1 &
    kwin_x11 > "$WORK/kwin.log" 2>&1 &
    sleep 2
    plasmashell > "$WORK/desktop.log" 2>&1 & ;;
  kde-wayland|kde-wayland-scaling)
    OUTPUT_ARGS=(--width=1600 --height=1000)
    [[ "$CASE" != kde-wayland-scaling ]] || OUTPUT_ARGS=(--width=1920 --height=1440 --output-count=2)
    /tmp/kwin_wayland --x11-display=:90 "${OUTPUT_ARGS[@]}" --socket=bratsk-wayland > "$WORK/kwin.log" 2>&1 &
    for i in {1..100}; do test -S "$XDG_RUNTIME_DIR/bratsk-wayland" && break; sleep 0.1; done
    env -u DISPLAY WAYLAND_DISPLAY=bratsk-wayland plasmashell > "$WORK/desktop.log" 2>&1 & ;;
esac
wait
