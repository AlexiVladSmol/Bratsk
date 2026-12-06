#!/bin/bash
set -euo pipefail
[[ "${BRATSK_GUI_TEST_ISOLATED:-}" == 1 ]] || exit 2
WORK="$(dirname "$XDG_CONFIG_HOME")"
mkdir -p "$WORK/home"
env HOME="$WORK/home" python3 "$BRATSK_GUI_BUNDLE/install-linux.py" install > "$WORK/install.log"
gdbus call --session --dest org.a11y.Bus --object-path /org/a11y/bus --method org.freedesktop.DBus.Properties.Set org.a11y.Status ScreenReaderEnabled '<true>'
xdotool key Escape
if [[ "$BRATSK_GUI_CASE" == kde-wayland-scaling ]]; then
 export RUST_LOG=warn,egui_glow=debug,eframe=debug
fi
if [[ "$XDG_SESSION_TYPE" == wayland ]]; then
 exec env -u DISPLAY WAYLAND_DISPLAY=bratsk-wayland WAYLAND_DEBUG=client python3 "$BRATSK_GUI_REPO/scripts/desktop_launch.py" "$XDG_DATA_HOME/applications/io.github.AlexeiSmol.bratsk.desktop" "$WORK/app.pid"
else
 exec python3 "$BRATSK_GUI_REPO/scripts/desktop_launch.py" "$XDG_DATA_HOME/applications/io.github.AlexeiSmol.bratsk.desktop" "$WORK/app.pid"
fi
