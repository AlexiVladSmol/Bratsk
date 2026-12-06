#!/usr/bin/env bash
# Проверка скачанного архива в чистой системе без Rust.
# Второй аргумент: x11 (по умолчанию) или wayland.
# Нужны python3-gi, desktop-file-utils, GIO и библиотеки GUI.
# X11: xvfb-run, xauth, xdotool, xprop; Wayland: weston.
set -euo pipefail
MODE="${2:-x11}"
case "$MODE" in x11|wayland) ;; *) echo "неизвестный backend: $MODE" >&2; exit 2 ;; esac
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ARCHIVE="$(realpath "${1:?укажите архив .tar.gz}")"
(cd "$(dirname "$ARCHIVE")" && sha256sum -c "$(basename "$ARCHIVE").sha256")
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
tar -xzf "$ARCHIVE" -C "$WORK"
BIN="$(find "$WORK" -mindepth 2 -maxdepth 2 -name bratsk-cli -type f)"
[[ -x "$BIN" ]] || { echo 'нет CLI в архиве' >&2; exit 1; }
"$BIN" --version
"$BIN" recover --state-dir "$WORK/state"
# Настройки тестового GUI не должны попадать в пользовательский профиль.
export XDG_CONFIG_HOME="$WORK/config" XDG_STATE_HOME="$WORK/state" XDG_DATA_HOME="$WORK/data"
export LIBGL_ALWAYS_SOFTWARE=1
# Install the real archive in an isolated test account, then launch its menu entry.
BUNDLE="$(dirname "$BIN")"
mkdir -p "$WORK/home"
env HOME="$WORK/home" python3 "$BUNDLE/install-linux.py" install
DESKTOP="$XDG_DATA_HOME/applications/io.github.AlexeiSmol.bratsk.desktop"
desktop-file-validate "$DESKTOP"
[[ -f "$XDG_DATA_HOME/icons/hicolor/scalable/apps/io.github.AlexeiSmol.bratsk.svg" ]]
if [[ "$MODE" == wayland ]]; then
  python3 "$SCRIPT_DIR/smoke_wayland.py" "$DESKTOP" --desktop
else
  # Исключаем случайное использование Wayland из родительского сеанса.
  unset WAYLAND_DISPLAY WAYLAND_SOCKET
  xvfb-run -a -s '-screen 0 1280x1024x24 -noreset' bash -c '
    set -euo pipefail
    ready=0
    for i in {1..100}; do
      if xdotool getdisplaygeometry >/dev/null 2>&1; then ready=1; break; fi
      sleep 0.1
    done
    [[ "$ready" == 1 ]] || { echo "Xvfb недоступен" >&2; exit 1; }
    python3 "$1/desktop_launch.py" "$2" >"$3/gui.log" 2>&1 &
    pid=$!
    trap '\''kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true'\'' EXIT
    for i in {1..100}; do
      if ! kill -0 "$pid" 2>/dev/null; then cat "$3/gui.log"; exit 1; fi
      if window=$(xdotool search --onlyvisible --class "io.github.AlexeiSmol.bratsk" | head -1); then
        xprop -id "$window" -f _NET_WM_ICON 32c _NET_WM_ICON > "$3/icon.log"
        if grep -q "= 256, 256," "$3/icon.log"; then
          echo "PASS: desktop launch created visible Bratsk window with matching WM_CLASS and icon"; exit 0
        fi
      fi
      sleep 0.2
    done
    cat "$3/gui.log"; echo "GUI не создал окно Bratsk со значком" >&2; exit 1
  ' _ "$SCRIPT_DIR" "$DESKTOP" "$WORK"
fi
# Exercise removal through the installed copy, without deleting profiles/state.
env HOME="$WORK/home" python3 "$XDG_DATA_HOME/bratsk/install-linux.py" uninstall
[[ ! -e "$DESKTOP" && ! -L "$WORK/home/.local/bin/bratsk" ]]
