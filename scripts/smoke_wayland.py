#!/usr/bin/env python3
"""Check an extracted Bratsk GUI with headless Weston, without XWayland."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def rendered_bratsk_frame(trace, fractional_scale=None, after_line=0):
    """Require a buffer commit and its frame callback on Bratsk's own surface."""
    xdg_surfaces, toplevels, callbacks = {}, {}, {}
    target = None
    app_ids = {}
    attached = set()
    committed = set()
    fractional_surfaces, scales = {}, {}
    for line_number, line in enumerate(trace.splitlines()):
        match = re.search(r'get_fractional_scale\(new id (wp_fractional_scale_v1[@#]\d+), (wl_surface[@#]\d+)\)', line)
        if match:
            fractional_surfaces[match[1]] = match[2]
        match = re.search(r'(wp_fractional_scale_v1[@#]\d+)\.preferred_scale\((\d+)\)', line)
        if match and match[1] in fractional_surfaces:
            surface = fractional_surfaces[match[1]]
            scales[surface] = int(match[2])  # Wayland uses units of 1/120.
            # A frame submitted before the new scale is not evidence of redraw.
            attached.discard(surface)
            committed.difference_update(cb for cb, owner in callbacks.items() if owner == surface)
        match = re.search(r'get_xdg_surface\(new id (xdg_surface[@#]\d+), (wl_surface[@#]\d+)\)', line)
        if match:
            xdg_surfaces[match[1]] = match[2]
        match = re.search(r'(xdg_surface[@#]\d+)\.get_toplevel\(new id (xdg_toplevel[@#]\d+)\)', line)
        if match:
            toplevels[match[2]] = xdg_surfaces.get(match[1])
        match = re.search(r'(xdg_toplevel[@#]\d+)\.set_title\("Bratsk', line)
        if match:
            target = toplevels.get(match[1])
        match = re.search(r'(xdg_toplevel[@#]\d+)\.set_app_id\("([^"\n]+)"\)', line)
        if match:
            app_ids[toplevels.get(match[1])] = match[2]
        match = re.search(r'(wl_surface[@#]\d+)\.frame\(new id (wl_callback[@#]\d+)\)', line)
        if match:
            callbacks[match[2]] = match[1]
            committed.discard(match[2])
        match = re.search(r'(wl_surface[@#]\d+)\.attach\(wl_buffer[@#]\d+,', line)
        if match:
            attached.add(match[1])
        match = re.search(r'(wl_surface[@#]\d+)\.commit\(', line)
        if match and match[1] in attached:
            committed.update(cb for cb, surface in callbacks.items() if surface == match[1])
        match = re.search(r'(wl_callback[@#]\d+)\.done\(', line)
        if match:
            surface = callbacks.pop(match[1], None)
            if (target is not None and surface == target and match[1] in committed
                    and app_ids.get(target) == 'io.github.AlexeiSmol.bratsk'
                    and line_number >= after_line
                    and (fractional_scale is None or scales.get(target) == fractional_scale)):
                return True
            committed.discard(match[1])
    return False


def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main(binary, desktop=False):
    binary = str(Path(binary).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix='bratsk-wayland-') as directory:
        work = Path(directory)
        runtime = work / 'runtime'
        runtime.mkdir(mode=0o700)
        environment = os.environ.copy()
        environment.pop('DISPLAY', None)
        environment.pop('WAYLAND_SOCKET', None)
        environment.update(
            XDG_RUNTIME_DIR=str(runtime), WAYLAND_DISPLAY='bratsk-smoke',
            XDG_SESSION_TYPE='wayland', LIBGL_ALWAYS_SOFTWARE='1',
            XDG_CONFIG_HOME=str(work / 'config'), XDG_STATE_HOME=str(work / 'state'),
            XDG_DATA_HOME=os.environ['XDG_DATA_HOME'] if desktop else str(work / 'data'),
        )
        weston_log, gui_log = work / 'weston.log', work / 'gui.log'
        compositor = gui = None
        try:
            with weston_log.open('w') as output:
                # No user config and no --xwayland: only the headless Wayland backend.
                compositor = subprocess.Popen([
                    'weston', '--backend=headless-backend.so', '--use-pixman',
                    '--no-config', '--socket=bratsk-smoke', '--idle-time=0',
                ], env=environment, stdout=output, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 20
            while not (runtime / 'bratsk-smoke').is_socket():
                if compositor.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError('Weston did not create its Wayland socket')
                time.sleep(0.1)
            with gui_log.open('w') as output:
                command = [sys.executable, str(Path(__file__).with_name('desktop_launch.py')), binary] if desktop else [binary]
                gui = subprocess.Popen(command, env={**environment, 'WAYLAND_DEBUG': 'client'},
                                       stdout=output, stderr=subprocess.STDOUT)
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if compositor.poll() is not None or gui.poll() is not None:
                    raise RuntimeError('GUI or compositor exited before a rendered frame')
                if rendered_bratsk_frame(gui_log.read_text(errors='replace')):
                    print('PASS: native Wayland Bratsk surface has its desktop app_id, committed a buffer and received a frame callback (DISPLAY unset, XWayland disabled)')
                    return
                time.sleep(0.1)
            raise RuntimeError('No confirmed frame from the Bratsk Wayland surface')
        except Exception:
            for log in (weston_log, gui_log):
                if log.exists():
                    print(f'--- {log.name} ---\n{log.read_text(errors="replace")[-24000:]}', file=sys.stderr)
            raise
        finally:
            stop(gui)
            stop(compositor)


if __name__ == '__main__':
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != '--desktop'):
        sys.exit('Usage: smoke_wayland.py /absolute/path/to/bratsk-or-desktop [--desktop]')
    main(sys.argv[1], desktop=len(sys.argv) == 3)
