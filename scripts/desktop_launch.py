#!/usr/bin/env python3
"""Launch through the real GIO desktop-file API and supervise the spawned GUI for smoke tests."""
import os
from pathlib import Path
import signal
import sys

from gi.repository import Gio, GLib


def main(desktop, pid_file=None):
    app = Gio.DesktopAppInfo.new_from_filename(str(Path(desktop).resolve(strict=True)))
    if app is None:
        raise RuntimeError('GIO could not load the installed desktop entry')
    pids = []
    app.launch_uris_as_manager([], Gio.AppLaunchContext(), GLib.SpawnFlags.DO_NOT_REAP_CHILD,
                              None, None, lambda info, pid, data: pids.append(pid), None)
    if len(pids) != 1:
        raise RuntimeError('Expected exactly one GUI process from the desktop entry')
    pid = pids[0]

    def terminate(signum, frame):
        try:
            os.kill(pid, signum)
        except ProcessLookupError:
            pass

    signal.signal(signal.SIGTERM, terminate)
    signal.signal(signal.SIGINT, terminate)
    reaped = False
    try:
        if pid_file:
            Path(pid_file).write_text(str(pid))
        _, status = os.waitpid(pid, 0)
        reaped = True
        return os.waitstatus_to_exitcode(status)
    finally:
        if not reaped:
            try:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
            except (ProcessLookupError, ChildProcessError):
                pass


if __name__ == '__main__':
    sys.exit(main(*sys.argv[1:]))
