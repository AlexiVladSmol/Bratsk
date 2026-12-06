import json
import os
import subprocess
import sys
from pathlib import Path

assert os.environ.get("BRATSK_GUI_TEST_ISOLATED") == "1"
case = sys.argv[1]
work = Path(os.environ["BRATSK_GUI_ROOT"]) / case
env = {**os.environ, **json.loads((work / "session.json").read_text())}
command = sys.argv[2:]
if command[0] == "wayland":
    env.pop("DISPLAY", None)
    env["WAYLAND_DISPLAY"] = "bratsk-wayland"
    command = command[1:]
subprocess.run(command, env=env, check=True)
