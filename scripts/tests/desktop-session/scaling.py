"""Mixed-DPI test inside the disposable KDE Wayland desktop fixture."""

import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time
import tomllib
import uuid

import pyatspi
from gi.repository import Gio, GLib

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from smoke_wayland import rendered_bratsk_frame

assert os.environ.get("BRATSK_GUI_TEST_ISOLATED") == "1"
assert os.environ["BRATSK_GUI_CASE"] == "kde-wayland-scaling"
WORK = Path(os.environ["XDG_CONFIG_HOME"]).parent
NATIVE = {k: v for k, v in os.environ.items() if k != "DISPLAY"}
NATIVE["WAYLAND_DISPLAY"] = "bratsk-wayland"


def wait_for(predicate, description, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            value = predicate()
            if value:
                return value
        except GLib.Error:
            pass
        time.sleep(0.15)
    raise AssertionError(description)


def outputs():
    return json.loads(subprocess.check_output(["kscreen-doctor", "-j"], env=NATIVE))[
        "outputs"
    ]


def configure(*settings):
    subprocess.run(["kscreen-doctor", *settings], env=NATIVE, check=True, timeout=15)


def mouse(*args):
    subprocess.run(["xdotool", *map(str, args)], check=True, timeout=10)
    time.sleep(0.2)


if len(sys.argv) > 1 and sys.argv[1] == "prepare":
    wait_for(lambda: len(outputs()) == 2, "Expected two nested outputs")

    def output_windows():
        tree = subprocess.check_output(["xwininfo", "-root", "-tree"]).decode()
        found = sorted(
            int(value, 16)
            for value in re.findall(
                r'(0x[0-9a-f]+) "KDE Wayland Compositor[^"\n]*"', tree
            )
        )
        return found if len(found) == 2 else None

    ids = wait_for(output_windows, "Expected two mapped compositor windows")
    windows = {}
    for index, window in enumerate(ids):
        mouse("windowmove", window, index * 1920, 0)
        windows[f"X11-{index}"] = {"id": window, "x": index * 1920, "y": 0}
    (WORK / "outer-windows.json").write_text(json.dumps(windows))
    mouse("windowfocus", ids[0])
    sys.exit(0)

WINDOWS = json.loads((WORK / "outer-windows.json").read_text())
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)


def dbus(path, interface, method, signature, args):
    return bus.call_sync(
        "org.kde.KWin",
        path,
        interface,
        method,
        GLib.Variant(signature, args),
        None,
        Gio.DBusCallFlags.NONE,
        5000,
        None,
    ).unpack()


def script(source):
    token = "bratsk-scale-" + uuid.uuid4().hex
    path = WORK / "scale-action.js"
    path.write_text(source)
    number = dbus(
        "/Scripting", "org.kde.kwin.Scripting", "loadScript", "(ss)", (str(path), token)
    )[0]
    assert number >= 0
    try:
        dbus(f"/Scripting/Script{number}", "org.kde.kwin.Script", "run", "()", ())
    finally:
        dbus("/Scripting", "org.kde.kwin.Scripting", "unloadScript", "(s)", (token,))


FIND = "const w = workspace.windowList().find(w => w.resourceClass === 'io.github.AlexeiSmol.bratsk');\n"


def geometry():
    marker = "BRATSK_SCALE_" + uuid.uuid4().hex + ":"
    script(
        FIND
        + "print("
        + json.dumps(marker)
        + "+JSON.stringify({output:w.output.name,client:w.clientGeometry}));"
    )
    line = wait_for(
        lambda: next(
            (
                line
                for line in (WORK / "kwin.log").read_text().splitlines()
                if marker in line
            ),
            None,
        ),
        "Missing window geometry",
    )
    return json.loads(line.split(marker, 1)[1])


def nodes(node):
    yield node
    for child in node:
        yield from nodes(child)


def app():
    return next(a for a in pyatspi.Registry.getDesktop(0) if a.name == "bratsk")


def named(name):
    return next(n for n in nodes(app()) if n.name == name)


def field(label):
    for n in nodes(app()):
        children = list(n)
        for i, child in enumerate(children[:-1]):
            if child.name == label and children[i + 1].getRoleName() in (
                "entry",
                "password text",
            ):
                return children[i + 1]
    raise AssertionError("Missing field: " + label)


def rect(node):
    return node.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)


def physical_point(x, y):
    meta = geometry()
    output = next(o for o in outputs() if o["name"] == meta["output"])
    outer = WINDOWS[meta["output"]]
    # There is no outer X11 window manager to focus the nested output on click.
    mouse("windowfocus", outer["id"])
    client = meta["client"]
    return (
        round(outer["x"] + (client["x"] - output["pos"]["x"]) * output["scale"] + x),
        round(outer["y"] + (client["y"] - output["pos"]["y"]) * output["scale"] + y),
    )


def click_visible(find, scale):
    # Accessibility gives client-local physical coordinates on Wayland. Account
    # for KWin decorations, output origin and scale before injecting XTest input.
    for _ in range(25):
        box = rect(find())
        top = rect(named("Режим:")).y + 45 * scale
        bottom = rect(named("Журнал")).y - 16 * scale
        if box.y >= top and box.y + box.height <= bottom:
            mouse(
                "mousemove",
                *physical_point(box.x + box.width / 2, box.y + box.height / 2),
                "click",
                1,
            )
            return
        frame = rect(app()[0])
        mouse(
            "mousemove",
            *physical_point(frame.width * 0.75, (top + bottom) / 2),
            "click",
            5 if box.y + box.height > bottom else 4,
        )
    raise AssertionError("Control cannot be reached by scrolling")


def edit_login(value, scale):
    click_visible(lambda: field("Логин"), scale)
    mouse("key", "--clearmodifiers", "ctrl+a")
    subprocess.run(
        ["wl-copy"], input=value.encode(), env=NATIVE, check=True, timeout=10
    )
    mouse("key", "--clearmodifiers", "ctrl+v")
    wait_for(
        lambda: field("Логин").queryText().getText(0, -1) == value,
        "Mouse hit test / keyboard input failed",
    )
    click_visible(lambda: named("Сохранить"), scale)
    wait_for(
        lambda: tomllib.loads((WORK / "config/bratsk/settings.toml").read_text())[
            "profiles"
        ][0].get("username")
        == value,
        "Mouse click did not save the profile",
    )


def trace():
    return (WORK / "app.log").read_text()


def frame(scale, offset):
    wait_for(
        lambda: rendered_bratsk_frame(
            trace(), fractional_scale=round(scale * 120), after_line=offset
        ),
        "No new native Wayland frame at requested scale",
    )


results = []
try:
    for index, scale in [
        (0, 1),
        (0, 1.25),
        (1, 1),
        (0, 1.5),
        (1, 1),
        (0, 1.75),
        (0, 2),
        (1, 1),
        (0, 1),
    ]:
        offset = len(trace().splitlines())
        configure(f"output.X11-{index}.scale.{scale}")
        wait_for(
            lambda: next(o for o in outputs() if o["name"] == f"X11-{index}")["scale"]
            == scale,
            "Compositor scale was not applied",
        )
        # Scale the output at origin (0, 0): KWin 6.3's nested X11 backend
        # incorrectly divides nonzero output origins by scale for input events.
        script(FIND + f"workspace.sendClientToScreen(w, workspace.screens[{index}]);")
        wait_for(
            lambda: geometry()["output"] == f"X11-{index}",
            "Window did not move to requested screen",
        )
        frame(scale, offset)
        wait_for(
            lambda: abs(rect(field("Логин")).width - 280 * scale) <= 1,
            "Wrong physical size of input field",
        )
        value = f"масштаб-{len(results)}-{scale}"
        edit_login(value, scale)
        subprocess.run(
            [
                "import",
                "-window",
                str(WINDOWS[f"X11-{index}"]["id"]),
                str(WORK / f"scale-{len(results)}-{scale}.png"),
            ],
            check=True,
        )
        results.append(
            {
                "output": f"X11-{index}",
                "scale": scale,
                "input_width_px": rect(field("Логин")).width,
                "new_wayland_frame": True,
                "mouse_keyboard_save": True,
            }
        )
        print("PASS scale / mouse / save:", results[-1], flush=True)

    # Exercise a small logical viewport: scroll the editor, then use real clicks.
    script(FIND + "w.frameGeometry = {x:40,y:40,width:762,height:557};")
    wait_for(
        lambda: 759 <= geometry()["client"]["width"] <= 761
        and 519 <= geometry()["client"]["height"] <= 521,
        "Client did not resize to its minimum logical viewport",
    )
    edit_login("small-window", 1)
    subprocess.run(
        [
            "import",
            "-window",
            str(WINDOWS["X11-0"]["id"]),
            str(WORK / "scale-small-window.png"),
        ],
        check=True,
    )
    results.append({"small_window": geometry()["client"], "scroll_mouse_save": True})

    # Disable the screen containing the window; KWin must bring it back in reach.
    script(FIND + "workspace.sendClientToScreen(w, workspace.screens[1]);")
    wait_for(
        lambda: geometry()["output"] == "X11-1", "Window did not move before disable"
    )
    offset = len(trace().splitlines())
    configure("output.X11-1.disable")
    wait_for(
        lambda: geometry()["output"] == "X11-0", "Window stranded on disabled output"
    )
    frame(1, offset)
    edit_login("gui", 1)  # Restore credentials for the shared traffic/restart test.
    results.append({"disabled_output_recovery": True, "mouse_keyboard_save": True})
    (WORK / "scaling.json").write_text(
        json.dumps(
            {
                "physical_gpu_tested": False,
                "backend": "KWin nested Wayland; llvmpipe",
                "cases": results,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    print("PASS mixed-DPI, small viewport and disabled output recovery", flush=True)
except BaseException:
    subprocess.run(["import", "-window", "root", str(WORK / "failure.png")])
    raise
