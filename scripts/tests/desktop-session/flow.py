import json
import os
import subprocess
import time
import sys
import tomllib
from pathlib import Path
import pyatspi
from gi.repository import GLib

assert (
    os.environ.get("BRATSK_GUI_TEST_ISOLATED") == "1"
), "Disposable test container required"
CASE = os.environ["BRATSK_GUI_CASE"]
WORK = Path(os.environ["XDG_CONFIG_HOME"]).parent
WAYLAND = os.environ["XDG_SESSION_TYPE"] == "wayland"


def nodes(node):
    yield node
    for child in node:
        yield from nodes(child)


def app():
    return next(a for a in pyatspi.Registry.getDesktop(0) if a.name == "bratsk")


def field(label):
    for n in nodes(app()):
        children = list(n)
        for i, c in enumerate(children[:-1]):
            if c.name == label and children[i + 1].getRoleName() in (
                "entry",
                "password text",
                "combo box",
            ):
                return children[i + 1]
    raise ValueError("field not found: " + label)


def text(n):
    return n.queryText().getText(0, -1)


def action(name):
    n = next(
        n
        for n in nodes(app())
        if n.name == name
        and n.getRoleName()
        in ("button", "push button", "toggle button", "radio button", "check box")
    )
    assert n.queryAction().doAction(0), name
    time.sleep(0.5)


def key(keys):
    subprocess.run(["xdotool", "key", "--clearmodifiers", keys], check=True)
    time.sleep(0.2)


def copy_env():
    e = os.environ.copy()
    if WAYLAND:
        e.pop("DISPLAY", None)
        e["WAYLAND_DISPLAY"] = "bratsk-wayland"
    return e


def clipboard_put(value):
    cmd = ["wl-copy"] if WAYLAND else ["xclip", "-selection", "clipboard"]
    subprocess.run(
        cmd,
        input=value.encode(),
        env=copy_env(),
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        timeout=10,
    )
    time.sleep(0.3)


def clipboard_get():
    cmd = (
        ["wl-paste", "--no-newline"]
        if WAYLAND
        else ["xclip", "-selection", "clipboard", "-o"]
    )
    return subprocess.check_output(cmd, env=copy_env(), timeout=10).decode()


def fill(label, value, clipboard=False):
    assert field(label).queryComponent().grabFocus()
    time.sleep(0.2)
    key("ctrl+a")
    if clipboard:
        clipboard_put(value)
        key("ctrl+v")
    else:
        subprocess.run(
            ["xdotool", "type", "--clearmodifiers", "--delay", "20", value], check=True
        )
    time.sleep(0.3)
    if label != "Пароль":
        assert text(field(label)) == value, (label, text(field(label)), value)


def settings():
    return tomllib.loads(
        (Path(os.environ["XDG_CONFIG_HOME"]) / "bratsk/settings.toml").read_text()
    )


def wait_for(predicate, why, timeout=15):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except GLib.Error:
            # Egui can replace accessibility nodes during a status update. Re-read the
            # tree on the next poll instead of treating a stale object as an app failure.
            pass
        time.sleep(0.2)
    raise AssertionError(why)


def labels():
    return [n.name for n in nodes(app()) if n.getRoleName() == "label"]


def capture(name):
    subprocess.run(
        ["import", "-window", "root", str(WORK / (name + ".png"))], check=True
    )


def on_failure(kind, value, traceback):
    capture("failure")
    sys.__excepthook__(kind, value, traceback)


sys.excepthook = on_failure


def proxy_state():
    if CASE.startswith("gnome"):
        return subprocess.check_output(["dconf", "dump", "/system/proxy/"]).decode()
    path = Path(os.environ["XDG_CONFIG_HOME"]) / "kioslaverc"
    # Use KConfig for semantic comparison: it may reorder unrelated text.
    vals = {}
    for name in [
        "ProxyType",
        "httpProxy",
        "httpsProxy",
        "ftpProxy",
        "socksProxy",
        "NoProxyFor",
        "ReversedException",
    ]:
        vals[name] = subprocess.check_output(
            [
                "kreadconfig6",
                "--file",
                str(path),
                "--group",
                "Proxy Settings",
                "--key",
                name,
                "--default",
                "ABSENT",
            ]
        ).decode()
    return vals


wait_for(
    lambda: any(a.name == "bratsk" for a in pyatspi.Registry.getDesktop(0)),
    "GUI did not appear",
    30,
)
assert (
    sum(a.name == "bratsk" for a in pyatspi.Registry.getDesktop(0)) == 1
), "expected one GUI instance"
# A freshly started GNOME Shell can enter Overview after the launcher starts.
# Dismiss it after the application exists, then focus the actual X11 window.
key("Escape")
if not WAYLAND:
    subprocess.run(
        [
            "xdotool",
            "search",
            "--onlyvisible",
            "--class",
            "io.github.AlexeiSmol.bratsk",
            "windowactivate",
            "--sync",
        ],
        check=True,
        timeout=10,
    )
time.sleep(0.5)
if len(sys.argv) > 1 and sys.argv[1] == "close-idle":
    key("alt+F4")
    wait_for(
        lambda: not any(a.name == "bratsk" for a in pyatspi.Registry.getDesktop(0)),
        "window did not close",
    )
    sys.exit(0)
if len(sys.argv) > 1 and sys.argv[1] == "verify-restart":
    name = "Тест " + CASE
    assert settings()["active_profile"] == name
    assert not any("Не все пароли" in n for n in labels())
    action("Старт")
    wait_for(
        lambda: any(n.startswith("Работает") for n in labels()),
        "did not restart proxy with stored password",
    )
    out = subprocess.check_output(
        [
            "curl",
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "8",
            "--noproxy",
            "",
            "--proxy",
            "http://127.0.0.1:18080",
            "http://127.0.0.1:18000/",
        ]
    ).decode()
    assert out == "bratsk-desktop-traffic-fixture\n"
    action("Стоп")
    wait_for(lambda: "Остановлено" in labels(), "stop after restart")
    print("PASS restart, stored credentials, traffic, stop", flush=True)
    action("Старт")
    wait_for(
        lambda: any(n.startswith("Работает") for n in labels()), "start before close"
    )
    key("alt+F4")
    wait_for(
        lambda: not any(a.name == "bratsk" for a in pyatspi.Registry.getDesktop(0)),
        "window did not close",
    )
    wait_for(
        lambda: not (
            Path(os.environ["XDG_STATE_HOME"]) / "bratsk/journal.json"
        ).exists(),
        "window close did not recover proxy",
    )
    assert proxy_state() == json.loads((WORK / "proxy-before.json").read_text())
    result = json.loads((WORK / "result.json").read_text())
    result["restart_credentials"] = True
    result["close_rollback"] = True
    (WORK / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2))
    print("PASS window close restored original proxy settings", flush=True)
    sys.exit(0)

print("START", CASE, flush=True)
action("Добавить")
name = "Тест " + CASE
fill("Название", name, True)
key("ctrl+a")
key("ctrl+c")
assert clipboard_get() == name
fill("IP-адрес / имя", "127.0.0.1")
fill("Порт", "13128")
fill("Логин", "gui")
fill("Пароль", "bratsk-gui-fixture")
action("Сохранить")
wait_for(
    lambda: (Path(os.environ["XDG_CONFIG_HOME"]) / "bratsk/settings.toml").exists(),
    "settings were not saved",
)
s = settings()
assert s["profiles"][0]["name"] == name
assert "password" not in s["profiles"][0]
print("PASS keyboard, external clipboard round-trip, profile save", flush=True)
# Zoom is application scaling, separate from compositor DPI.
base = field("Название").queryComponent().getExtents(pyatspi.DESKTOP_COORDS).width
key("ctrl+plus")
key("ctrl+plus")
zoom = field("Название").queryComponent().getExtents(pyatspi.DESKTOP_COORDS).width
assert zoom > base, (base, zoom)
capture("zoom")
key("ctrl+0")
wait_for(
    lambda: field("Название").queryComponent().getExtents(pyatspi.DESKTOP_COORDS).width
    == base,
    "zoom did not reset",
)
print("PASS keyboard zoom and reset", base, zoom, flush=True)
before = proxy_state()
(WORK / "proxy-before.json").write_text(json.dumps(before, ensure_ascii=False))
assert field("Режим:").queryAction().doAction(0)
time.sleep(0.4)
action("Системный прокси")
wait_for(lambda: settings()["mode"] == "system_proxy", "mode was not saved")
key("Escape")
action("Старт")
wait_for(lambda: any(n.startswith("Работает") for n in labels()), "proxy did not start")
assert proxy_state() != before
for scheme in ["http://", "socks5h://"]:
    out = subprocess.check_output(
        [
            "curl",
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "8",
            "--noproxy",
            "",
            "--proxy",
            scheme + "127.0.0.1:18080",
            "http://127.0.0.1:18000/",
        ]
    ).decode()
    assert out == "bratsk-desktop-traffic-fixture\n"
capture("running")
print(
    "PASS start, system proxy, HTTP/SOCKS5 traffic through authenticated Squid",
    flush=True,
)
action("Стоп")
wait_for(lambda: "Остановлено" in labels(), "proxy did not stop")
assert proxy_state() == before
assert not (Path(os.environ["XDG_STATE_HOME"]) / "bratsk/journal.json").exists()
capture("stopped")
print("PASS stop and original settings restored", flush=True)
(WORK / "result.json").write_text(
    json.dumps(
        {
            "case": CASE,
            "keyboard": True,
            "clipboard": True,
            "profile": True,
            "zoom": [base, zoom],
            "http": True,
            "socks5": True,
            "rollback": True,
        },
        ensure_ascii=False,
        indent=2,
    )
)
