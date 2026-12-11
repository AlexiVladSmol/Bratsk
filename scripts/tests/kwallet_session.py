"""Drive a disposable KWallet's real dialogs, then test Bratsk's SecretStore.

Only fixed fixture passwords are entered. Called by test-kwallet-linux.sh with
private XDG paths, a private D-Bus and Xvfb; not a desktop password automation API.
"""

import os
from pathlib import Path
import subprocess
import sys
import time

from gi.repository import Gio, GLib
import pyatspi

ROOT = Path(os.environ["BRATSK_KWALLET_TEST_ROOT"])
assert ROOT.is_dir() and ROOT.stat().st_uid == os.getuid()
for variable, child in [
    ("XDG_DATA_HOME", "data"),
    ("XDG_CONFIG_HOME", "config"),
    ("XDG_CACHE_HOME", "cache"),
    ("XDG_RUNTIME_DIR", "runtime"),
]:
    assert Path(os.environ[variable]) == ROOT / child
BIN, PHASE = sys.argv[1:]
DAEMON = os.environ["BRATSK_KWALLET_DAEMON"]
APP = Path(DAEMON).name
PASSWORD = "bratsk-wallet-fixture"
SERVICE = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
INTERFACE = "org.freedesktop.Secret.Service"
bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)


def call(path, interface, method, signature, args, destination=SERVICE):
    return bus.call_sync(
        destination,
        path,
        interface,
        method,
        GLib.Variant(signature, args),
        None,
        Gio.DBusCallFlags.NONE,
        5000,
        None,
    ).unpack()


def wait_for(predicate, description, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        while GLib.MainContext.default().pending():
            GLib.MainContext.default().iteration(False)
        try:
            result = predicate()
            if result:
                return result
        except GLib.Error:
            pass  # A Qt dialog may replace its accessibility objects mid-update.
        time.sleep(0.1)
    raise AssertionError(description)


def nodes(node):
    yield node
    for child in node:
        yield from nodes(child)


def visible(role=None, name=None):
    return [
        n
        for app in pyatspi.Registry.getDesktop(0)
        if app.name == APP
        for n in nodes(app)
        if n.getState().contains(pyatspi.STATE_SHOWING)
        and (role is None or n.getRoleName() == role)
        and (name is None or n.name == name)
    ]


def click(name):
    button = wait_for(lambda: visible(name=name), "No wallet control: " + name)[0]
    assert button.queryAction().doAction(0), name


def prompt(path, create=False):
    completed = []
    subscription = bus.signal_subscribe(
        SERVICE,
        "org.freedesktop.Secret.Prompt",
        "Completed",
        path,
        None,
        Gio.DBusSignalFlags.NONE,
        lambda *args: completed.append(args[5].unpack()),
        None,
    )
    try:
        call(path, "org.freedesktop.Secret.Prompt", "Prompt", "(s)", ("",))
        if create:
            click("Classic, blowfish encrypted file")
            click("Finish")
        fields = wait_for(lambda: visible(role="password text"), "No password dialog")
        assert len(fields) == (2 if create else 1)
        for field in fields:
            assert field.queryEditableText().setTextContents(PASSWORD)
        click("OK")
        wait_for(lambda: completed, "Wallet prompt did not complete")
        assert completed[0][0] is False, "Wallet prompt was dismissed"
    finally:
        bus.signal_unsubscribe(subscription)


def default_collection():
    return call(SERVICE_PATH, INTERFACE, "ReadAlias", "(s)", ("default",))[0]


def unlocked():
    path = default_collection()
    if path == "/":
        return False
    return not call(
        path,
        "org.freedesktop.DBus.Properties",
        "Get",
        "(ss)",
        ("org.freedesktop.Secret.Collection", "Locked"),
    )[0]


def unlock():
    path = default_collection()
    assert path != "/", "Default collection did not survive daemon restart"
    _, pending = call(SERVICE_PATH, INTERFACE, "Unlock", "(ao)", ([path],))
    if pending != "/":
        prompt(pending)
    wait_for(unlocked, "Default collection still locked")


def test(phase):
    subprocess.run(
        [BIN, "--ignored", "--exact", "secret_service_integration", "--nocapture"],
        env={**os.environ, "BRATSK_SECRET_TEST_PHASE": phase},
        check=True,
        timeout=300 if phase == "repeat" else 30,
    )
    assert not visible(role="dialog"), "Bratsk unexpectedly opened a wallet dialog"


with (ROOT / (PHASE + ".log")).open("w") as log:
    daemon = subprocess.Popen([DAEMON], stdout=log, stderr=log)
    try:

        def owner(name):
            return call(
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetNameOwner",
                "(s)",
                (name,),
                "org.freedesktop.DBus",
            )[0]

        wait_for(lambda: owner(SERVICE), "KWallet did not register Secret Service")
        assert owner(SERVICE) == owner("org.kde." + APP)
        pid = call(
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetConnectionUnixProcessID",
            "(s)",
            (owner(SERVICE),),
            "org.freedesktop.DBus",
        )[0]
        assert pid == daemon.pid, "Secret Service is not the test KWallet process"
        print("PASS Secret Service owner:", APP, flush=True)
        if PHASE == "write":
            assert default_collection() == "/"
            test("missing-default")
            _, pending = call(
                SERVICE_PATH,
                INTERFACE,
                "CreateCollection",
                "(a{sv}s)",
                (
                    {
                        "org.freedesktop.Secret.Collection.Label": GLib.Variant(
                            "s", "bratsk-test"
                        )
                    },
                    "default",
                ),
            )
            assert pending != "/"
            prompt(pending, create=True)
            wait_for(unlocked, "New default collection is not unlocked")
        else:
            unlock()
        test(PHASE)
        if PHASE == "locked":
            # Recovery in the same daemon, followed by another daemon restart.
            unlock()
            test("read-after-lock")
        # Close the encrypted wallet before daemon exit, flushing pending writes.
        path = default_collection()
        if path != "/" and unlocked():
            call(SERVICE_PATH, INTERFACE, "Lock", "(ao)", ([path],))
    except BaseException:
        log.flush()
        print((ROOT / (PHASE + ".log")).read_text(), file=sys.stderr)
        raise
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()
