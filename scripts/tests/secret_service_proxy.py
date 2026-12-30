"""Transparent test proxy for the Secret Service D-Bus API.

The proxy runs on the outer test bus that the application under test uses and
forwards every Secret Service call to a real, isolated keyring on an inner bus.
It exists only for synthetic failure-injection tests: it can count calls and
return a controlled D-Bus error either before or after forwarding a call.

No secret value is decrypted, logged or interpreted here. The payload is
forwarded byte-for-byte, including the DH-encrypted session data.
"""

import argparse
import os
from pathlib import Path
import sys

import gi

gi.require_version("Gio", "2.0")
gi.require_version("GLib", "2.0")
from gi.repository import Gio, GLib  # noqa: E402


SERVICE_NAME = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"

XML = """<node>
  <interface name="org.freedesktop.Secret.Service">
    <method name="OpenSession">
      <arg type="s" direction="in"/>
      <arg type="v" direction="in"/>
      <arg type="v" direction="out"/>
      <arg type="o" direction="out"/>
    </method>
    <method name="CreateCollection">
      <arg type="a{sv}" direction="in"/>
      <arg type="s" direction="in"/>
      <arg type="o" direction="out"/>
      <arg type="o" direction="out"/>
    </method>
    <method name="SearchItems">
      <arg type="a{ss}" direction="in"/>
      <arg type="ao" direction="out"/>
      <arg type="ao" direction="out"/>
    </method>
    <method name="Unlock">
      <arg type="ao" direction="in"/>
      <arg type="ao" direction="out"/>
      <arg type="o" direction="out"/>
    </method>
    <method name="Lock">
      <arg type="ao" direction="in"/>
      <arg type="ao" direction="out"/>
      <arg type="o" direction="out"/>
    </method>
    <method name="GetSecrets">
      <arg type="ao" direction="in"/>
      <arg type="a{o(oayays)}" direction="out"/>
    </method>
    <method name="ReadAlias">
      <arg type="s" direction="in"/>
      <arg type="o" direction="out"/>
    </method>
    <method name="SetAlias">
      <arg type="s" direction="in"/>
      <arg type="o" direction="in"/>
    </method>
    <property name="Collections" type="ao" access="read"/>
  </interface>
  <interface name="org.freedesktop.Secret.Collection">
    <method name="Delete">
      <arg type="o" direction="out"/>
    </method>
    <method name="SearchItems">
      <arg type="a{ss}" direction="in"/>
      <arg type="ao" direction="out"/>
    </method>
    <method name="CreateItem">
      <arg type="a{sv}" direction="in"/>
      <arg type="(oayays)" direction="in"/>
      <arg type="b" direction="in"/>
      <arg type="o" direction="out"/>
      <arg type="o" direction="out"/>
    </method>
    <property name="Items" type="ao" access="read"/>
    <property name="Label" type="s" access="readwrite"/>
    <property name="Locked" type="b" access="read"/>
    <property name="Created" type="t" access="read"/>
    <property name="Modified" type="t" access="read"/>
  </interface>
  <interface name="org.freedesktop.Secret.Item">
    <method name="Delete">
      <arg type="o" direction="out"/>
    </method>
    <method name="GetSecret">
      <arg type="o" direction="in"/>
      <arg type="(oayays)" direction="out"/>
    </method>
    <method name="SetSecret">
      <arg type="(oayays)" direction="in"/>
    </method>
    <property name="Locked" type="b" access="read"/>
    <property name="Attributes" type="a{ss}" access="readwrite"/>
    <property name="Label" type="s" access="readwrite"/>
    <property name="Created" type="t" access="read"/>
    <property name="Modified" type="t" access="read"/>
  </interface>
</node>"""


def _atomic_write(path, text):
    tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


class Proxy:
    def __init__(self, outer_address, inner_address, control_dir, ready_path):
        self.control_dir = Path(control_dir)
        self.control_dir.mkdir(parents=True, exist_ok=True)
        self.control_path = self.control_dir / "fault.control"
        self.stats_path = self.control_dir / "stats.txt"
        self.ready_path = Path(ready_path)
        self.stats = {}
        self.registered = set()
        flags = (
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
            | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
        )
        self.outer = Gio.DBusConnection.new_for_address_sync(outer_address, flags, None, None)
        self.inner = Gio.DBusConnection.new_for_address_sync(inner_address, flags, None, None)
        node = Gio.DBusNodeInfo.new_for_xml(XML)
        self.interfaces = {iface.name: iface for iface in node.interfaces}

    def _write_stats(self):
        lines = [f"{key}={value}" for key, value in sorted(self.stats.items())]
        _atomic_write(self.stats_path, "\n".join(lines) + ("\n" if lines else ""))

    def _bump(self, key):
        self.stats[key] = self.stats.get(key, 0) + 1
        self._write_stats()

    def _read_faults(self):
        try:
            text = self.control_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        faults = []
        current = {}
        for line in text.splitlines():
            if line.strip() == "--":
                if current:
                    faults.append(current)
                    current = {}
                continue
            if not line:
                continue
            key, sep, value = line.partition("=")
            if not sep:
                return []
            current[key.strip()] = value.strip()
        if current:
            faults.append(current)
        return faults

    def _write_faults(self, faults):
        if not faults:
            try:
                self.control_path.unlink()
            except FileNotFoundError:
                pass
            return
        blocks = []
        for fault in faults:
            blocks.append("\n".join(f"{key}={value}" for key, value in sorted(fault.items())) + "\n")
        _atomic_write(self.control_path, "--\n".join(blocks))

    def _consume_fault(self, faults, index):
        fault = faults[index]
        try:
            remaining = int(fault.get("remaining", "1"))
        except ValueError:
            remaining = 1
        remaining -= 1
        if remaining <= 0:
            faults.pop(index)
        else:
            fault["remaining"] = str(remaining)
        self._write_faults(faults)

    def _find_fault(self, faults, interface_name, method_name):
        for index, fault in enumerate(faults):
            if fault.get("method") != method_name:
                continue
            expected_interface = fault.get("interface", "")
            if not expected_interface or expected_interface == interface_name:
                return index, fault
        return None, None

    def _register_path(self, object_path):
        if not object_path.startswith("/org/freedesktop/secrets"):
            return
        if object_path.startswith("/org/freedesktop/secrets/session/"):
            return
        interfaces = (
            ["org.freedesktop.Secret.Service"]
            if object_path == SERVICE_PATH
            else ["org.freedesktop.Secret.Collection", "org.freedesktop.Secret.Item"]
        )
        for interface_name in interfaces:
            key = (object_path, interface_name)
            if key in self.registered:
                continue
            info = self.interfaces[interface_name]
            self.outer.register_object(
                object_path,
                info,
                self._method_call,
                self._get_property,
                self._set_property,
            )
            self.registered.add(key)

    def _collect_paths(self, value):
        try:
            signature = value.get_type_string()
            if signature in ("o", "s"):
                text = value.get_string()
                if text.startswith("/org/freedesktop/secrets"):
                    self._register_path(text)
            elif signature == "v":
                self._collect_paths(value.get_variant())
            elif signature.startswith("a") or signature.startswith("(") or signature.startswith("{"):
                for index in range(value.n_children()):
                    self._collect_paths(value.get_child_value(index))
        except (TypeError, GLib.Error):
            return

    def _forward(self, object_path, interface_name, method_name, parameters):
        message = Gio.DBusMessage.new_method_call(
            SERVICE_NAME, object_path, interface_name, method_name
        )
        message.set_body(parameters)
        reply, _serial = self.inner.send_message_with_reply_sync(
            message, Gio.DBusSendMessageFlags.NONE, 5000, None
        )
        if reply.get_message_type() == Gio.DBusMessageType.ERROR:
            name = reply.get_error_name()
            body = reply.get_body()
            detail = ""
            try:
                detail = str(body.unpack()[0]) if body.n_children() else ""
            except (TypeError, GLib.Error):
                detail = ""
            return None, (name, detail)
        return reply.get_body(), None

    def _method_call(
        self,
        connection,
        sender,
        object_path,
        interface_name,
        method_name,
        parameters,
        invocation,
    ):
        del connection, sender
        base_key = f"{interface_name}.{method_name}"
        self._bump(f"seen.{base_key}")
        faults = self._read_faults()
        index, fault = self._find_fault(faults, interface_name, method_name)
        if fault is not None and fault.get("mode") == "error_before_apply":
            self._consume_fault(faults, index)
            self._bump(f"injected.{base_key}")
            invocation.return_dbus_error(
                fault.get("error", "org.freedesktop.DBus.Error.ServiceUnknown"),
                "injected before apply",
            )
            return

        body, error = self._forward(object_path, interface_name, method_name, parameters)
        if error is not None:
            name, detail = error
            self._bump(f"inner_error.{base_key}")
            invocation.return_dbus_error(name, detail)
            return

        self._bump(f"forwarded.{base_key}")
        self._bump(f"ok.{base_key}")
        self._collect_paths(body)
        if fault is not None and fault.get("mode") == "error_after_apply":
            self._consume_fault(faults, index)
            self._bump(f"injected.{base_key}")
            invocation.return_dbus_error(
                fault.get("error", "org.freedesktop.DBus.Error.ServiceUnknown"),
                "injected after apply",
            )
            return
        invocation.return_value(body)

    def _get_property(self, connection, sender, object_path, interface_name, property_name):
        del connection, sender
        key = f"{interface_name}.{property_name}"
        self._bump(f"prop.{key}")
        reply = self.inner.call_sync(
            SERVICE_NAME,
            object_path,
            "org.freedesktop.DBus.Properties",
            "Get",
            GLib.Variant("(ss)", (interface_name, property_name)),
            GLib.VariantType.new("(v)"),
            Gio.DBusCallFlags.NONE,
            5000,
            None,
        )
        value = reply.get_child_value(0).get_variant()
        self._collect_paths(value)
        return value

    def _set_property(
        self, connection, sender, object_path, interface_name, property_name, value
    ):
        del connection, sender
        key = f"{interface_name}.{property_name}"
        self._bump(f"setprop.{key}")
        self.inner.call_sync(
            SERVICE_NAME,
            object_path,
            "org.freedesktop.DBus.Properties",
            "Set",
            GLib.Variant("(ssv)", (interface_name, property_name, value)),
            None,
            Gio.DBusCallFlags.NONE,
            5000,
            None,
        )
        return True

    def run(self):
        self._write_stats()
        self._register_path(SERVICE_PATH)
        reply = self.outer.call_sync(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "RequestName",
            GLib.Variant("(su)", (SERVICE_NAME, 0)),
            GLib.VariantType.new("(u)"),
            Gio.DBusCallFlags.NONE,
            5000,
            None,
        )
        result = reply.unpack()[0]
        if result not in (1, 4):
            raise RuntimeError(f"cannot own {SERVICE_NAME}: {result}")
        _atomic_write(self.ready_path, "ready\n")
        loop = GLib.MainLoop()
        loop.run()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--outer", required=True)
    parser.add_argument("--inner", required=True)
    parser.add_argument("--control", required=True)
    parser.add_argument("--ready", required=True)
    args = parser.parse_args()
    proxy = Proxy(args.outer, args.inner, args.control, args.ready)
    try:
        proxy.run()
    except KeyboardInterrupt:
        return 0
    except Exception as error:  # noqa: BLE001
        print(f"secret_service_proxy: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
