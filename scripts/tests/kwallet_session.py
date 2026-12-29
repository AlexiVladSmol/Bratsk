"""Drive a disposable KWallet's real dialogs, then test Bratsk's SecretStore.

Only fixed fixture passwords are entered. Called by test-kwallet-linux.sh with
private XDG paths, a private D-Bus and Xvfb; not a desktop password automation API.

The module also exposes pure helpers used by the isolated scenarios and unit
tests: bounded polling, daemon cleanup, service-owner checks without autostart,
validation/redaction of child output and diagnostic events, and operation
counters whose failed status is sticky.
"""

import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

try:
    from gi.repository import Gio, GLib
except ImportError:  # Unit tests and the lightweight --analyze mode do not need GI.
    Gio = None
    GLib = None
try:
    import pyatspi
except ImportError:  # The browserless CI unit-test job has no pyatspi.
    pyatspi = None

PASSWORD = "bratsk-wallet-fixture"
SERVICE = "org.freedesktop.secrets"
SERVICE_PATH = "/org/freedesktop/secrets"
INTERFACE = "org.freedesktop.Secret.Service"
AGREED_PHASES = ("write", "replace", "write-stress", "verify-stress")
KNOWN_PHASES = {
    "write",
    "replace",
    "write-stress",
    "verify-stress",
    "delete",
    "locked",
    "after-lock",
    "read-after-lock",
    "repeat",
    "no-default",
    "missing-default",
    "unavailable",
}
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9_.-]{1,96}$")
EVENT_FIELDS = (
    "event",
    "series",
    "operation",
    "phase",
    "kind",
    "stage",
    "category",
    "dbus_code",
    "duration_ms",
)
EVENT_STAGES = {
    "connect_bus",
    "connect_service",
    "get_default",
    "ensure_unlocked",
    "search",
    "read",
    "create_item",
    "delete",
    "complete",
    "unfinished",
}
EVENT_CATEGORIES = {
    "ok",
    "locked",
    "prompt",
    "prompt_disconnected",
    "not_found",
    "unavailable",
    "crypto",
    "connection",
    "io",
    "handshake",
    "dbus",
    "protocol",
    "other",
    "duplicate",
    "invalid_utf8",
}
EVENT_KINDS = {"get", "set", "delete"}
SUCCESS_CATEGORIES = {"ok"}
DBUS_CODES = {
    "failed",
    "no_memory",
    "service_unknown",
    "name_has_no_owner",
    "no_reply",
    "io_error",
    "bad_address",
    "not_supported",
    "limits_exceeded",
    "access_denied",
    "auth_failed",
    "no_server",
    "timeout",
    "no_network",
    "address_in_use",
    "disconnected",
    "invalid_args",
    "file_not_found",
    "file_exists",
    "unknown_method",
    "unknown_object",
    "unknown_interface",
    "unknown_property",
    "property_read_only",
    "timed_out",
    "match_rule_not_found",
    "match_rule_invalid",
    "spawn_exec_failed",
    "spawn_fork_failed",
    "spawn_child_exited",
    "spawn_child_signaled",
    "spawn_failed",
    "spawn_failed_to_setup",
    "spawn_config_invalid",
    "spawn_service_not_valid",
    "spawn_service_not_found",
    "spawn_permissions_invalid",
    "spawn_file_invalid",
    "spawn_no_memory",
    "unix_process_id_unknown",
    "invalid_signature",
    "invalid_file_content",
    "selinux_security_context_unknown",
    "adt_audit_data_unknown",
    "object_path_in_use",
    "inconsistent_message",
    "interactive_authorization_required",
    "not_container",
    "other",
    "unknown",
}
SUMMARY_KINDS = ("create", "replace", "read", "delete", "search")
SUMMARY_COUNTERS = ("planned", "executed", "succeeded", "failed", "skipped")
CHECK_VALUE_STATES = {"absent", "previous", "expected", "other", "unknown"}
ASCII_NUMBER = re.compile(r"^[0-9]{1,20}$")
CHECK_MATCH_PATTERNS = re.compile(r"^(?:[0-9]{1,20}|unknown)$")
KNOWN_FAILURE_STEPS = {
    "cleanup_delete_a",
    "cleanup_delete_b",
    "cleanup_verify_absent",
    "create",
    "create_a",
    "create_b",
    "create_keep",
    "cycles_invalid",
    "delete",
    "delete_a",
    "delete_a_again",
    "delete_b",
    "delete_keep",
    "fault_invalid",
    "get_a_absent",
    "get_absent",
    "locked_delete",
    "locked_get",
    "locked_get_leak",
    "locked_set",
    "no_default_delete",
    "no_default_get",
    "no_default_set",
    "none",
    "persistent",
    "precondition_a",
    "precondition_b",
    "provider_connect",
    "provider_default",
    "provider_delete_default",
    "provider_lock",
    "provider_locked_check",
    "provider_search",
    "provider_unlock",
    "read_a",
    "read_b",
    "read_b_absent",
    "read_keep",
    "repeat_connect",
    "repeat_default",
    "repeat_unlock",
    "replace_a",
    "search_a",
    "search_b",
    "simulated_after_write",
    "simulated_before_write",
    "unavailable_delete",
    "unavailable_get",
    "unavailable_set",
    "unknown_phase",
    "verify_a",
    "verify_a_preserved",
    "verify_b",
    "verify_b_absent",
    "verify_search_a",
    "verify_search_b",
}

# Runtime state used only by main(); pure helpers never read it.
ROOT = None
BIN = None
PHASE = None
DAEMON = None
APP = None
_bus = None
_original_owner = None
_expect_diagnostics = False
_markers = []
_cycles = 10


class SafeFailure(Exception):
    """Failure with a fixed, non-sensitive code and optional safe label."""

    def __init__(self, code, detail=""):
        super().__init__(code)
        self.code = code
        self.detail = detail


def _decode_stream(data):
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data)


def _parse_key_values(line):
    fields = {}
    for token in line.split():
        match = re.fullmatch(
            r"""([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|'[^']*'|\S+)""",
            token,
        )
        if not match:
            return None
        key, value = match.group(1), match.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        if key in fields:
            return None
        fields[key] = value
    return fields


def looks_like_event_line(line):
    stripped = line.strip()
    if not stripped:
        return False
    if stripped.startswith("{"):
        return '"event"' in stripped or '"duration_ms"' in stripped
    return (
        stripped.startswith("event=")
        or "event=" in stripped
        or ("stage=" in stripped and "duration_ms=" in stripped)
        or ("dbus_code=" in stripped and "duration_ms=" in stripped)
    )


def parse_event_line(line):
    stripped = line.strip()
    if not stripped:
        return None
    if stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
        except (ValueError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None
        if set(payload.keys()) != set(EVENT_FIELDS):
            return None
        return {field: str(payload[field]) for field in EVENT_FIELDS}
    fields = _parse_key_values(stripped)
    if fields is None or set(fields.keys()) != set(EVENT_FIELDS):
        return None
    return fields


def validate_event(fields, expected_phase=None):
    errors = []
    for field in EVENT_FIELDS:
        if field not in fields or not fields[field]:
            errors.append("missing_" + field)
    if errors:
        return errors
    for field in ("event", "kind", "stage", "category", "dbus_code", "phase"):
        if not SAFE_TOKEN.fullmatch(fields[field]):
            errors.append("unsafe_" + field)
    for field in ("series", "operation", "duration_ms"):
        if not ASCII_NUMBER.fullmatch(fields[field]):
            errors.append("invalid_" + field)
    if fields.get("event") != "secret_store" and "unsafe_event" not in errors:
        errors.append("unsafe_event")
    phase = fields.get("phase", "")
    if phase not in AGREED_PHASES and phase != "unknown":
        errors.append("invalid_phase")
    if expected_phase in AGREED_PHASES and phase != expected_phase:
        errors.append("phase_mismatch")
    if expected_phase and expected_phase not in AGREED_PHASES and phase not in {"unknown", expected_phase}:
        errors.append("phase_mismatch")
    if fields.get("kind") not in EVENT_KINDS:
        errors.append("invalid_kind")
    if fields.get("stage") not in EVENT_STAGES:
        errors.append("invalid_stage")
    if fields.get("category") not in EVENT_CATEGORIES:
        errors.append("invalid_category")
    if fields.get("dbus_code") not in DBUS_CODES:
        errors.append("invalid_dbus_code")
    return errors


def render_event(fields):
    return " ".join(f"{field}={fields[field]}" for field in EVENT_FIELDS)


def parse_summary_line(line):
    stripped = line.strip()
    if not stripped.startswith("BRATSK_WALLET_SUMMARY "):
        return None
    fields = _parse_key_values(stripped[len("BRATSK_WALLET_SUMMARY ") :])
    if fields is None:
        return None
    expected = {"phase", "status", "category", "failure_step", "duplicates", "restart_mismatch"}
    for kind in SUMMARY_KINDS:
        for counter in SUMMARY_COUNTERS:
            expected.add(f"{counter}_{kind}")
    if set(fields.keys()) != expected:
        return None
    if fields["phase"] not in KNOWN_PHASES and fields["phase"] != "unknown":
        return None
    if fields["status"] not in {"ok", "failed"}:
        return None
    if fields["category"] not in {"ok", "error", "data-loss", "isolation", "precondition"}:
        return None
    if fields["failure_step"] not in KNOWN_FAILURE_STEPS:
        return None
    for kind in SUMMARY_KINDS:
        values = {}
        for counter in SUMMARY_COUNTERS:
            raw = fields[f"{counter}_{kind}"]
            if not ASCII_NUMBER.fullmatch(raw):
                return None
            values[counter] = int(raw)
        if values["executed"] > values["planned"]:
            return None
        if values["succeeded"] + values["failed"] != values["executed"]:
            return None
        if values["skipped"] != values["planned"] - values["executed"]:
            return None
    for field in ("duplicates", "restart_mismatch"):
        value = fields[field]
        if value not in {"unknown", "not_checked"} and not ASCII_NUMBER.fullmatch(value):
            return None
    return fields


def render_summary(fields):
    keys = ["phase", "status", "category", "failure_step"]
    for kind in SUMMARY_KINDS:
        for counter in SUMMARY_COUNTERS:
            keys.append(f"{counter}_{kind}")
    keys.extend(["duplicates", "restart_mismatch"])
    return "BRATSK_WALLET_SUMMARY " + " ".join(f"{key}={fields[key]}" for key in keys)


def parse_check_line(line):
    stripped = line.strip()
    if not stripped.startswith("BRATSK_WALLET_CHECK "):
        return None
    fields = _parse_key_values(stripped[len("BRATSK_WALLET_CHECK ") :])
    if fields is None or set(fields.keys()) != {"phase", "profile", "matches", "value"}:
        return None
    if fields["phase"] not in KNOWN_PHASES and fields["phase"] != "unknown":
        return None
    if fields["profile"] not in {"A", "B"}:
        return None
    if not CHECK_MATCH_PATTERNS.fullmatch(fields["matches"]):
        return None
    if fields["value"] not in CHECK_VALUE_STATES:
        return None
    return fields


def render_check(fields):
    return (
        f"BRATSK_WALLET_CHECK phase={fields['phase']} profile={fields['profile']} "
        f"matches={fields['matches']} value={fields['value']}"
    )


def find_leaks(text, markers):
    labels = []
    for label, marker in markers:
        if marker and marker in text:
            labels.append(label)
    return sorted(set(labels))


def has_error_event(events):
    return any(event["category"] not in SUCCESS_CATEGORIES for event in events)


def validate_phase_events(phase, events, functional_failed=False):
    errors = []
    if any(event["stage"] == "unfinished" for event in events):
        errors.append("unfinished_operation")
    if not events:
        return errors

    def has(kind=None, stage=None, category=None, stage_set=None, category_set=None):
        for event in events:
            if kind is not None and event["kind"] != kind:
                continue
            if stage is not None and event["stage"] != stage:
                continue
            if category is not None and event["category"] != category:
                continue
            if stage_set is not None and event["stage"] not in stage_set:
                continue
            if category_set is not None and event["category"] not in category_set:
                continue
            return True
        return False

    if phase == "write":
        if not functional_failed and not has_error_event(events):
            for kind in ("get", "set", "delete"):
                if not has(kind=kind, stage="complete", category="ok"):
                    errors.append("write_stage_" + kind)
    elif phase in {"replace", "delete", "after-lock", "read-after-lock"}:
        if not functional_failed and not has_error_event(events):
            if not has(kind="get", stage="complete", category="ok"):
                errors.append(phase.replace("-", "_") + "_read_stage")
            if phase in {"replace", "delete", "after-lock"} and not has(
                kind="set" if phase == "replace" else "delete",
                stage="complete",
                category="ok",
            ):
                errors.append(phase.replace("-", "_") + "_mutation_stage")
    elif phase in {"missing-default", "no-default"}:
        for kind in ("get", "set", "delete"):
            if not has(kind=kind, stage="get_default", category="not_found"):
                errors.append("default_stage_" + kind)
        if has(stage="create_item"):
            errors.append("default_misattributed_to_create")
    elif phase == "locked":
        if not has(kind="set", stage="complete", category="ok"):
            errors.append("locked_setup_stage")
        for kind in ("get", "set", "delete"):
            if not has(kind=kind, stage="ensure_unlocked", category_set={"locked", "prompt", "prompt_disconnected"}):
                errors.append("lock_stage_" + kind)
        if has(stage="create_item"):
            errors.append("lock_misattributed_to_create")
    elif phase == "unavailable":
        for kind in ("get", "set", "delete"):
            if not has(
                kind=kind,
                stage_set={"connect_bus", "connect_service"},
                category_set={"connection", "io", "unavailable", "dbus"},
            ):
                errors.append("connect_stage_" + kind)
        if any(event["stage"] not in {"connect_bus", "connect_service"} for event in events):
            errors.append("connect_misattributed")
    elif phase == "write-stress":
        if not functional_failed and not has_error_event(events):
            if not has(kind="set", stage="complete", category="ok"):
                errors.append("stress_set_stage")
            if not has(kind="get", stage="complete", category="ok"):
                errors.append("stress_read_stage")
    elif phase == "verify-stress":
        if not functional_failed and not has_error_event(events):
            if not has(kind="get", stage="complete", category="ok"):
                errors.append("verify_read_stage")
            if not has(kind="delete", stage="complete", category="ok"):
                errors.append("verify_delete_stage")
    return errors


class Analysis:
    def __init__(self, phase):
        self.phase = phase
        self.functional_ok = False
        self.diagnostics_ok = False
        self.status_ok = False
        self.primary_reason = ""
        self.errors = []
        self.events = []
        self.summaries = []
        self.checks = []
        self.output_lines = []
        self.stop_series = False

    def __repr__(self):
        return f"Analysis(phase={self.phase!r}, status_ok={self.status_ok!r}, primary={self.primary_reason!r})"


def analyze_child_output(
    phase,
    returncode,
    stdout,
    stderr,
    expect_diagnostics,
    markers,
    require_events=None,
    timed_out=False,
):
    analysis = Analysis(phase)
    combined = _decode_stream(stdout) + "\n" + _decode_stream(stderr)
    leak_labels = find_leaks(combined, markers)
    errors = [f"leak_{label}" for label in leak_labels]
    safe_lines = []

    def add_safe_line(text):
        if not find_leaks(text, markers):
            safe_lines.append(text)

    for raw_line in combined.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("BRATSK_WALLET_SUMMARY"):
            summary = parse_summary_line(line)
            if summary is None:
                errors.append("invalid_summary")
            else:
                analysis.summaries.append(summary)
                add_safe_line(render_summary(summary))
            continue
        if line.startswith("BRATSK_WALLET_CHECK"):
            check = parse_check_line(line)
            if check is None:
                errors.append("invalid_check")
            else:
                analysis.checks.append(check)
                add_safe_line(render_check(check))
            continue
        event = parse_event_line(line)
        if event is not None:
            if not expect_diagnostics:
                errors.append("unexpected_diagnostics")
                continue
            event_errors = validate_event(event, phase)
            if event_errors:
                errors.extend(event_errors)
            else:
                analysis.events.append(event)
                add_safe_line(render_event(event))
            continue
        if looks_like_event_line(line):
            errors.append("malformed_event" if expect_diagnostics else "unexpected_diagnostics")
            continue
        # All other child, harness, panic or daemon-derived lines are ignored.

    failed_summary = next((item for item in analysis.summaries if item["status"] == "failed"), None)
    if timed_out or returncode != 0:
        analysis.functional_ok = False
        if failed_summary is not None:
            analysis.primary_reason = failed_summary["category"] + ":" + failed_summary["failure_step"]
        elif timed_out:
            analysis.primary_reason = "timeout"
        else:
            analysis.primary_reason = "exit"
    elif failed_summary is not None:
        analysis.functional_ok = False
        analysis.primary_reason = failed_summary["category"] + ":" + failed_summary["failure_step"]
    else:
        analysis.functional_ok = True

    if require_events is None:
        require_events = phase != "repeat"
    if expect_diagnostics:
        if not analysis.events:
            if require_events:
                errors.append("events_missing")
        else:
            errors.extend(validate_phase_events(phase, analysis.events, not analysis.functional_ok))

    analysis.errors = list(dict.fromkeys(errors))
    analysis.diagnostics_ok = not analysis.errors
    analysis.status_ok = analysis.functional_ok and analysis.diagnostics_ok
    if not analysis.functional_ok:
        analysis.primary_reason = analysis.primary_reason or "error"
    for summary in analysis.summaries:
        if summary["category"] in {"data-loss", "isolation"}:
            analysis.stop_series = True
        if summary["duplicates"].isdigit() and int(summary["duplicates"]) > 0:
            analysis.stop_series = True
        if summary["restart_mismatch"].isdigit() and int(summary["restart_mismatch"]) > 0:
            analysis.stop_series = True

    functional = "ok" if analysis.functional_ok else "failed"
    diagnostics = "ok" if analysis.diagnostics_ok else "failed"
    status = "ok" if analysis.status_ok else "failed"
    add_safe_line(
        f"BRATSK_WALLET_RESULT phase={phase} functional={functional} diagnostics={diagnostics} status={status}"
    )
    if not analysis.functional_ok:
        add_safe_line(f"BRATSK_WALLET_FAILURE phase={phase} primary={analysis.primary_reason}")
    if analysis.errors:
        codes = ",".join(analysis.errors)
        add_safe_line(f"BRATSK_WALLET_DIAGNOSTICS_ERRORS phase={phase} codes={codes}")
    analysis.output_lines = safe_lines
    return analysis


class Report:
    """Aggregates phase analyses; a failed phase keeps the run failed."""

    def __init__(self):
        self.phases = []
        self.failed = False
        self.stop_series = False

    def add(self, analysis):
        self.phases.append(analysis)
        if not analysis.status_ok:
            self.failed = True
        if analysis.stop_series:
            self.stop_series = True

    @property
    def status_ok(self):
        return not self.failed


def build_markers():
    markers = []
    key = os.environ.get("BRATSK_SECRET_TEST_KEY", "")
    if key:
        markers.append(("profile", key))
        markers.append(("profile", key + "-other"))
    for value in (
        PASSWORD,
        "пароль с пробелом и 🔑",
        "второй пароль",
        "другой профиль",
        "keep-when-locked",
        "bratsk-stress-",
        "not-stored",
    ):
        markers.append(("value", value))
    extra = os.environ.get("BRATSK_SECRET_TEST_FORBIDDEN", "")
    for item in extra.split(","):
        if item:
            markers.append(("external", item))
    daemon_marker = os.environ.get("BRATSK_SECRET_TEST_DAEMON_MARKER", "")
    if daemon_marker:
        markers.append(("daemon", daemon_marker))
    return markers


def bounded_wait(
    predicate,
    timeout,
    interval=0.1,
    *,
    clock=time.monotonic,
    sleep=time.sleep,
    on_error=(),
    before_poll=None,
):
    deadline = clock() + max(0.0, timeout)
    while True:
        try:
            if before_poll is not None:
                before_poll()
            result = predicate()
            if result:
                return result
        except on_error:
            pass
        now = clock()
        if now >= deadline:
            return None
        sleep(min(interval, max(0.0, deadline - now)))


def owner_status(daemon_poll, current_owner, original_owner):
    daemon_state = "running" if daemon_poll is None else "exited"
    if original_owner is None:
        owner_state = "unknown"
    elif current_owner is None:
        owner_state = "missing"
    elif current_owner == original_owner:
        owner_state = "original"
    else:
        owner_state = "changed"
    return daemon_state, owner_state


def can_use_previous_owner(daemon_poll, current_owner, original_owner):
    daemon_state, owner_state = owner_status(daemon_poll, current_owner, original_owner)
    return daemon_state == "running" and owner_state == "original"


def cleanup_lock_allowed(failed, daemon_poll, current_owner, original_owner):
    if failed:
        return False
    return can_use_previous_owner(daemon_poll, current_owner, original_owner)


def stop_process(process, timeout=5):
    if process is None:
        return "absent"
    if process.poll() is not None:
        return "exited"
    try:
        process.terminate()
    except OSError:
        pass
    try:
        process.wait(timeout=timeout)
        return "exited"
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=timeout)
            return "killed"
        except subprocess.TimeoutExpired:
            return "stuck"


def child_timeout_seconds(phase, cycles):
    override = os.environ.get("KWALLET_TEST_CHILD_TIMEOUT")
    if override is not None:
        value = override.strip()
        if value.isdigit() and int(value) > 0:
            return int(value)
    if phase == "repeat":
        return 300
    if phase in {"write-stress", "verify-stress"}:
        return 30 + 5 * cycles
    return 60


def wallet_call(path, interface, method, signature, args, destination=SERVICE):
    if Gio is None:
        raise SafeFailure("dependencies")
    flags = Gio.DBusCallFlags.NO_AUTO_START
    return _bus.call_sync(
        destination,
        path,
        interface,
        method,
        GLib.Variant(signature, args),
        None,
        flags,
        5000,
        None,
    ).unpack()


def call(path, interface, method, signature, args, destination=SERVICE):
    if destination == SERVICE:
        require_service_owner()
    return wallet_call(path, interface, method, signature, args, destination)


def owner_or_none(name, timeout_ms=2000):
    if Gio is None:
        return None
    try:
        return _bus.call_sync(
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "GetNameOwner",
            GLib.Variant("(s)", (name,)),
            None,
            Gio.DBusCallFlags.NO_AUTO_START,
            timeout_ms,
            None,
        ).unpack()[0]
    except Exception:
        return None


def require_service_owner():
    if DAEMON is None or _original_owner is None:
        raise SafeFailure("owner_unknown")
    if DAEMON.poll() is not None:
        raise SafeFailure("daemon_exited")
    current = owner_or_none(SERVICE)
    if current is None:
        raise SafeFailure("owner_missing")
    if current != _original_owner:
        raise SafeFailure("owner_changed")


def pump_glib_main_context():
    if GLib is None:
        return
    context = GLib.MainContext.default()
    if context is None:
        return
    while context.pending():
        context.iteration(False)


def wait_for(predicate, description, timeout=20):
    result = bounded_wait(
        predicate,
        timeout,
        on_error=(GLib.Error,) if GLib is not None else (),
        before_poll=pump_glib_main_context,
    )
    if not result:
        raise SafeFailure("timeout", description)
    return result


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
    button = bounded_wait(lambda: visible(name=name), 20)
    if not button:
        raise SafeFailure("dialog_timeout", "control")
    if not button[0].queryAction().doAction(0):
        raise SafeFailure("dialog_action", "control")


def prompt(path, create=False):
    completed = []
    subscription = _bus.signal_subscribe(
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
        if len(fields) != (2 if create else 1):
            raise SafeFailure("dialog_fields")
        for field in fields:
            if not field.queryEditableText().setTextContents(PASSWORD):
                raise SafeFailure("dialog_password")
        click("OK")
        wait_for(lambda: completed, "Wallet prompt did not complete")
        if completed[0][0] is not False:
            raise SafeFailure("dialog_dismissed")
    finally:
        _bus.signal_unsubscribe(subscription)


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
    if path == "/":
        raise SafeFailure("default_missing")
    _, pending = call(SERVICE_PATH, INTERFACE, "Unlock", "(ao)", ([path],))
    if pending != "/":
        prompt(pending)
    wait_for(unlocked, "Default collection still locked")


def create_collection():
    _, pending = call(
        SERVICE_PATH,
        INTERFACE,
        "CreateCollection",
        "(a{sv}s)",
        (
            {
                "org.freedesktop.Secret.Collection.Label": GLib.Variant("s", "bratsk-test"),
            },
            "default",
        ),
    )
    if pending == "/":
        raise SafeFailure("create_collection_prompt")
    prompt(pending, create=True)
    wait_for(unlocked, "New default collection is not unlocked")


def close_wallet_if_owned():
    daemon_poll = DAEMON.poll()
    current = owner_or_none(SERVICE)
    if not cleanup_lock_allowed(False, daemon_poll, current, _original_owner):
        daemon_state, owner_state = owner_status(daemon_poll, current, _original_owner)
        return owner_state if daemon_state == "running" else daemon_state
    try:
        path = default_collection()
        if path != "/" and unlocked():
            call(SERVICE_PATH, INTERFACE, "Lock", "(ao)", ([path],))
        return "locked"
    except SafeFailure:
        return "failed"


def run_phase_child(phase):
    env = os.environ.copy()
    env["BRATSK_SECRET_TEST_PHASE"] = phase
    timeout = child_timeout_seconds(phase, _cycles)
    try:
        completed = subprocess.run(
            [BIN, "--ignored", "--exact", "secret_service_integration", "--nocapture"],
            env=env,
            capture_output=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        return analyze_child_output(
            phase,
            124,
            exc.stdout,
            exc.stderr,
            _expect_diagnostics,
            _markers,
            timed_out=True,
        )
    return analyze_child_output(
        phase,
        completed.returncode,
        completed.stdout,
        completed.stderr,
        _expect_diagnostics,
        _markers,
    )


def run_phase(phase):
    analysis = run_phase_child(phase)
    for line in analysis.output_lines:
        print(line, flush=True)
    if analysis.functional_ok and visible(role="dialog"):
        analysis.functional_ok = False
        analysis.status_ok = False
        analysis.primary_reason = "unexpected_dialog"
        analysis.output_lines.append(
            f"BRATSK_WALLET_FAILURE phase={phase} primary=unexpected_dialog"
        )
        print(f"BRATSK_WALLET_FAILURE phase={phase} primary=unexpected_dialog", flush=True)
    return analysis


def prepare_phase(phase):
    path = default_collection()
    if phase == "write":
        if path != "/":
            raise SafeFailure("default_exists")
        analysis = run_phase("missing-default")
        if not analysis.status_ok:
            return analysis
        create_collection()
        return None
    if phase == "write-stress":
        if path == "/":
            create_collection()
        else:
            unlock()
        return None
    if path == "/":
        raise SafeFailure("default_missing")
    unlock()
    return None


def analyze_files(argv):
    if len(argv) != 5:
        print("BRATSK_WALLET_RESULT phase=unknown functional=failed diagnostics=failed status=failed", flush=True)
        return 2
    phase, returncode_text, stdout_path, stderr_path = argv[1:]
    if not SAFE_TOKEN.fullmatch(phase) or (phase not in KNOWN_PHASES and phase != "unknown"):
        print("BRATSK_WALLET_RESULT phase=unknown functional=failed diagnostics=failed status=failed", flush=True)
        print("BRATSK_WALLET_DIAGNOSTICS_ERRORS phase=unknown codes=invalid_phase", flush=True)
        return 2
    try:
        returncode = int(returncode_text)
    except ValueError:
        returncode = 1
    try:
        stdout = Path(stdout_path).read_text(encoding="utf-8", errors="replace")
        stderr = Path(stderr_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        print(
            f"BRATSK_WALLET_RESULT phase={phase} functional=failed diagnostics=failed status=failed",
            flush=True,
        )
        print(
            f"BRATSK_WALLET_DIAGNOSTICS_ERRORS phase={phase} codes=output_unreadable",
            flush=True,
        )
        return 2
    expect = os.environ.get("KWALLET_TEST_EXPECT_DIAGNOSTICS") == "1"
    analysis = analyze_child_output(
        phase,
        returncode,
        stdout,
        stderr,
        expect,
        build_markers(),
        timed_out=returncode == 124,
    )
    for line in analysis.output_lines:
        print(line, flush=True)
    return 0 if analysis.status_ok else 1


def main(argv=None):
    global ROOT, BIN, PHASE, DAEMON, APP, _bus, _original_owner
    global _expect_diagnostics, _markers, _cycles

    arguments = sys.argv if argv is None else argv
    if len(arguments) >= 2 and arguments[1] == "--analyze":
        return analyze_files(arguments[1:])
    if len(arguments) != 3:
        print("FAIL wallet session: usage", file=sys.stderr)
        return 2
    if Gio is None or GLib is None or pyatspi is None:
        print("FAIL wallet session: dependencies unavailable", file=sys.stderr)
        return 2

    ROOT = Path(os.environ["BRATSK_KWALLET_TEST_ROOT"])
    if not (ROOT.is_dir() and ROOT.stat().st_uid == os.getuid()):
        print("FAIL wallet session: unsafe test root", file=sys.stderr)
        return 2
    for variable, child in [
        ("XDG_DATA_HOME", "data"),
        ("XDG_CONFIG_HOME", "config"),
        ("XDG_CACHE_HOME", "cache"),
        ("XDG_RUNTIME_DIR", "runtime"),
    ]:
        if Path(os.environ[variable]) != ROOT / child:
            print("FAIL wallet session: unsafe XDG path", file=sys.stderr)
            return 2
    BIN, PHASE = arguments[1], arguments[2]
    if not SAFE_TOKEN.fullmatch(PHASE) or (PHASE not in KNOWN_PHASES and PHASE != "unknown"):
        print("FAIL wallet session: invalid phase", file=sys.stderr)
        return 2
    DAEMON = os.environ["BRATSK_KWALLET_DAEMON"]
    APP = Path(DAEMON).name
    _expect_diagnostics = os.environ.get("KWALLET_TEST_EXPECT_DIAGNOSTICS") == "1"
    _markers = build_markers()
    cycles_text = os.environ.get("BRATSK_KWALLET_STRESS_CYCLES", "10")
    _cycles = int(cycles_text) if cycles_text.isdigit() and 1 <= int(cycles_text) <= 50 else 10

    def handle_signal(_signum, _frame):
        raise SafeFailure("interrupted")

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    failed = False
    primary = ""
    daemon = None
    try:
        _bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
    except Exception:
        print(f"BRATSK_WALLET_FAILURE phase={PHASE} primary=session_bus", flush=True)
        print(f"BRATSK_WALLET_SESSION_RESULT phase={PHASE} status=failed", flush=True)
        return 1
    log_path = ROOT / (PHASE + ".log")
    with log_path.open("w") as log:
        try:
            daemon = subprocess.Popen([DAEMON], stdout=log, stderr=log)
        except OSError:
            print(f"BRATSK_WALLET_FAILURE phase={PHASE} primary=daemon_start", flush=True)
            print(f"BRATSK_WALLET_SESSION_RESULT phase={PHASE} status=failed", flush=True)
            return 1
        DAEMON = daemon
        try:
            def wait_owner():
                if daemon.poll() is not None:
                    raise SafeFailure("daemon_exited")
                return owner_or_none(SERVICE)

            result = bounded_wait(
                wait_owner,
                timeout=20,
                on_error=(),
            )
            if not result:
                raise SafeFailure("timeout", "owner_wait")
            _original_owner = result
            expected_name_owner = owner_or_none("org.kde." + APP)
            if expected_name_owner != result:
                raise SafeFailure("owner_mismatch")
            pid = wallet_call(
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "GetConnectionUnixProcessID",
                "(s)",
                (result,),
                "org.freedesktop.DBus",
            )[0]
            if pid != daemon.pid:
                raise SafeFailure("owner_pid")
            print("PASS Secret Service owner: " + APP, flush=True)

            def record_failure(analysis, fallback):
                if analysis.functional_ok and not analysis.diagnostics_ok:
                    return "diagnostics"
                return analysis.primary_reason or fallback

            failure_analysis = prepare_phase(PHASE)
            if failure_analysis is not None and not failure_analysis.status_ok:
                failed = True
                primary = record_failure(failure_analysis, "prepare")
            else:
                analysis = run_phase(PHASE)
                if not analysis.status_ok:
                    failed = True
                    primary = record_failure(analysis, "phase")
                elif PHASE == "locked":
                    unlock()
                    after = run_phase("read-after-lock")
                    if not after.status_ok:
                        failed = True
                        primary = record_failure(after, "read_after_lock")
                if not failed:
                    close_state = close_wallet_if_owned()
                    if close_state != "locked":
                        failed = True
                        primary = "cleanup_" + close_state
                        print(f"BRATSK_WALLET_FAILURE phase={PHASE} primary={primary}", flush=True)
        except SafeFailure as exc:
            failed = True
            primary = primary or exc.code
            print(f"BRATSK_WALLET_FAILURE phase={PHASE} primary={primary}", flush=True)
        except BaseException:
            failed = True
            primary = primary or "internal"
            print(f"BRATSK_WALLET_FAILURE phase={PHASE} primary={primary}", flush=True)
        finally:
            if failed:
                daemon_state, owner_state = owner_status(
                    daemon.poll(),
                    owner_or_none(SERVICE),
                    _original_owner,
                )
                print(
                    f"BRATSK_WALLET_SESSION phase={PHASE} daemon={daemon_state} owner={owner_state}",
                    flush=True,
                )
            cleanup_state = stop_process(daemon)
            if cleanup_state == "stuck":
                print(f"BRATSK_WALLET_CLEANUP phase={PHASE} status=stuck", flush=True)
                if not failed:
                    failed = True
                    primary = "cleanup"
    print(
        f"BRATSK_WALLET_SESSION_RESULT phase={PHASE} status={'failed' if failed else 'ok'}",
        flush=True,
    )
    if failed and not primary:
        print(f"BRATSK_WALLET_FAILURE phase={PHASE} primary=error", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
