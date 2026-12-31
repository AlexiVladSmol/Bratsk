"""Pure unit tests for the isolated KWallet/Secret Service scenario helpers."""

import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import kwallet_session as ks


def event_line(**overrides):
    fields = {
        "event": "secret_store",
        "series": "1",
        "operation": "1",
        "phase": "write",
        "kind": "set",
        "stage": "complete",
        "category": "ok",
        "dbus_code": "unknown",
        "duration_ms": "1",
    }
    fields.update(overrides)
    return " ".join(f"{key}={fields[key]}" for key in ks.EVENT_FIELDS)


def summary_line(phase="write", status="ok", category="ok", failure_step="none", **overrides):
    fields = {
        "phase": phase,
        "status": status,
        "category": category,
        "failure_step": failure_step,
        "duplicates": "not_checked",
        "restart_mismatch": "not_checked",
    }
    for kind in ks.SUMMARY_KINDS:
        fields[f"planned_{kind}"] = "0"
        fields[f"executed_{kind}"] = "0"
        fields[f"succeeded_{kind}"] = "0"
        fields[f"failed_{kind}"] = "0"
        fields[f"skipped_{kind}"] = "0"
    fields.update(overrides)
    return ks.render_summary(fields)


def check_line(phase="write-stress", profile="A", matches="1", value="previous"):
    return f"BRATSK_WALLET_CHECK phase={phase} profile={profile} matches={matches} value={value}"


class EventTests(unittest.TestCase):
    def test_parser_accepts_contract_line_and_json(self):
        line = event_line(stage="create_item", category="dbus", dbus_code="access_denied")
        parsed = ks.parse_event_line(line)
        self.assertEqual(parsed["stage"], "create_item")
        self.assertEqual(ks.validate_event(parsed, "write"), [])
        json_line = (
            '{"event":"secret_store","series":1,"operation":2,"phase":"write-stress",'
            '"kind":"get","stage":"complete","category":"ok","dbus_code":"unknown","duration_ms":3}'
        )
        parsed_json = ks.parse_event_line(json_line)
        self.assertEqual(parsed_json["phase"], "write-stress")
        self.assertEqual(ks.validate_event(parsed_json, "write-stress"), [])

    def test_parser_rejects_extra_fields_and_raw_messages(self):
        with_extra = event_line() + " raw=secret"
        self.assertIsNone(ks.parse_event_line(with_extra))
        self.assertTrue(ks.looks_like_event_line(with_extra))
        raw = event_line(stage="connect_bus", category="connection") + " message=secret"
        self.assertIsNone(ks.parse_event_line(raw))

    def test_validator_enforces_fixed_lists_and_phase_contract(self):
        parsed = ks.parse_event_line(event_line(phase="replace"))
        self.assertIn("phase_mismatch", ks.validate_event(parsed, "write"))
        parsed = ks.parse_event_line(event_line(stage="invented_stage"))
        self.assertIn("invalid_stage", ks.validate_event(parsed, "write"))
        parsed = ks.parse_event_line(event_line(category="raw_error_text"))
        self.assertIn("invalid_category", ks.validate_event(parsed, "write"))
        parsed = ks.parse_event_line(event_line(dbus_code="org.freedesktop.DBus.Error.Failed"))
        self.assertIn("invalid_dbus_code", ks.validate_event(parsed, "write"))
        parsed = ks.parse_event_line(event_line(phase="unknown"))
        self.assertEqual(ks.validate_event(parsed, "delete"), [])

    def test_non_agreed_phase_may_be_unknown_but_agreed_phase_must_match(self):
        parsed = ks.parse_event_line(event_line(phase="unknown"))
        self.assertEqual(ks.validate_event(parsed, "unavailable"), [])
        self.assertIn("phase_mismatch", ks.validate_event(parsed, "write"))
        parsed = ks.parse_event_line(event_line(phase="delete"))
        self.assertIn("invalid_phase", ks.validate_event(parsed, "delete"))

    def test_validator_rejects_wrong_event_name_and_non_ascii_numbers(self):
        parsed = ks.parse_event_line(event_line(event="SAFE_MARKER_ABC"))
        self.assertIn("unsafe_event", ks.validate_event(parsed, "write"))
        for field in ("series", "operation", "duration_ms"):
            with self.subTest(field=field):
                parsed = ks.parse_event_line(event_line(**{field: "²"}))
                self.assertIn("invalid_" + field, ks.validate_event(parsed, "write"))


class SummaryTests(unittest.TestCase):
    def test_summary_roundtrip_and_counts_validation(self):
        line = summary_line(
            planned_create="3",
            executed_create="2",
            succeeded_create="2",
            failed_create="0",
            skipped_create="1",
            duplicates="0",
            restart_mismatch="unknown",
        )
        parsed = ks.parse_summary_line(line)
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed["skipped_create"], "1")
        self.assertEqual(ks.render_summary(parsed), line)
        bad = summary_line(
            planned_create="3",
            executed_create="2",
            succeeded_create="1",
            failed_create="0",
            skipped_create="1",
        )
        self.assertIsNone(ks.parse_summary_line(bad))
        bad_skip = summary_line(
            planned_create="3",
            executed_create="2",
            succeeded_create="2",
            failed_create="0",
            skipped_create="2",
        )
        self.assertIsNone(ks.parse_summary_line(bad_skip))

    def test_check_line_validation(self):
        parsed = ks.parse_check_line(check_line(matches="unknown", value="unknown"))
        self.assertEqual(parsed["value"], "unknown")
        self.assertIsNone(ks.parse_check_line(check_line(profile="C")))
        self.assertIsNone(ks.parse_check_line(check_line(value="leaked")))
        self.assertIsNone(ks.parse_check_line(check_line(matches="two")))

    def test_summary_rejects_unknown_failure_step_and_non_ascii_digits(self):
        self.assertIsNone(ks.parse_summary_line(summary_line(failure_step="SAFE_MARKER_ABC")))
        self.assertIsNone(ks.parse_summary_line(summary_line(planned_create="²")))
        self.assertIsNone(ks.parse_summary_line(summary_line(duplicates="١٢٣")))
        parsed = ks.parse_summary_line(summary_line(failure_step="verify_a_preserved"))
        self.assertIsNotNone(parsed)


class AnalyzerTests(unittest.TestCase):
    markers = [
        ("profile", "Bratsk/тест-синтетика"),
        ("value", "bratsk-wallet-fixture"),
        ("external", "external-error-marker"),
        ("daemon", "daemon-stderr-marker"),
    ]

    def valid_write_events(self):
        return "\n".join(
            [
                event_line(kind="get", stage="complete", category="ok"),
                event_line(kind="set", stage="complete", category="ok"),
                event_line(kind="delete", stage="complete", category="ok"),
            ]
        )

    def test_diagnostic_mode_validates_and_relays_safe_lines(self):
        stdout = "\n".join(
            [
                "running 1 test",
                check_line(),
                summary_line(planned_read="4", executed_read="4", succeeded_read="4", skipped_read="0"),
            ]
        )
        stderr = self.valid_write_events() + "\n"
        analysis = ks.analyze_child_output(
            "write", 0, stdout, stderr, True, self.markers
        )
        self.assertTrue(analysis.status_ok)
        report = "\n".join(analysis.output_lines)
        self.assertIn("event=secret_store", report)
        self.assertIn("BRATSK_WALLET_SUMMARY", report)
        self.assertIn("BRATSK_WALLET_CHECK", report)
        self.assertNotIn("running 1 test", report)

    def test_raw_child_stderr_and_markers_never_reach_report(self):
        raw = "\n".join(
            [
                "thread panicked: Bratsk/тест-синтетика password bratsk-wallet-fixture",
                "daemon-stderr-marker external-error-marker",
                event_line(stage="create_item", category="raw secret text"),
            ]
        )
        stdout = summary_line(
            phase="write-stress",
            status="ok",
            planned_create="2",
            executed_create="2",
            succeeded_create="2",
            skipped_create="0",
            duplicates="0",
        )
        analysis = ks.analyze_child_output(
            "write-stress", 0, stdout, raw, True, self.markers
        )
        self.assertFalse(analysis.status_ok)
        self.assertTrue(analysis.functional_ok)
        report = "\n".join(analysis.output_lines)
        for marker in (
            "Bratsk/тест-синтетика",
            "bratsk-wallet-fixture",
            "daemon-stderr-marker",
            "external-error-marker",
            "raw secret text",
        ):
            self.assertNotIn(marker, report)
        self.assertIn("leak_profile", report)
        self.assertIn("leak_value", report)
        self.assertIn("leak_daemon", report)
        self.assertIn("leak_external", report)

    def test_ordinary_build_rejects_diagnostic_events(self):
        clean = ks.analyze_child_output(
            "write",
            0,
            summary_line(),
            "test secret_service_integration ... ok",
            False,
            self.markers,
        )
        self.assertTrue(clean.status_ok)
        with_event = ks.analyze_child_output(
            "write", 0, summary_line(), event_line(kind="set"), False, self.markers
        )
        self.assertFalse(with_event.status_ok)
        self.assertTrue(with_event.functional_ok)
        self.assertIn("unexpected_diagnostics", with_event.errors)
        self.assertNotIn("event=secret_store", "\n".join(with_event.output_lines))

    def test_diagnostic_missing_or_malformed_events_fail_diagnostics_only(self):
        missing = ks.analyze_child_output(
            "write-stress", 0, summary_line(phase="write-stress"), "", True, self.markers
        )
        self.assertFalse(missing.status_ok)
        self.assertTrue(missing.functional_ok)
        self.assertIn("events_missing", missing.errors)
        malformed = ks.analyze_child_output(
            "write-stress",
            0,
            summary_line(phase="write-stress"),
            event_line(phase="write-stress", kind="set") + " extra=value",
            True,
            self.markers,
        )
        self.assertIn("malformed_event", malformed.errors)
        self.assertTrue(malformed.functional_ok)

    def test_primary_failure_preserved_when_diagnostics_fail(self):
        stdout = summary_line(
            phase="write-stress",
            status="failed",
            category="data-loss",
            failure_step="verify_a_preserved",
        )
        stderr = "event=secret_store broken\nraw Bratsk/тест-синтетика\n"
        analysis = ks.analyze_child_output(
            "write-stress", 1, stdout, stderr, True, self.markers
        )
        self.assertFalse(analysis.functional_ok)
        self.assertFalse(analysis.diagnostics_ok)
        self.assertEqual(analysis.primary_reason, "data-loss:verify_a_preserved")
        self.assertTrue(analysis.stop_series)
        report = "\n".join(analysis.output_lines)
        self.assertIn("primary=data-loss:verify_a_preserved", report)
        self.assertNotIn("Bratsk/тест-синтетика", report)
        self.assertIn("functional=failed diagnostics=failed", report)

    def test_timeout_is_reported_without_raw_exception(self):
        analysis = ks.analyze_child_output(
            "write-stress",
            124,
            "",
            "timeout with Bratsk/тест-синтетика",
            True,
            self.markers,
            timed_out=True,
        )
        self.assertEqual(analysis.primary_reason, "timeout")
        self.assertNotIn("Bratsk/тест-синтетика", "\n".join(analysis.output_lines))

    def test_markers_in_parsed_fields_are_rejected_and_never_emitted(self):
        markers = self.markers + [("external", "SAFE_MARKER_ABC"), ("value", "²")]
        cases = [
            (
                "write-stress",
                1,
                summary_line(
                    phase="write-stress",
                    status="failed",
                    category="error",
                    failure_step="SAFE_MARKER_ABC",
                ),
                "",
            ),
            ("write", 0, summary_line(), event_line(event="SAFE_MARKER_ABC")),
            ("write", 0, summary_line(), event_line(duration_ms="²")),
        ]
        for phase, returncode, stdout, stderr in cases:
            with self.subTest(phase=phase, stream=stderr[:16]):
                analysis = ks.analyze_child_output(
                    phase, returncode, stdout, stderr, True, markers
                )
                self.assertFalse(analysis.status_ok)
                report = "\n".join(analysis.output_lines)
                self.assertNotIn("SAFE_MARKER_ABC", report)
                self.assertNotIn("²", report)


class PhaseContractTests(unittest.TestCase):
    def test_default_failure_is_attributed_to_default_stage(self):
        events = [
            ks.parse_event_line(event_line(phase="unknown", kind=kind, stage="get_default", category="not_found"))
            for kind in ("get", "set", "delete")
        ]
        self.assertEqual(ks.validate_phase_events("missing-default", events), [])
        wrong = [dict(events[0], stage="create_item"), *events[1:]]
        self.assertIn("default_misattributed_to_create", ks.validate_phase_events("missing-default", wrong))

    def test_locked_failure_is_attributed_to_unlock_stage(self):
        events = [
            ks.parse_event_line(event_line(phase="unknown", kind="set", stage="complete", category="ok")),
            *[
                ks.parse_event_line(
                    event_line(phase="unknown", kind=kind, stage="ensure_unlocked", category="locked")
                )
                for kind in ("get", "set", "delete")
            ],
        ]
        self.assertEqual(ks.validate_phase_events("locked", events), [])
        wrong = [events[0], dict(events[1], stage="create_item"), *events[2:]]
        self.assertIn("lock_misattributed_to_create", ks.validate_phase_events("locked", wrong))

    def test_unavailable_failure_is_before_write(self):
        events = [
            ks.parse_event_line(
                event_line(phase="unknown", kind=kind, stage="connect_bus", category="connection")
            )
            for kind in ("get", "set", "delete")
        ]
        self.assertEqual(ks.validate_phase_events("unavailable", events), [])
        wrong = [dict(events[0], stage="get_default"), *events[1:]]
        self.assertIn("connect_misattributed", ks.validate_phase_events("unavailable", wrong))

    def test_write_success_requires_complete_stages(self):
        events = [
            ks.parse_event_line(event_line(kind=kind, stage="complete", category="ok"))
            for kind in ("get", "set", "delete")
        ]
        self.assertEqual(ks.validate_phase_events("write", events), [])
        missing = events[:2]
        self.assertIn("write_stage_delete", ks.validate_phase_events("write", missing))

    def test_unfinished_operation_is_a_diagnostic_failure(self):
        events = [
            ks.parse_event_line(event_line(stage="unfinished", category="other"))
        ]
        self.assertIn("unfinished_operation", ks.validate_phase_events("write", events))

    def test_confirmation_stages_after_primary_failure_are_retained_and_safe(self):
        events = [
            ks.parse_event_line(
                event_line(
                    phase="write-stress",
                    operation="2",
                    kind="set",
                    stage="create_item",
                    category="dbus",
                    dbus_code="service_unknown",
                )
            ),
            ks.parse_event_line(
                event_line(
                    phase="write-stress",
                    operation="2",
                    kind="set",
                    stage="search",
                    category="dbus",
                    dbus_code="service_unknown",
                )
            ),
            ks.parse_event_line(
                event_line(
                    phase="write-stress",
                    operation="4",
                    kind="delete",
                    stage="delete",
                    category="dbus",
                    dbus_code="service_unknown",
                )
            ),
            ks.parse_event_line(
                event_line(
                    phase="write-stress",
                    operation="4",
                    kind="delete",
                    stage="complete",
                    category="ok",
                )
            ),
        ]
        self.assertEqual(
            ks.validate_phase_events("write-stress", events, functional_failed=True), []
        )
        stderr = "\n".join(ks.render_event(event) for event in events)
        stdout = summary_line(
            phase="write-stress",
            status="failed",
            category="error",
            failure_step="create",
            planned_create="2",
            executed_create="1",
            failed_create="1",
            skipped_create="1",
        )
        markers = [("profile", "Bratsk/тест-синтетика"), ("value", "bratsk-wallet-fixture")]
        analysis = ks.analyze_child_output(
            "write-stress", 1, stdout, stderr, True, markers
        )
        self.assertFalse(analysis.functional_ok)
        self.assertTrue(analysis.diagnostics_ok, analysis.errors)
        self.assertEqual(analysis.primary_reason, "error:create")
        self.assertEqual(len(analysis.events), 4)
        report = "\n".join(analysis.output_lines)
        self.assertIn("operation=2 phase=write-stress kind=set stage=search", report)
        self.assertIn("operation=4 phase=write-stress kind=delete stage=complete", report)
        self.assertNotIn("stage=unfinished", report)
        self.assertNotIn("Bratsk/тест-синтетика", report)
        self.assertNotIn("bratsk-wallet-fixture", report)


class ReportAndLifecycleTests(unittest.TestCase):
    markers = []

    def test_report_keeps_failed_status_and_stop_series(self):
        report = ks.Report()
        ok = ks.analyze_child_output("write", 0, summary_line(), "", False, self.markers)
        report.add(ok)
        self.assertTrue(report.status_ok)
        failed = ks.analyze_child_output(
            "verify-stress",
            1,
            summary_line(
                phase="verify-stress",
                status="failed",
                category="isolation",
                failure_step="verify_search_a",
                duplicates="1",
            ),
            "",
            False,
            self.markers,
        )
        report.add(failed)
        self.assertFalse(report.status_ok)
        self.assertTrue(report.stop_series)
        later = ks.analyze_child_output(
            "write", 0, summary_line(), "", False, self.markers
        )
        report.add(later)
        self.assertFalse(report.status_ok)
        self.assertTrue(report.stop_series)
        self.assertEqual(len(report.phases), 3)

    def test_restart_mismatch_marks_stop_series(self):
        analysis = ks.analyze_child_output(
            "verify-stress",
            1,
            summary_line(
                phase="verify-stress",
                status="failed",
                category="data-loss",
                failure_step="verify_a",
                restart_mismatch="1",
            ),
            "",
            False,
            self.markers,
        )
        self.assertTrue(analysis.stop_series)

    def test_owner_and_daemon_failure_states(self):
        self.assertEqual(ks.owner_status(None, "owner-1", "owner-1"), ("running", "original"))
        self.assertEqual(ks.owner_status(0, "owner-1", "owner-1"), ("exited", "original"))
        self.assertEqual(ks.owner_status(None, None, "owner-1"), ("running", "missing"))
        self.assertEqual(ks.owner_status(None, "owner-2", "owner-1"), ("running", "changed"))
        self.assertEqual(ks.owner_status(None, "owner-1", None), ("running", "unknown"))
        self.assertTrue(ks.can_use_previous_owner(None, "owner-1", "owner-1"))
        self.assertFalse(ks.can_use_previous_owner(None, "owner-2", "owner-1"))
        self.assertFalse(ks.can_use_previous_owner(7, "owner-1", "owner-1"))
        self.assertFalse(ks.can_use_previous_owner(None, None, "owner-1"))
        self.assertTrue(ks.cleanup_lock_allowed(False, None, "owner-1", "owner-1"))
        self.assertFalse(ks.cleanup_lock_allowed(True, None, "owner-1", "owner-1"))
        self.assertFalse(ks.cleanup_lock_allowed(False, None, "owner-2", "owner-1"))
        self.assertFalse(ks.cleanup_lock_allowed(False, 1, "owner-1", "owner-1"))

    def test_service_owner_checks_detect_missing_changed_and_exited(self):
        class FakeDaemon:
            def __init__(self, poll_value=None):
                self.poll_value = poll_value

            def poll(self):
                return self.poll_value

        daemon = FakeDaemon(None)
        with mock.patch.object(ks, "DAEMON", daemon), mock.patch.object(
            ks, "_original_owner", "owner-1"
        ), mock.patch.object(ks, "owner_or_none", return_value="owner-1"):
            self.assertIsNone(ks.require_service_owner())
        with mock.patch.object(ks, "DAEMON", FakeDaemon(0)), mock.patch.object(
            ks, "_original_owner", "owner-1"
        ):
            with self.assertRaises(ks.SafeFailure) as caught:
                ks.require_service_owner()
            self.assertEqual(caught.exception.code, "daemon_exited")
        with mock.patch.object(ks, "DAEMON", daemon), mock.patch.object(
            ks, "_original_owner", "owner-1"
        ), mock.patch.object(ks, "owner_or_none", return_value=None):
            with self.assertRaises(ks.SafeFailure) as caught:
                ks.require_service_owner()
            self.assertEqual(caught.exception.code, "owner_missing")
        with mock.patch.object(ks, "DAEMON", daemon), mock.patch.object(
            ks, "_original_owner", "owner-1"
        ), mock.patch.object(ks, "owner_or_none", return_value="owner-2"):
            with self.assertRaises(ks.SafeFailure) as caught:
                ks.require_service_owner()
            self.assertEqual(caught.exception.code, "owner_changed")

    def test_cleanup_lock_only_for_previous_live_owner(self):
        class FakeDaemon:
            def __init__(self, poll_value=None):
                self.poll_value = poll_value

            def poll(self):
                return self.poll_value

        with mock.patch.object(ks, "DAEMON", FakeDaemon(None)), mock.patch.object(
            ks, "_original_owner", "owner-1"
        ), mock.patch.object(ks, "owner_or_none", return_value="owner-2"), mock.patch.object(
            ks, "default_collection", side_effect=AssertionError("must not touch service")
        ):
            self.assertEqual(ks.close_wallet_if_owned(), "changed")
        with mock.patch.object(ks, "DAEMON", FakeDaemon(3)), mock.patch.object(
            ks, "_original_owner", "owner-1"
        ), mock.patch.object(ks, "owner_or_none", return_value="owner-1"), mock.patch.object(
            ks, "default_collection", side_effect=AssertionError("must not touch service")
        ):
            self.assertEqual(ks.close_wallet_if_owned(), "exited")
        with mock.patch.object(ks, "DAEMON", FakeDaemon(None)), mock.patch.object(
            ks, "_original_owner", "owner-1"
        ), mock.patch.object(ks, "owner_or_none", return_value="owner-1"), mock.patch.object(
            ks, "default_collection", return_value="/"
        ), mock.patch.object(ks, "call", side_effect=AssertionError("no lock needed")):
            self.assertEqual(ks.close_wallet_if_owned(), "locked")

    def test_stop_process_always_cleans_up(self):
        class FakeDaemon:
            def __init__(self, exit_on_terminate=True, exit_on_kill=True):
                self.poll_value = None
                self.exit_on_terminate = exit_on_terminate
                self.exit_on_kill = exit_on_kill
                self.terminated = 0
                self.killed = 0
                self.waits = 0

            def poll(self):
                return self.poll_value

            def terminate(self):
                self.terminated += 1
                if self.exit_on_terminate:
                    self.poll_value = 0

            def kill(self):
                self.killed += 1
                if self.exit_on_kill:
                    self.poll_value = -9

            def wait(self, timeout=None):
                self.waits += 1
                if self.poll_value is not None:
                    return self.poll_value
                raise subprocess.TimeoutExpired("daemon", timeout)

        already_exited = FakeDaemon()
        already_exited.poll_value = 0
        self.assertEqual(ks.stop_process(already_exited), "exited")
        self.assertEqual(already_exited.terminated, 0)

        normal = FakeDaemon()
        self.assertEqual(ks.stop_process(normal), "exited")
        self.assertEqual(normal.terminated, 1)
        self.assertEqual(normal.killed, 0)

        stubborn = FakeDaemon(exit_on_terminate=False, exit_on_kill=True)
        self.assertEqual(ks.stop_process(stubborn), "killed")
        self.assertEqual(stubborn.terminated, 1)
        self.assertEqual(stubborn.killed, 1)

        stuck = FakeDaemon(exit_on_terminate=False, exit_on_kill=False)
        self.assertEqual(ks.stop_process(stuck), "stuck")
        self.assertEqual(stuck.terminated, 1)
        self.assertEqual(stuck.killed, 1)

    def test_bounded_wait_runs_before_poll_hook(self):
        now = [0.0]
        state = {"pumped": 0, "result": None}

        def clock():
            return now[0]

        def sleep(seconds):
            now[0] += max(seconds, 0.01)

        def before_poll():
            state["pumped"] += 1
            if state["pumped"] >= 2:
                state["result"] = "ready"

        result = ks.bounded_wait(
            lambda: state["result"],
            1.0,
            interval=0.01,
            clock=clock,
            sleep=sleep,
            before_poll=before_poll,
        )
        self.assertEqual(result, "ready")
        self.assertEqual(state["pumped"], 2)

    def test_wait_for_pumps_glib_main_context(self):
        state = {"events": [], "result": None}

        class FakeError(Exception):
            pass

        class FakeContext:
            def pending(self):
                return bool(state["events"])

            def iteration(self, _blocking):
                state["events"].pop(0)()

        class FakeMainContext:
            @staticmethod
            def default():
                return FakeContext()

        class FakeGLib:
            Error = FakeError
            MainContext = FakeMainContext

        def on_idle():
            state["result"] = "ready"

        state["events"].append(on_idle)
        with mock.patch.object(ks, "GLib", FakeGLib):
            self.assertEqual(ks.wait_for(lambda: state["result"], "pumped", timeout=0.5), "ready")

    def test_bounded_wait_limits_polling_and_survives_errors(self):
        now = [0.0]
        slept = []

        def clock():
            return now[0]

        def sleep(seconds):
            slept.append(seconds)
            now[0] += seconds

        result = ks.bounded_wait(
            lambda: None, 0.35, interval=0.1, clock=clock, sleep=sleep
        )
        self.assertIsNone(result)
        self.assertLessEqual(sum(slept), 0.35 + 1e-9)
        self.assertGreater(len(slept), 0)
        calls = []

        def flaky():
            calls.append(1)
            if len(calls) < 3:
                raise ValueError("transient")
            return "owner"

        self.assertEqual(
            ks.bounded_wait(
                flaky, 1.0, interval=0.01, clock=clock, sleep=sleep, on_error=(ValueError,)
            ),
            "owner",
        )
        self.assertEqual(len(calls), 3)

    def test_analyze_cli_mode_is_sanitized(self):
        with tempfile.TemporaryDirectory(prefix="bratsk-kwallet-analyze-") as directory:
            work = Path(directory)
            stdout = work / "out"
            stderr = work / "err"
            stdout.write_text(
                summary_line(phase="write-stress", status="ok") + "\nraw marker\n",
                encoding="utf-8",
            )
            stderr.write_text("raw daemon stderr line\n", encoding="utf-8")
            env = {
                "KWALLET_TEST_EXPECT_DIAGNOSTICS": "0",
                "BRATSK_SECRET_TEST_FORBIDDEN": "external-error-marker",
                "BRATSK_SECRET_TEST_DAEMON_MARKER": "daemon-stderr-marker",
                "BRATSK_SECRET_TEST_KEY": "Bratsk/тест-cli",
            }
            output = io.StringIO()
            with mock.patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(output):
                rc = ks.analyze_files(["--analyze", "write-stress", "0", str(stdout), str(stderr)])
            report = output.getvalue()
            self.assertEqual(rc, 0)
            self.assertIn("BRATSK_WALLET_SUMMARY", report)
            self.assertNotIn("raw daemon stderr line", report)
            self.assertNotIn("raw marker", report)

    def test_analyze_cli_timeout_is_sanitized(self):
        with tempfile.TemporaryDirectory(prefix="bratsk-kwallet-analyze-") as directory:
            work = Path(directory)
            stdout = work / "out"
            stderr = work / "err"
            stdout.write_text("", encoding="utf-8")
            stderr.write_text("timeout with Bratsk/тест-cli\n", encoding="utf-8")
            env = {
                "KWALLET_TEST_EXPECT_DIAGNOSTICS": "1",
                "BRATSK_SECRET_TEST_KEY": "Bratsk/тест-cli",
            }
            output = io.StringIO()
            with mock.patch.dict(os.environ, env, clear=False), contextlib.redirect_stdout(output):
                rc = ks.analyze_files(
                    ["--analyze", "write-stress", "124", str(stdout), str(stderr)]
                )
            report = output.getvalue()
            self.assertEqual(rc, 1)
            self.assertIn("BRATSK_WALLET_FAILURE phase=write-stress primary=timeout", report)
            self.assertNotIn("Bratsk/тест-cli", report)


if __name__ == "__main__":
    unittest.main()
