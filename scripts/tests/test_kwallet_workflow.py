"""Контрактные проверки ручного диагностического workflow KWallet (#48).

Тесты работают без сети, Docker и установленного KWallet: проверяют
сохранность прежних триггеров, фаз, отчёта и встроенного в workflow фильтра
вывода на синтетических данных. Реальные KWallet 5/6 запускает CI.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "test-kwallet.yml"
KWALLET_SCRIPT = ROOT / "scripts" / "test-kwallet-linux.sh"
SECRET_SCRIPT = ROOT / "scripts" / "test-secret-service-linux.sh"

SUMMARY_KINDS = ("create", "replace", "read", "delete", "search")
SUMMARY_COUNTERS = ("planned", "executed", "succeeded", "failed", "skipped")


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _summary_line(**overrides):
    fields = {
        "phase": "write-stress",
        "status": "failed",
        "category": "error",
        "failure_step": "create",
        "duplicates": "0",
        "restart_mismatch": "not_checked",
    }
    for kind in SUMMARY_KINDS:
        for counter in SUMMARY_COUNTERS:
            fields[f"{counter}_{kind}"] = "0"
    fields["planned_create"] = "2"
    fields["executed_create"] = "1"
    fields["failed_create"] = "1"
    fields["skipped_create"] = "1"
    fields.update(overrides)
    keys = ["phase", "status", "category", "failure_step"]
    for kind in SUMMARY_KINDS:
        for counter in SUMMARY_COUNTERS:
            keys.append(f"{counter}_{kind}")
    keys.extend(["duplicates", "restart_mismatch"])
    return "BRATSK_WALLET_SUMMARY " + " ".join(f"{key}={fields[key]}" for key in keys)


def _event_line(**overrides):
    fields = {
        "event": "secret_store",
        "series": "9",
        "operation": "2",
        "phase": "write-stress",
        "kind": "set",
        "stage": "create_item",
        "category": "dbus",
        "dbus_code": "service_unknown",
        "duration_ms": "4",
    }
    fields.update(overrides)
    keys = [
        "event",
        "series",
        "operation",
        "phase",
        "kind",
        "stage",
        "category",
        "dbus_code",
        "duration_ms",
    ]
    return " ".join(f"{key}={fields[key]}" for key in keys)


def _extract_report_filter(text: str) -> str:
    marker = 'python3 - "$RAW" "$REPORT" "$status" <<\'PY\'\n'
    start = text.index(marker) + len(marker)
    match = re.search(r"^          PY$", text[start:], re.MULTILINE)
    if match is None:
        raise AssertionError("не найден конец встроенного фильтра отчёта")
    return textwrap.dedent(text[start : start + match.start()])


def _extract_step(text: str, marker: str) -> str:
    start = text.index(marker)
    tail = text[start + len(marker) :]
    match = re.search(r"(?m)^      - ", tail)
    if match is None:
        return text[start:]
    return text[start : start + len(marker) + match.start()]


def _extract_run_block(step: str) -> str:
    match = re.search(r"(?m)^        run: \|\n((?:          .*\n?)+)", step)
    if match is None:
        raise AssertionError("не найден блок run: | в шаге workflow")
    return textwrap.dedent(match.group(1))


def _run_report_filter(work: Path, script: str, raw_lines: list[str], status: str):
    filter_path = work / "report_filter.py"
    filter_path.write_text(script, encoding="utf-8")
    raw_path = work / "raw.log"
    report_path = work / "report.log"
    raw_path.write_text("\n".join(raw_lines) + ("\n" if raw_lines else ""), encoding="utf-8")
    completed = subprocess.run(
        [sys.executable, str(filter_path), str(raw_path), str(report_path), status],
        capture_output=True,
        text=True,
        check=False,
    )
    report = report_path.read_text(encoding="utf-8") if report_path.exists() else ""
    return completed, report


class KWalletWorkflowContractTests(unittest.TestCase):
    def test_reusable_and_manual_triggers_are_preserved(self):
        text = _read(WORKFLOW)
        self.assertRegex(
            text,
            r"(?m)^on:\n  workflow_call:\n  workflow_dispatch:\n",
        )
        self.assertIn("      diagnostics:\n", text)
        self.assertIn("        type: boolean\n        default: false\n", text)
        self.assertIn("      stress_cycles:\n", text)
        self.assertIn("        type: choice\n        options:\n          - '10'\n          - '50'\n        default: '10'\n", text)
        self.assertIn("permissions:\n  contents: read\n", text)
        self.assertRegex(text, r"(?m)^    timeout-minutes: 25$")
        for version, image, daemon, packages in (
            ("'5'", "ubuntu:24.04", "kwalletd5", "libkf5wallet-bin libqca-qt5-2-plugins"),
            ("'6'", "debian:13-slim", "kwalletd6", "kwallet6 libqca-qt6-plugins"),
        ):
            self.assertIn(f"version: {version}", text)
            self.assertIn(f"image: {image}", text)
            self.assertIn(f"daemon: {daemon}", text)
            self.assertIn(f"packages: {packages}", text)

    def test_diagnostics_are_manual_only_and_legacy_defaults_are_preserved(self):
        text = _read(WORKFLOW)
        self.assertIn(
            "DIAGNOSTICS: ${{ github.event_name == 'workflow_dispatch' && inputs.diagnostics && '1' || '' }}",
            text,
        )
        self.assertIn('if [[ "${DIAGNOSTICS:-}" == "1" ]]; then', text)
        self.assertIn("--features kwallet-diagnostics", text)
        self.assertIn("bash scripts/test-kwallet-linux.sh > \"$RAW\" 2>&1", text)
        for script, label in (
            (KWALLET_SCRIPT, "KWallet"),
            (SECRET_SCRIPT, "Secret Service"),
        ):
            body = _read(script)
            self.assertIn(
                'phases_text="write replace delete locked after-lock repeat no-default unavailable"',
                body,
            )
            self.assertIn(
                'phases_text="write replace delete locked after-lock repeat write-stress verify-stress no-default unavailable"',
                body,
            )
            self.assertIn('export KWALLET_TEST_EXPECT_DIAGNOSTICS=0', body)
            self.assertIn("invalid BRATSK_KWALLET_DIAGNOSTICS", body)
            self.assertIn("BRATSK_KWALLET_STRESS_CYCLES must be 1..50", body)

    def test_only_sanitized_report_is_published_and_raw_logs_removed(self):
        text = _read(WORKFLOW)
        self.assertNotIn("tee \"$RUNNER_TEMP/kwallet.log\"", text)
        self.assertNotIn("cat \"$RAW\"", text)
        self.assertNotIn("cat \"$BUILD_JSON\"", text)
        self.assertIn('cat "$REPORT"', text)
        self.assertIn('rm -f "$RAW" "$BUILD_JSON"', text)
        self.assertLess(text.index('rm -f "$RAW" "$BUILD_JSON"'), text.index('exit "$status"'))
        upload_marker = "      - if: always() && steps.kwallet-report.outputs.present == 'true'\n"
        self.assertIn(upload_marker, text)
        artifact = text[text.index(upload_marker) :]
        self.assertIn("uses: actions/upload-artifact@v4", artifact)
        self.assertIn("name: kwallet-${{ matrix.version }}-report", artifact)
        self.assertIn(
            "path: ${{ runner.temp }}/kwallet-${{ matrix.version }}-report.log",
            artifact,
        )
        self.assertIn("if-no-files-found: error", artifact)
        self.assertNotIn("RAW", artifact)
        self.assertNotIn("BUILD_JSON", artifact)
        self.assertNotIn("kwallet.log", artifact)

    def test_report_availability_gate_skips_upload_on_early_failure(self):
        text = _read(WORKFLOW)
        test_step = "      - name: Test encrypted wallet in isolated sessions\n"
        availability_marker = "      - name: Check KWallet report availability\n"
        upload_marker = "      - if: always() && steps.kwallet-report.outputs.present == 'true'\n"
        test_pos = text.index(test_step)
        availability_pos = text.index(availability_marker)
        upload_pos = text.index(upload_marker)
        self.assertLess(test_pos, availability_pos)
        self.assertLess(availability_pos, upload_pos)

        availability = _extract_step(text, availability_marker)
        self.assertIn("        id: kwallet-report\n", availability)
        self.assertIn("        if: always()\n", availability)
        self.assertIn("        shell: bash\n", availability)
        self.assertIn("          KWALLET_TEST_VERSION: ${{ matrix.version }}\n", availability)
        self.assertIn(
            '          if [[ -f "$RUNNER_TEMP/kwallet-${KWALLET_TEST_VERSION}-report.log" ]]; then\n',
            availability,
        )
        self.assertIn('            printf \'present=true\\n\' >> "$GITHUB_OUTPUT"\n', availability)
        self.assertIn('            printf \'present=false\\n\' >> "$GITHUB_OUTPUT"\n', availability)
        script = _extract_run_block(availability)
        self.assertNotIn("${{", script, "значение matrix не должно подставляться в shell напрямую")

        upload = text[upload_pos:]
        self.assertIn("        uses: actions/upload-artifact@v4\n", upload)
        self.assertIn("          if-no-files-found: error\n", upload)
        self.assertIn(
            "          path: ${{ runner.temp }}/kwallet-${{ matrix.version }}-report.log\n",
            upload,
        )

        with tempfile.TemporaryDirectory(prefix="bratsk-kwallet-workflow-") as directory:
            work = Path(directory)
            script_path = work / "check_report.sh"
            script_path.write_text(script, encoding="utf-8")
            output_path = work / "github_output"
            report_path = work / "kwallet-5-report.log"
            marker = "SYNTHETIC_REPORT_CONTENT_MARKER"

            def run_check(version="5"):
                output_path.write_text("", encoding="utf-8")
                env = {
                    "PATH": os.environ.get("PATH", ""),
                    "RUNNER_TEMP": str(work),
                    "GITHUB_OUTPUT": str(output_path),
                    "KWALLET_TEST_VERSION": version,
                }
                completed = subprocess.run(
                    ["bash", str(script_path)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual(completed.stdout, "")
                self.assertEqual(completed.stderr, "")
                self.assertNotIn(marker, completed.stdout)
                self.assertNotIn(marker, completed.stderr)
                return output_path.read_text(encoding="utf-8")

            self.assertEqual(run_check(), "present=false\n", "ранний сбой без отчёта не должен запускать upload")
            report_path.write_text(marker + "\n", encoding="utf-8")
            self.assertEqual(run_check(), "present=true\n")
            self.assertNotIn(marker, run_check(), "проверка наличия не должна выводить содержимое отчёта")
            self.assertEqual(run_check("6"), "present=false\n", "отчёт другой версии не подменяет отсутствующий")

    def test_embedded_report_filter_keeps_old_lines_and_confirmation_events(self):
        workflow = _read(WORKFLOW)
        script = _extract_report_filter(workflow)

        summary = _summary_line()
        check = "BRATSK_WALLET_CHECK phase=write-stress profile=A matches=1 value=previous"
        result = "BRATSK_WALLET_RESULT phase=write-stress functional=failed diagnostics=ok status=failed"
        failure = "BRATSK_WALLET_FAILURE phase=write-stress primary=data-loss:verify_a_preserved"
        errors = "BRATSK_WALLET_DIAGNOSTICS_ERRORS phase=write-stress codes=events_missing,unfinished_operation"
        session_result = "BRATSK_WALLET_SESSION_RESULT phase=locked status=failed"
        session = "BRATSK_WALLET_SESSION phase=locked daemon=exited owner=original"
        cleanup = "BRATSK_WALLET_CLEANUP phase=locked status=stuck"
        events = [
            _event_line(),
            _event_line(stage="search"),
            _event_line(operation="4", kind="delete", stage="delete"),
            _event_line(
                operation="4",
                kind="delete",
                stage="complete",
                category="ok",
                dbus_code="unknown",
            ),
        ]
        safe_lines = [
            "KWallet phase: write",
            "PASS Secret Service owner: kwalletd5",
            "PASS KWallet phase: write",
            "PASS KWallet persistence, replacement, deletion, locking, 500 DH connections and unavailable service",
            summary,
            check,
            result,
            failure,
            errors,
            session_result,
            session,
            cleanup,
            *events,
            "FAIL KWallet phase: write status=7",
            "FAIL KWallet phase: write child_status=1 analysis_status=2",
            "BUILD_FAILED",
        ]
        markers = [
            "Bratsk/тест-синтетика",
            "bratsk-wallet-fixture",
            "external-error-marker",
            "daemon-stderr-marker",
        ]
        raw_lines = [
            "raw " + " ".join(markers),
            "PASS anything " + markers[0],
            _event_line() + " raw=" + markers[0],
            _event_line(category=markers[0]),
            _event_line(phase="delete"),
            summary.replace("failure_step=create", "failure_step=" + markers[0]),
            check.replace("value=previous", "value=" + markers[0]),
            "BRATSK_WALLET_RESULT phase=write-stress functional=failed diagnostics=ok status=ok",
            "FAIL KWallet phase: write status=999",
            "BRATSK_WALLET_CLEANUP phase=locked status=ok",
            "PASS Secret Service owner: external-error-marker",
            "PASS KWallet phase: synthetic-phase",
            "KWallet phase: synthetic-phase",
            "FAIL KWallet phase: write status=256",
            "BRATSK_WALLET_SESSION phase=locked daemon=external-error-marker owner=original",
            "BRATSK_WALLET_DIAGNOSTICS_ERRORS phase=write-stress codes=leak_profile,external-error-marker",
            "BRATSK_WALLET_FAILURE phase=write-stress primary=error:external-error-marker",
        ]
        raw_lines.append("thread panicked: " + markers[3])

        expected = safe_lines + ["RESULT exit_code=7"]

        with tempfile.TemporaryDirectory(prefix="bratsk-kwallet-workflow-") as directory:
            work = Path(directory)
            completed, report = _run_report_filter(work, script, safe_lines + raw_lines, "7")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(report.splitlines(), expected)
            for marker in markers:
                self.assertNotIn(marker, report)
            for forbidden in (
                "raw=",
                "status=999",
                "status=256",
                "synthetic-phase",
                "functional=failed diagnostics=ok status=ok",
            ):
                self.assertNotIn(forbidden, report)

    def test_early_build_failure_report_contains_only_allowed_marker(self):
        workflow = _read(WORKFLOW)
        script = _extract_report_filter(workflow)
        markers = [
            "SYNTHETIC_RAW_COMPILER_MARKER",
            "SYNTHETIC_COMPILER_SECRET_MARKER",
            "SYNTHETIC_EXTRA_MARKER",
        ]
        with tempfile.TemporaryDirectory(prefix="bratsk-kwallet-workflow-") as directory:
            work = Path(directory)
            raw_lines = [
                "error: could not compile bratsk-app " + markers[0],
                "warning: " + markers[1],
                "BUILD_FAILED",
                "BUILD_FAILED " + markers[2],
            ]
            completed, report = _run_report_filter(work, script, raw_lines, "97")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(report.splitlines(), ["BUILD_FAILED", "RESULT exit_code=97"])
            for marker in markers:
                self.assertNotIn(marker, report)

            completed, report = _run_report_filter(work, script, [], "1")
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout, "")
            self.assertEqual(report.splitlines(), ["RESULT exit_code=1"])


if __name__ == "__main__":
    unittest.main()
