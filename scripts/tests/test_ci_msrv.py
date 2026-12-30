"""Контрактные проверки MSRV и Windows cross-check из Issue #63.

Тесты быстрые, работают без сети и установленного Rust: они проверяют
согласованность Cargo.toml, README и workflow CI. Реальную проверку сборки под
MSRV и сборку под x86_64-pc-windows-gnu выполняют задания CI, наличие которых
проверяется здесь.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WINDOWS_TARGET = "x86_64-pc-windows-gnu"
_VERSION_RE = re.compile(r"(?<![\d.])(\d+)\.(\d+)(?:\.(\d+))?(?![\d.])")
_CARGO_RE = re.compile(
    r"\bcargo\s+(?:\+([^\s]+)\s+)?(check|test|clippy|build)\b([^\n;&|]*)"
)
_COMPILER_RE = re.compile(
    r"gcc-mingw-w64(?:-[a-z0-9-]+)?|mingw-w64|x86_64-w64-mingw32-gcc|"
    r"cargo-xwin|cargo-zigbuild|zigbuild|xwin",
    re.IGNORECASE,
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _parse_version(value: str):
    match = _VERSION_RE.search(value or "")
    if match is None:
        return None
    parts = [int(group) for group in match.groups() if group is not None]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def _toml_section(text: str, name: str) -> str:
    header = re.compile(r"^\s*\[([^\]]+)\]\s*(?:#.*)?$")
    lines = []
    active = False
    for line in text.splitlines():
        match = header.match(line)
        if match:
            if active:
                break
            active = match.group(1).strip() == name
            continue
        if active:
            lines.append(line)
    return "\n".join(lines)


def _declared_msrv() -> str:
    block = _toml_section(_read(ROOT / "Cargo.toml"), "workspace.package")
    match = re.search(
        r"^\s*rust-version\s*=\s*[\"']([^\"']+)[\"']", block, re.MULTILINE
    )
    return match.group(1).strip() if match else None


def _workspace_members():
    block = _toml_section(_read(ROOT / "Cargo.toml"), "workspace")
    match = re.search(r"members\s*=\s*\[(.*?)\]", block, re.DOTALL)
    if match is None:
        return []
    return re.findall(r"[\"']([^\"']+)[\"']", match.group(1))


def _crate_msrv_declaration(member: str) -> str:
    text = _read(ROOT / member / "Cargo.toml")
    block = _toml_section(text, "package")
    if re.search(
        r"^\s*rust-version\s*\.\s*workspace\s*=\s*true\s*(?:#.*)?$",
        block,
        re.MULTILINE,
    ):
        return "workspace"
    match = re.search(
        r"^\s*rust-version\s*=\s*[\"']([^\"']+)[\"']", block, re.MULTILINE
    )
    return match.group(1).strip() if match else None


def _workflows():
    base = ROOT / ".github" / "workflows"
    if not base.is_dir():
        return []
    return sorted(
        path
        for path in base.iterdir()
        if path.is_file() and path.suffix in (".yml", ".yaml")
    )


def _split_jobs(text: str):
    lines = text.splitlines()
    jobs = {}
    in_jobs = False
    name = None
    buf = []
    for line in lines:
        if not in_jobs:
            if re.match(r"^jobs\s*:\s*(?:#.*)?$", line):
                in_jobs = True
            continue
        if line and not line[0].isspace():
            break
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        match = re.match(r"^  ([A-Za-z0-9_.-]+)\s*:\s*(?:#.*)?$", line)
        if match:
            if name is not None:
                jobs[name] = "\n".join(buf)
            name = match.group(1)
            buf = []
        elif name is not None:
            buf.append(line)
    if name is not None:
        jobs[name] = "\n".join(buf)
    return jobs


def _triggers_on_pull_request(workflow_text: str) -> bool:
    match = re.search(r"^jobs\s*:", workflow_text, re.MULTILINE)
    header = workflow_text[: match.start()] if match else workflow_text
    return re.search(r"^\s*pull_request\s*:", header, re.MULTILINE) is not None


def _expand_scripts(text: str) -> str:
    seen = set()
    chunks = [text]
    queue = [text]
    while queue:
        current = queue.pop()
        for match in re.finditer(
            r"(?:^|[\s\"'])(?:\./)?(scripts/[A-Za-z0-9_./-]+)", current
        ):
            relative = match.group(1)
            if relative in seen:
                continue
            path = ROOT / relative
            if not path.is_file() or path.suffix not in (".sh", ".py"):
                continue
            seen.add(relative)
            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            chunks.append(content)
            queue.append(content)
    return "\n".join(chunks)


def _resolve_variables(text: str, workflow_text: str) -> str:
    variables = {}
    for source in (workflow_text, text):
        for match in re.finditer(
            r"^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*(?::|=)\s*[\"']?([^\s\"'#;]+)",
            source,
            re.MULTILINE,
        ):
            name, value = match.groups()
            if "${{" in value or "$(" in value:
                continue
            variables.setdefault(name, value)
    resolved = text
    for name in sorted(variables, key=len, reverse=True):
        value = variables[name]
        resolved = re.sub(
            r"\$\{\{\s*env\." + re.escape(name) + r"\s*\}\}", value, resolved
        )
        resolved = resolved.replace("${" + name + "}", value)
        resolved = re.sub(
            r"\$" + re.escape(name) + r"(?![A-Za-z0-9_])", value, resolved
        )
    return resolved


def _job_text(workflow_path: Path, block: str) -> str:
    workflow_text = _read(workflow_path)
    expanded = _expand_scripts(block)
    resolved = _resolve_variables(expanded, workflow_text)
    resolved = re.sub(r"\\\r?\n\s*", " ", resolved)
    return "\n".join(
        line for line in resolved.splitlines() if not line.lstrip().startswith("#")
    )


def _toolchain_versions(text: str):
    versions = []

    def add(token: str):
        version = _parse_version(token)
        if version is not None:
            versions.append(version)

    for pattern in (
        r"dtolnay/rust-toolchain@([^\s\"'#]+)",
        r"\btoolchain\s*:\s*[\"']?([^\s\"'#]+)",
        r"\bcargo\s+\+([^\s\"'#]+)",
        r"\brustup\s+run\s+([^\s\"'#]+)",
    ):
        for match in re.finditer(pattern, text):
            add(match.group(1))
    for line in text.splitlines():
        if re.search(r"\brustup\s+(?:toolchain\s+install|default|override)\b", line):
            for token in re.findall(r"\b\d+\.\d+(?:\.\d+)?\b", line):
                add(token)
    return versions


def _repo_toolchain_version():
    for name in ("rust-toolchain.toml", "rust-toolchain"):
        path = ROOT / name
        if not path.is_file():
            continue
        match = re.search(r"(?:\d+\.\d+(?:\.\d+)?)", _read(path))
        if match:
            return _parse_version(match.group(0))
    return None


def _covers_workspace(args: str) -> bool:
    if re.search(r"(?:^|\s)--exclude(?:\s|=)", args):
        return False
    if re.search(
        r"(?:^|\s)(?:--workspace|--all-targets|--all)(?=\s|$)", args
    ):
        return True
    if re.search(r"(?:^|\s)(?:-p|--package)(?:\s|=)", args):
        return False
    return True


def _msrv_commands(text: str, expected):
    pinned = expected in _toolchain_versions(text)
    if _repo_toolchain_version() == expected:
        pinned = True
    qualified = []
    for match in _CARGO_RE.finditer(text):
        plus, _subcommand, args = match.groups()
        if plus is not None:
            if _parse_version(plus) != expected:
                continue
        elif not pinned:
            continue
        if _covers_workspace(args):
            qualified.append(match.group(0).strip())
    return qualified


def _installs_windows_target(text: str) -> bool:
    patterns = (
        r"rustup\s+target\s+add\b[^\n;&|]*" + re.escape(WINDOWS_TARGET),
        r"targets\s*:\s*[^\n]*" + re.escape(WINDOWS_TARGET),
        r"rustup\s+toolchain\s+install\b[^\n;&|]*" + re.escape(WINDOWS_TARGET),
    )
    return any(re.search(pattern, text) for pattern in patterns)


def _windows_cross_commands(text: str):
    qualified = []
    for match in _CARGO_RE.finditer(text):
        _plus, _subcommand, args = match.groups()
        if not re.search(
            r"--target(?:\s+|=)[\"']?" + re.escape(WINDOWS_TARGET) + r"(?![A-Za-z0-9_-])",
            args,
        ):
            continue
        if _covers_workspace(args):
            qualified.append(match.group(0).strip())
    return qualified


def _runs_on_linux(block: str) -> bool:
    match = re.search(r"^\s*runs-on\s*:\s*([^\n#]+)", block, re.MULTILINE)
    if match is None:
        return False
    runner = match.group(1).strip().lower()
    if "windows" in runner:
        return False
    if "ubuntu" in runner or "linux" in runner:
        return True
    return "${{" in runner and "ubuntu" in block.lower()


def _runs_on_windows(block: str) -> bool:
    match = re.search(r"^\s*runs-on\s*:\s*([^\n#]+)", block, re.MULTILINE)
    if match is None:
        return False
    runner = match.group(1).strip().lower()
    if "windows" in runner:
        return True
    return "${{" in runner and "windows" in block.lower()


def _allows_failure(block: str) -> bool:
    return (
        re.search(r"^\s*continue-on-error\s*:\s*true\b", block, re.MULTILINE | re.IGNORECASE)
        is not None
    )


def _has_clippy_workspace_all_targets(text: str) -> bool:
    for match in _CARGO_RE.finditer(text):
        _plus, subcommand, args = match.groups()
        if subcommand == "clippy" and "--workspace" in args and "--all-targets" in args:
            return True
    return False


def _has_test_workspace(text: str) -> bool:
    for match in _CARGO_RE.finditer(text):
        _plus, subcommand, args = match.groups()
        if subcommand == "test" and "--workspace" in args:
            return True
    return False


def _has_windows_release_build(text: str) -> bool:
    for match in _CARGO_RE.finditer(text):
        _plus, subcommand, args = match.groups()
        if subcommand != "build" or "--release" not in args:
            continue
        cli = re.search(r"(?:-p|--package)(?:\s+|=)bratsk-cli\b", args)
        gui = re.search(r"(?:-p|--package)(?:\s+|=)bratsk-gui\b", args)
        if cli and gui:
            return True
    return False


class MsrvManifestTests(unittest.TestCase):
    def test_workspace_msrv_is_declared_and_matches_readme(self):
        raw = _declared_msrv()
        self.assertIsNotNone(
            raw, "В Cargo.toml нет [workspace.package] rust-version"
        )
        expected = _parse_version(raw)
        self.assertIsNotNone(expected, f"Некорректная MSRV: {raw!r}")
        readme = _read(ROOT / "README.md")
        versions = {
            _parse_version(match.group(1))
            for match in re.finditer(r"Rust\s+(\d+\.\d+(?:\.\d+)?)", readme)
        }
        self.assertEqual(
            versions,
            {expected},
            f"README.md должен указывать MSRV {raw} из Cargo.toml",
        )

    def test_all_workspace_crates_inherit_msrv(self):
        raw = _declared_msrv()
        self.assertIsNotNone(raw, "MSRV не задана в корневом Cargo.toml")
        expected = _parse_version(raw)
        members = _workspace_members()
        self.assertTrue(members, "В [workspace] Cargo.toml не найдены members")
        for member in members:
            declaration = _crate_msrv_declaration(member)
            with self.subTest(member=member):
                self.assertIsNotNone(
                    declaration,
                    f"{member}/Cargo.toml не задаёт rust-version"
                    " и не наследует workspace MSRV",
                )
                if declaration != "workspace":
                    self.assertEqual(
                        _parse_version(declaration),
                        expected,
                        f"{member}/Cargo.toml задаёт rust-version={declaration},"
                        f" а workspace MSRV={raw}",
                    )


class MsrvCiTests(unittest.TestCase):
    def test_pr_ci_runs_workspace_cargo_command_on_declared_msrv(self):
        raw = _declared_msrv()
        self.assertIsNotNone(raw, "MSRV не задана в корневом Cargo.toml")
        expected = _parse_version(raw)
        matches = []
        for workflow in _workflows():
            workflow_text = _read(workflow)
            if not _triggers_on_pull_request(workflow_text):
                continue
            for job_id, block in _split_jobs(workflow_text).items():
                if _allows_failure(block):
                    continue
                effective = _job_text(workflow, block)
                commands = _msrv_commands(effective, expected)
                if commands:
                    matches.append(
                        f"{workflow.name}:{job_id}: {commands[0]}"
                    )
        self.assertTrue(
            matches,
            f"Нет PR-задания CI, которое ставит Rust {raw} и"
            " проверяет workspace (cargo check/test/clippy/build)",
        )

    def test_windows_cross_check_is_reproducible_on_linux_ci(self):
        matches = []
        for workflow in _workflows():
            workflow_text = _read(workflow)
            if not _triggers_on_pull_request(workflow_text):
                continue
            for job_id, block in _split_jobs(workflow_text).items():
                if _allows_failure(block) or not _runs_on_linux(block):
                    continue
                effective = _job_text(workflow, block)
                commands = _windows_cross_commands(effective)
                if not commands:
                    continue
                if not _installs_windows_target(effective):
                    continue
                if _COMPILER_RE.search(effective) is None:
                    continue
                matches.append(f"{workflow.name}:{job_id}: {commands[0]}")
        self.assertTrue(
            matches,
            "Нет Linux-задания PR CI, которое устанавливает компилятор и"
            f" target {WINDOWS_TARGET}, затем проверяет workspace"
            " командой cargo check/clippy/build с --target",
        )

    def test_readme_documents_windows_cross_check(self):
        readme = _read(ROOT / "README.md")
        self.assertIn(
            f"rustup target add {WINDOWS_TARGET}",
            readme,
            "README.md не документирует установку Windows target",
        )
        self.assertIn(
            "gcc-mingw-w64-x86-64",
            readme,
            "README.md не документирует компилятор для Windows cross-check",
        )
        self.assertRegex(
            readme,
            r"--target\s+" + re.escape(WINDOWS_TARGET),
            "README.md не документирует команду сборки с --target Windows",
        )


class LinuxCiRegressionTests(unittest.TestCase):
    def test_linux_job_keeps_fmt_clippy_and_tests(self):
        matches = []
        for workflow in _workflows():
            workflow_text = _read(workflow)
            if not _triggers_on_pull_request(workflow_text):
                continue
            for job_id, block in _split_jobs(workflow_text).items():
                if not _runs_on_linux(block):
                    continue
                effective = _job_text(workflow, block)
                fmt = re.search(r"\bcargo\s+fmt\s+--all\s+--check\b", effective)
                if not fmt:
                    continue
                if not _has_clippy_workspace_all_targets(effective):
                    continue
                if not _has_test_workspace(effective):
                    continue
                matches.append(f"{workflow.name}:{job_id}")
        self.assertTrue(
            matches,
            "Linux-задание CI должно сохранять cargo fmt --all --check,"
            " cargo clippy --workspace --all-targets и cargo test --workspace",
        )


class NativeWindowsCiTests(unittest.TestCase):
    def _windows_jobs(self):
        result = []
        for workflow in _workflows():
            workflow_text = _read(workflow)
            if not _triggers_on_pull_request(workflow_text):
                continue
            for job_id, block in _split_jobs(workflow_text).items():
                if not _runs_on_windows(block):
                    continue
                result.append(
                    (
                        f"{workflow.name}:{job_id}",
                        _job_text(workflow, block),
                    )
                )
        return result

    def test_native_windows_clippy_and_tests_are_preserved(self):
        jobs = self._windows_jobs()
        self.assertTrue(jobs, "В PR CI пропало задание с runs-on Windows")
        self.assertTrue(
            any(
                _has_clippy_workspace_all_targets(effective)
                and _has_test_workspace(effective)
                for _name, effective in jobs
            ),
            "Нативное Windows-задание больше не запускает"
            " cargo clippy --workspace --all-targets и cargo test --workspace",
        )

    def test_native_windows_release_build_and_cli_smoke_are_preserved(self):
        jobs = self._windows_jobs()
        self.assertTrue(jobs, "В PR CI пропало задание с runs-on Windows")
        preserved = []
        for name, effective in jobs:
            if (
                _has_windows_release_build(effective)
                and re.search(r"bratsk-cli\.exe\s+--version", effective)
                and re.search(r"bratsk-cli\.exe\s+recover\b", effective)
            ):
                preserved.append(name)
        self.assertTrue(
            preserved,
            "Нативное Windows-задание не сохраняет release-сборку"
            " bratsk-cli и bratsk-gui и проверки bratsk-cli.exe"
            " (--version, recover)",
        )


if __name__ == "__main__":
    unittest.main()
