"""Exercise install/update/remove in temporary homes, including real GIO Exec parsing."""
import contextlib
import fcntl
import importlib.util
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('installer', ROOT / 'scripts/install-linux.py')
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bratsk-install-test-')
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.source = self.work / 'archive'
        self.source.mkdir()
        shutil.copytree(ROOT / 'assets/linux/share', self.source / 'share')
        shutil.copy2(ROOT / 'scripts/install-linux.py', self.source / 'install-linux.py')
        for name in ('bratsk', 'bratsk-cli'):
            (self.source / name).write_text('#!/bin/sh\nprintf "%s\\n" "$0" > "$BRATSK_LAUNCH_RESULT"\n')
        for name in ('linux.md', 'bratsk.example.toml'):
            (self.source / name).write_text('fixture')
        # Exercise every Exec metacharacter and non-ASCII, without invoking a shell.
        self.home = self.work / 'home with пробел'
        self.data = self.work / 'data "quote" \\ $cash `tick` %f'
        self.env = {'HOME': str(self.home), 'XDG_DATA_HOME': str(self.data)}
        patch = mock.patch.dict(os.environ, self.env)
        patch.start()
        self.addCleanup(patch.stop)
        self.cache = mock.patch.object(installer, 'refresh_caches')
        self.cache.start()
        self.addCleanup(self.cache.stop)
        self.data, self.root, self.destinations = installer.locations()
        self.output = contextlib.redirect_stdout(io.StringIO())
        self.output.__enter__()
        self.addCleanup(self.output.__exit__, None, None, None)

    def manifest(self):
        return installer.read_manifest(self.root / '.install.json', self.destinations)

    def install(self):
        installer.install(self.source, self.data, self.root, self.destinations, self.manifest())

    def test_install_update_uninstall_preserves_profiles_and_unknown_files(self):
        settings = self.home / '.config/bratsk/settings.toml'
        settings.parent.mkdir(parents=True)
        settings.write_text('keep profile')
        self.install()
        self.assertEqual(self.destinations['link-bratsk'].resolve(), self.root / 'bratsk')
        self.assertEqual((self.root / 'bratsk').stat().st_mode & 0o777, 0o755)
        self.assertEqual((self.root / '.install.json').stat().st_mode & 0o777, 0o600)
        (self.source / 'bratsk').write_text('#!/bin/sh\n# new version\n')
        self.install()
        self.assertIn('new version', (self.root / 'bratsk').read_text())
        (self.root / 'my-notes').write_text('keep notes')
        installer.uninstall(self.data, self.root, self.destinations, self.manifest())
        for path in self.destinations.values():
            self.assertFalse(path.exists() or path.is_symlink(), str(path))
        self.assertEqual(settings.read_text(), 'keep profile')
        self.assertEqual((self.root / 'my-notes').read_text(), 'keep notes')
        installer.uninstall(self.data, self.root, self.destinations, None)

    def test_conflicting_binary_is_not_overwritten(self):
        path = self.destinations['link-bratsk']
        path.parent.mkdir(parents=True)
        path.write_text('belongs to another installation')
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse((self.root / '.install.json').exists())
        self.assertEqual(path.read_text(), 'belongs to another installation')

    def test_modified_file_blocks_uninstall_and_update(self):
        self.install()
        self.destinations['menu'].write_text('user modification')
        with self.assertRaises(ValueError):
            self.install()
        with self.assertRaises(ValueError):
            installer.uninstall(self.data, self.root, self.destinations, self.manifest())
        self.assertTrue((self.root / 'bratsk').exists())
        self.assertEqual(self.destinations['menu'].read_text(), 'user modification')

    def test_partial_update_is_rolled_back(self):
        self.install()
        before = {name: installer.fingerprint(path) for name, path in self.destinations.items()}
        old_manifest = (self.root / '.install.json').read_bytes()
        (self.source / 'bratsk').write_text('new version')
        real_replace = os.replace
        failed = False

        def fail_once(source, target):
            nonlocal failed
            if Path(target) == self.root / 'bratsk-cli' and not failed:
                failed = True
                raise OSError('injected disk failure')
            return real_replace(source, target)

        with mock.patch.object(installer.os, 'replace', side_effect=fail_once):
            with self.assertRaises(OSError):
                self.install()
        self.assertTrue(failed)
        self.assertEqual(before, {name: installer.fingerprint(path) for name, path in self.destinations.items()})
        self.assertEqual(old_manifest, (self.root / '.install.json').read_bytes())
        self.assertFalse(list(self.root.rglob('.bratsk-*')))

    def test_missing_archive_file_changes_nothing(self):
        (self.source / 'bratsk-cli').unlink()
        with self.assertRaises(ValueError):
            self.install()
        self.assertFalse(self.root.exists())

    def test_symlink_cannot_redirect_installation(self):
        other = self.work / 'other'
        other.mkdir()
        self.data.mkdir()
        self.root.symlink_to(other, target_is_directory=True)
        with self.assertRaises(ValueError):
            self.install()
        self.assertEqual(list(other.iterdir()), [])

    def test_concurrent_installer_cannot_modify_files(self):
        self.data.mkdir(parents=True)
        with (self.data / '.bratsk-install.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = subprocess.run([os.sys.executable, str(self.source / 'install-linux.py'), 'install'],
                                    capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.root.exists())

    def test_invalid_exec_paths_rejected(self):
        for path in ('/tmp/a=b/bratsk', '/tmp/a\nb/bratsk'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                installer.desktop_exec(path)

    @unittest.skipUnless(shutil.which('gio') and shutil.which('desktop-file-validate'), 'GIO and desktop-file-utils required')
    def test_real_desktop_launcher_preserves_exec_path(self):
        self.install()
        desktop = self.destinations['menu']
        subprocess.run(['desktop-file-validate', str(desktop)], check=True)
        launched = self.work / 'launched'
        result = subprocess.run(['gio', 'launch', str(desktop)], env={**os.environ, 'BRATSK_LAUNCH_RESULT': str(launched)}, cwd='/', capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        deadline = time.monotonic() + 5
        while not launched.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(launched.read_text().strip(), str(self.root / 'bratsk'))


if __name__ == '__main__':
    unittest.main()
