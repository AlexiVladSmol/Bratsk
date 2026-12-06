#!/usr/bin/env python3
"""Install/uninstall the extracted Linux bundle for the current user (Python 3.8+)."""
import argparse
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import shutil
import shlex
import stat
import subprocess
import sys
import tempfile

APP_ID = 'io.github.AlexeiSmol.bratsk'
DESKTOP = Path('share/applications') / (APP_ID + '.desktop')
ICONS = [Path('share/icons/hicolor') / size / 'apps' / (APP_ID + extension)
         for size, extension in [('scalable', '.svg'), ('256x256', '.png')]]
FILES = ['bratsk', 'bratsk-cli', 'install-linux.py', 'linux.md', 'bratsk.example.toml',
         str(DESKTOP), *(str(path) for path in ICONS)]
EXECUTABLES = {'bratsk', 'bratsk-cli', 'install-linux.py'}


def absolute_directory(value):
    path = Path(value)
    if not path.is_absolute() or any(ord(c) < 32 or ord(c) == 127 for c in str(path)):
        raise ValueError('Нужен абсолютный путь без управляющих символов: ' + str(path))
    return path.resolve()


def locations():
    home = absolute_directory(os.environ['HOME'])
    data = absolute_directory(os.environ.get('XDG_DATA_HOME') or str(home / '.local/share'))
    root = data / 'bratsk'
    binary_dir = home / '.local/bin'
    destinations = {name: root / name for name in FILES}
    destinations['menu'] = data / str(DESKTOP)[len('share/'):]
    for i, path in enumerate(ICONS):
        destinations['icon' + str(i)] = data / str(path)[len('share/'):]
    for name in ('bratsk', 'bratsk-cli'):
        destinations['link-' + name] = binary_dir / name
    return data, root, destinations


def desktop_exec(path):
    # Desktop Entry has two escaping layers: quoted Exec argument, then string value.
    value = str(path)
    if '=' in value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError('Путь запуска не должен содержать = или управляющие символы')
    for character in ('\\', '"', '`', '$'):
        value = value.replace(character, '\\' + character)
    value = value.replace('%', '%%')
    return '"' + value.replace('\\', '\\\\') + '"'


def fingerprint(path):
    if path.is_symlink():
        return {'link': os.readlink(path)}
    if not path.exists():
        return None
    if not path.is_file():
        raise ValueError('Ожидался обычный файл: ' + str(path))
    return {'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
            'mode': stat.S_IMODE(path.stat().st_mode)}


def read_manifest(path, destinations):
    if path.is_symlink():
        raise ValueError('Журнал установки не должен быть символической ссылкой')
    if not path.exists():
        return None
    manifest = json.loads(path.read_text(encoding='utf-8'))
    if (manifest.get('app') != APP_ID or manifest.get('version') != 1
            or set(manifest.get('files', {})) != set(destinations)):
        raise ValueError('Неизвестный формат журнала установки: ' + str(path))
    # Never use paths supplied by a manifest to decide which files to remove.
    if manifest.get('paths') != {key: str(path) for key, path in destinations.items()}:
        raise ValueError('Каталоги установки изменились. Используйте прежние HOME и XDG_DATA_HOME.')
    return manifest


def check_owned(destinations, manifest):
    for name, path in destinations.items():
        # A symlink in the private installation directory must not redirect writes.
        for parent in path.parents:
            if parent.is_symlink():
                raise ValueError('Каталог установки содержит символическую ссылку: ' + str(parent))
        actual = fingerprint(path)
        expected = manifest['files'][name] if manifest else None
        if actual is not None and actual != expected:
            raise ValueError('Файл уже существует или изменён вне установщика; сохраните его отдельно: ' + str(path))


def replace_files(changes):
    """Stage on each destination filesystem; roll back on ordinary I/O errors."""
    staged, backups, done = {}, {}, []
    committed = False
    try:
        for path, item in changes.items():
            if item is None:
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix='.bratsk-new-', dir=path.parent)
            staged[path] = Path(temporary)
            if 'link' in item:
                os.close(fd)
                staged[path].unlink()
                staged[path].symlink_to(item['link'])
            else:
                with os.fdopen(fd, 'wb') as output:
                    output.write(item['data'])
                    os.fchmod(output.fileno(), item['mode'])
                    output.flush()
                    os.fsync(output.fileno())
        for path, item in changes.items():
            if path.exists() or path.is_symlink():
                fd, backup = tempfile.mkstemp(prefix='.bratsk-old-', dir=path.parent)
                os.close(fd)
                backups[path] = Path(backup)
                os.replace(path, backup)
            done.append(path)
            if item is not None:
                os.replace(staged[path], path)
        committed = True
    except BaseException:
        for path in reversed(done):
            try:
                if path.exists() or path.is_symlink():
                    path.unlink()
                if path in backups:
                    os.replace(backups[path], path)
                    del backups[path]
            except OSError:
                print('Не удалось восстановить ' + str(path) + '; резервная копия: ' + str(backups.get(path)), file=sys.stderr)
        raise
    finally:
        # Retain backups if the filesystem also refused rollback.
        for path in [*staged.values(), *(backups.values() if committed else [])]:
            with contextlib.suppress(OSError):
                path.unlink(missing_ok=True)


def refresh_caches(data):
    for tool, args in [('update-desktop-database', [str(data / 'applications')]),
                       ('gtk-update-icon-cache', ['-f', '-t', str(data / 'icons/hicolor')])]:
        if shutil.which(tool):
            try:
                subprocess.run([tool, *args], check=True, timeout=15,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except (OSError, subprocess.SubprocessError):
                print('Не удалось обновить кэш меню/значков; при необходимости войдите в сеанс заново.', file=sys.stderr)


def install(source, data, root, destinations, manifest):
    payload = {}
    for name in FILES:
        source_path = source / name
        if source_path.is_symlink() or not source_path.is_file():
            raise ValueError('Неполный архив, отсутствует обычный файл: ' + str(source_path))
        payload[name] = {'data': source_path.read_bytes(), 'mode': 0o755 if name in EXECUTABLES else 0o644}
    desktop = payload[str(DESKTOP)]['data'].decode('utf-8')
    if desktop.count('\nExec=bratsk\n') != 1:
        raise ValueError('Некорректный desktop-файл архива')
    # GIO validates the executable before expanding %% escapes. Keep the first
    # token fixed so literal percent signs in the install path work too. No shell.
    desktop = desktop.replace('\nExec=bratsk\n', '\nExec=' + '/usr/bin/env -- ' + desktop_exec(root / 'bratsk') + '\n')
    payload['menu'] = {'data': desktop.encode('utf-8'), 'mode': 0o644}
    for i, path in enumerate(ICONS):
        payload['icon' + str(i)] = payload[str(path)]
    for name in ('bratsk', 'bratsk-cli'):
        payload['link-' + name] = {'link': str(root / name)}
    check_owned(destinations, manifest)
    record = {'app': APP_ID, 'version': 1,
              'paths': {name: str(path) for name, path in destinations.items()},
              'files': {name: ({'link': item['link']} if 'link' in item else
                               {'sha256': hashlib.sha256(item['data']).hexdigest(), 'mode': item['mode']})
                        for name, item in payload.items()}}
    changes = {path: payload[name] for name, path in destinations.items()}
    changes[root / '.install.json'] = {'data': (json.dumps(record, ensure_ascii=False, indent=2) + '\n').encode('utf-8'), 'mode': 0o600}
    replace_files(changes)
    refresh_caches(data)
    print('Bratsk установлен. Запуск: меню приложений → Bratsk.')
    print('CLI: ' + str(destinations['link-bratsk-cli']))
    print('Удаление: ' + shlex.join(['python3', str(root / 'install-linux.py'), 'uninstall']))


def uninstall(data, root, destinations, manifest):
    if manifest is None:
        print('Установка Bratsk в этом каталоге не найдена; файлы не изменены.')
        return
    check_owned(destinations, manifest)
    changes = {path: None for path in destinations.values()}
    changes[root / '.install.json'] = None
    replace_files(changes)
    # Only empty application directories; leave settings, journal and unknown files alone.
    parents = {parent for path in destinations.values() for parent in path.parents
               if parent == root or root in parent.parents}
    for parent in sorted(parents, key=lambda p: len(p.parts), reverse=True):
        with contextlib.suppress(OSError):
            parent.rmdir()
    refresh_caches(data)
    print('Bratsk удалён из меню. Профили, пароли и журнал восстановления сохранены.')


def main():
    parser = argparse.ArgumentParser(description='Установка Bratsk для текущего пользователя без sudo. Перед обновлением/удалением остановите прокси и закройте Bratsk.')
    parser.add_argument('action', choices=['install', 'uninstall'])
    args = parser.parse_args()
    data, root, destinations = locations()
    # Kept outside the removed directory so another process cannot acquire a new lock inode.
    data.mkdir(parents=True, exist_ok=True)
    fd = os.open(data / '.bratsk-install.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        manifest = read_manifest(root / '.install.json', destinations)
        if args.action == 'install':
            install(Path(__file__).resolve().parent, data, root, destinations, manifest)
        else:
            uninstall(data, root, destinations, manifest)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, KeyError) as error:
        sys.exit('Установка Bratsk: ' + str(error))
