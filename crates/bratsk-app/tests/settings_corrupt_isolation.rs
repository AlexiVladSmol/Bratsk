//! B07 (#15), PR #42: безопасная замена `.corrupt` и `RealFs` при подмене пути.
//!
//! Проверяются публичные `Settings::reset_corrupt` и `SettingsFs` для `RealFs`
//! на синтетических данных во временных каталогах. Реальные настройки, секреты,
//! сеть и sudo не используются.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use bratsk_app::settings::{corrupt_backup_path, RealFs, Settings, SettingsFs};

const SETTINGS_TEXT: &str = "listen = \"127.0.0.1:19090\"\nmode = \"local_only\"\n";
const DECOY_TEXT: &[u8] = b"synthetic-corrupt-decoy-keep";

fn private_dir(path: &Path) {
    fs::create_dir_all(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display())).permissions().mode()
        & 0o777
}

fn uid_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap_or_else(|e| panic!("нет {}: {e}", path.display())).uid()
}

fn setup_settings(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let dir = root.join("config/bratsk");
    private_dir(&dir);
    let path = dir.join("settings.toml");
    fs::write(&path, SETTINGS_TEXT).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    (dir, path)
}

fn make_decoy(root: &Path) -> std::path::PathBuf {
    let dir = root.join("decoy");
    private_dir(&dir);
    let decoy = dir.join("decoy.txt");
    fs::write(&decoy, DECOY_TEXT).unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o644)).unwrap();
    decoy
}

fn assert_decoy_untouched(decoy: &Path, label: &str) {
    assert_eq!(fs::read(decoy).unwrap(), DECOY_TEXT, "{label}: содержимое цели изменилось");
    assert_eq!(mode_of(decoy), 0o644, "{label}: права цели изменились");
}

#[test]
fn reset_corrupt_rejects_symlinked_corrupt_backup() {
    let root = tempfile::tempdir().unwrap();
    let (_dir, path) = setup_settings(root.path());
    let decoy = make_decoy(root.path());
    let corrupt = corrupt_backup_path(&path);
    symlink(&decoy, &corrupt).unwrap();

    assert!(Settings::reset_corrupt(&path).is_err(), "ссылка на месте .corrupt должна отклоняться");
    assert_eq!(
        fs::read(&path).unwrap(),
        SETTINGS_TEXT.as_bytes(),
        "текущий файл настроек не должен меняться"
    );
    let corrupt_meta = fs::symlink_metadata(&corrupt).unwrap();
    assert!(corrupt_meta.file_type().is_symlink(), ".corrupt должен остаться ссылкой");
    assert_decoy_untouched(&decoy, "reset_corrupt с симлинком .corrupt");
}

#[test]
fn reset_corrupt_rejects_fifo_as_corrupt_backup() {
    let root = tempfile::tempdir().unwrap();
    let (_dir, path) = setup_settings(root.path());
    let corrupt = corrupt_backup_path(&path);
    let status = Command::new("mkfifo").arg(&corrupt).status().expect("для проверки нужен mkfifo (Unix)");
    assert!(status.success(), "mkfifo завершился ошибкой");
    let mode_before = mode_of(&corrupt);

    assert!(Settings::reset_corrupt(&path).is_err(), "FIFO на месте .corrupt должен отклоняться");
    assert_eq!(
        fs::read(&path).unwrap(),
        SETTINGS_TEXT.as_bytes(),
        "текущий файл настроек не должен меняться"
    );
    assert_eq!(mode_of(&corrupt), mode_before, "FIFO не должен подменяться или менять права");
}

#[test]
fn reset_corrupt_replaces_regular_corrupt_backup() {
    let root = tempfile::tempdir().unwrap();
    let (dir, path) = setup_settings(root.path());
    let corrupt = corrupt_backup_path(&path);
    fs::write(&corrupt, b"previous-corrupt").unwrap();
    fs::set_permissions(&corrupt, fs::Permissions::from_mode(0o644)).unwrap();
    let me = uid_of(&dir);

    let reset = Settings::reset_corrupt(&path).expect("обычный файл .corrupt должен заменяться");
    assert_eq!(reset.listen.port(), 18080, "reset возвращает настройки по умолчанию");
    assert!(!path.exists(), "текущий файл перенесён в .corrupt");
    assert_eq!(fs::read(&corrupt).unwrap(), SETTINGS_TEXT.as_bytes(), "оригинал сохранён в .corrupt");
    assert_eq!(mode_of(&corrupt), 0o600, ".corrupt должен быть ограничен до 0600");
    assert_eq!(uid_of(&corrupt), me);
}

#[test]
fn real_fs_sync_file_rejects_symlink() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("config/bratsk");
    private_dir(&dir);
    let decoy = make_decoy(root.path());
    let link = dir.join("settings.toml");
    symlink(&decoy, &link).unwrap();

    let res = RealFs.sync_file(&link);
    assert!(res.is_err(), "sync_file не должен следовать по символической ссылке");
    assert!(fs::symlink_metadata(&link).unwrap().file_type().is_symlink());
    assert_decoy_untouched(&decoy, "sync_file с симлинком");
}
