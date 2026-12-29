//! #16 / B08: безопасный порядок записи системного прокси Windows.
//!
//! Тесты включают настоящий исходник `src/windows/proxy.rs` (через `#[path]`)
//! и подменяют только внешние зависимости `winreg` / `windows_sys`:
//! реестр хранится в памяти, поддерживает журнал операций, имитацию отказа
//! каждого шага и проверку порядка записи. Реальный реестр и системный прокси
//! пользователя не затрагиваются. На Windows модуль не собирается: там
//! действуют интеграционные тесты `tests/windows.rs` с настоящим HKCU.

#![cfg(not(windows))]

use std::collections::BTreeMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

use bratsk_platform::journal::KdeProxyState;
use bratsk_platform::{RouteSpec, SystemChanges, SystemOps, SystemProxyState};

mod journal {
    pub use bratsk_platform::SystemProxyState;
}

// `src/windows/proxy.rs` импортирует `winreg` и `windows_sys` как внешние крейты.
// На не-Windows эти зависимости не подключены, поэтому направляем имена на
// локальные подменные модули через псевдонимы текущего тестового крейта.
extern crate self as windows_sys;
extern crate self as winreg;
pub use fake_windows_sys::*;
pub use fake_winreg::*;

#[allow(non_snake_case)]
mod fake_windows_sys {
    pub mod Win32 {
        pub mod Networking {
            pub mod WinInet {
                /// # Safety
                /// Подмена WinINet: указатели не разыменовываются и не покидают вызов.
                pub unsafe fn InternetSetOptionW(
                    _h_internet: *const std::ffi::c_void,
                    option: u32,
                    _buffer: *const std::ffi::c_void,
                    _length: u32,
                ) -> i32 {
                    crate::fake_winreg::test_record_notify(option)
                }
            }
        }
    }
}

#[allow(dead_code)]
mod fake_winreg {
    use std::collections::BTreeMap;
    use std::ffi::OsStr;
    use std::io;
    use std::sync::{Mutex, MutexGuard};

    pub type HKEY = isize;
    pub type RegDisposition = u32;

    pub mod enums {
        pub const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as isize;
        pub const KEY_READ: u32 = 0x0002_0019;
        pub const KEY_WRITE: u32 = 0x0002_0006;
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum RegValue {
        Sz(String),
        Dword(u32),
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Fault {
        SetValue { name: String, value: Option<RegValue> },
        DeleteValue { name: String },
        Notify { option: Option<u32> },
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum OpKind {
        Set { name: String, value: RegValue },
        Delete { name: String },
        Notify(u32),
    }

    #[derive(Clone, Debug)]
    pub struct OpRecord {
        pub kind: OpKind,
        pub failed: bool,
        pub enabled_before: bool,
        pub after: BTreeMap<String, RegValue>,
    }

    struct FaultSpec {
        fault: Fault,
        remaining: usize,
    }

    struct FakeRegistry {
        keys: BTreeMap<String, BTreeMap<String, RegValue>>,
        ops: Vec<OpRecord>,
        faults: Vec<FaultSpec>,
        tracked_key: String,
    }

    impl FakeRegistry {
        const fn new() -> Self {
            Self { keys: BTreeMap::new(), ops: Vec::new(), faults: Vec::new(), tracked_key: String::new() }
        }

        fn take_fault(&mut self, mut matches: impl FnMut(&Fault) -> bool) -> bool {
            let mut found = None;
            for (index, spec) in self.faults.iter().enumerate() {
                if matches(&spec.fault) {
                    found = Some(index);
                    break;
                }
            }
            let Some(index) = found else { return false };
            if self.faults[index].remaining != usize::MAX {
                self.faults[index].remaining -= 1;
                if self.faults[index].remaining == 0 {
                    self.faults.remove(index);
                }
            }
            true
        }
    }

    static REGISTRY: Mutex<FakeRegistry> = Mutex::new(FakeRegistry::new());

    fn registry() -> MutexGuard<'static, FakeRegistry> {
        REGISTRY.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn permission_denied() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "синтетический отказ записи в реестр")
    }

    fn not_found() -> io::Error {
        io::Error::new(io::ErrorKind::NotFound, "значение реестра отсутствует")
    }

    fn invalid_data() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, "другой тип значения реестра")
    }

    fn enabled_in(map: Option<&BTreeMap<String, RegValue>>) -> bool {
        matches!(map.and_then(|m| m.get("ProxyEnable")), Some(RegValue::Dword(value)) if *value != 0)
    }

    pub trait FromRegValue: Sized {
        fn from_reg_value(value: &RegValue) -> io::Result<Self>;
    }

    impl FromRegValue for String {
        fn from_reg_value(value: &RegValue) -> io::Result<Self> {
            match value {
                RegValue::Sz(text) => Ok(text.clone()),
                RegValue::Dword(_) => Err(invalid_data()),
            }
        }
    }

    impl FromRegValue for u32 {
        fn from_reg_value(value: &RegValue) -> io::Result<Self> {
            match value {
                RegValue::Dword(number) => Ok(*number),
                RegValue::Sz(_) => Err(invalid_data()),
            }
        }
    }

    pub trait ToRegValue {
        fn to_reg_value(&self) -> RegValue;
    }

    impl ToRegValue for String {
        fn to_reg_value(&self) -> RegValue {
            RegValue::Sz(self.clone())
        }
    }

    impl ToRegValue for &str {
        fn to_reg_value(&self) -> RegValue {
            RegValue::Sz((*self).to_string())
        }
    }

    impl ToRegValue for u32 {
        fn to_reg_value(&self) -> RegValue {
            RegValue::Dword(*self)
        }
    }

    pub struct RegKey {
        path: String,
    }

    impl RegKey {
        pub fn predef(_hkey: HKEY) -> Self {
            Self { path: String::new() }
        }

        pub fn create_subkey_with_flags<P: AsRef<OsStr>>(
            &self,
            path: P,
            _flags: u32,
        ) -> io::Result<(Self, RegDisposition)> {
            let path = path.as_ref().to_string_lossy();
            let full =
                if self.path.is_empty() { path.into_owned() } else { format!("{}\\{}", self.path, path) };
            let mut state = registry();
            state.keys.entry(full.clone()).or_default();
            state.tracked_key = full.clone();
            Ok((Self { path: full }, 0))
        }

        pub fn get_value<T: FromRegValue, N: AsRef<OsStr>>(&self, name: N) -> io::Result<T> {
            let name = name.as_ref().to_string_lossy().into_owned();
            let state = registry();
            let map = state.keys.get(&self.path).ok_or_else(not_found)?;
            let value = map.get(&name).ok_or_else(not_found)?;
            T::from_reg_value(value)
        }

        pub fn set_value<T: ToRegValue, N: AsRef<OsStr>>(&self, name: N, value: &T) -> io::Result<()> {
            let name = name.as_ref().to_string_lossy().into_owned();
            let value = value.to_reg_value();
            let mut state = registry();
            let enabled_before = enabled_in(state.keys.get(&self.path));
            let failed = state.take_fault(|fault| match fault {
                Fault::SetValue { name: expected_name, value: expected_value } => {
                    *expected_name == name
                        && expected_value.as_ref().is_none_or(|expected| expected == &value)
                }
                _ => false,
            });
            if !failed {
                state.keys.entry(self.path.clone()).or_default().insert(name.clone(), value.clone());
            }
            let after = state.keys.get(&self.path).cloned().unwrap_or_default();
            state.ops.push(OpRecord { kind: OpKind::Set { name, value }, failed, enabled_before, after });
            if failed {
                Err(permission_denied())
            } else {
                Ok(())
            }
        }

        pub fn delete_value<N: AsRef<OsStr>>(&self, name: N) -> io::Result<()> {
            let name = name.as_ref().to_string_lossy().into_owned();
            let mut state = registry();
            let enabled_before = enabled_in(state.keys.get(&self.path));
            let failed = state.take_fault(
                |fault| matches!(fault, Fault::DeleteValue { name: expected_name } if *expected_name == name),
            );
            if failed {
                let after = state.keys.get(&self.path).cloned().unwrap_or_default();
                state.ops.push(OpRecord {
                    kind: OpKind::Delete { name },
                    failed: true,
                    enabled_before,
                    after,
                });
                return Err(permission_denied());
            }
            let Some(map) = state.keys.get_mut(&self.path) else { return Err(not_found()) };
            if map.remove(&name).is_none() {
                return Err(not_found());
            }
            let after = state.keys.get(&self.path).cloned().unwrap_or_default();
            state.ops.push(OpRecord { kind: OpKind::Delete { name }, failed: false, enabled_before, after });
            Ok(())
        }
    }

    pub fn test_reset() {
        *registry() = FakeRegistry::new();
    }

    pub fn test_seed(path: &str, values: BTreeMap<String, RegValue>) {
        let mut state = registry();
        state.keys.insert(path.to_string(), values);
        state.tracked_key = path.to_string();
    }

    pub fn test_seed_extra_key(path: &str, values: BTreeMap<String, RegValue>) {
        registry().keys.insert(path.to_string(), values);
    }

    pub fn test_snapshot(path: &str) -> BTreeMap<String, RegValue> {
        registry().keys.get(path).cloned().unwrap_or_default()
    }

    pub fn test_ops() -> Vec<OpRecord> {
        registry().ops.clone()
    }

    pub fn test_fail(fault: Fault, times: usize) {
        registry().faults.push(FaultSpec { fault, remaining: times });
    }

    pub fn test_clear_faults() {
        registry().faults.clear();
    }

    pub fn test_record_notify(option: u32) -> i32 {
        let mut state = registry();
        let failed = state.take_fault(|fault| match fault {
            Fault::Notify { option: expected } => expected.is_none_or(|expected| expected == option),
            _ => false,
        });
        let after = state.keys.get(&state.tracked_key).cloned().unwrap_or_default();
        let enabled_before = enabled_in(state.keys.get(&state.tracked_key));
        state.ops.push(OpRecord { kind: OpKind::Notify(option), failed, enabled_before, after });
        if failed {
            0
        } else {
            1
        }
    }
}

#[path = "../src/windows/proxy.rs"]
mod proxy;

const KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const OTHER_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections";

static TEST_LOCK: Mutex<()> = Mutex::new(());

fn lock() -> MutexGuard<'static, ()> {
    let guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    winreg::test_reset();
    guard
}

fn ours() -> SystemProxyState {
    ours_on(18080)
}

fn ours_on(port: u16) -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some(format!("127.0.0.1:{port}")),
        bypass: Some("<local>".into()),
        auto_config_url: None,
        ..Default::default()
    }
}

fn prior_full() -> SystemProxyState {
    SystemProxyState {
        enabled: true,
        server: Some("corp-proxy.test:8080".into()),
        bypass: Some("<local>;*.corp.invalid".into()),
        auto_config_url: Some("http://wpad.invalid/proxy.pac".into()),
        ..Default::default()
    }
}

fn prior_disabled_pac() -> SystemProxyState {
    SystemProxyState {
        enabled: false,
        server: None,
        bypass: None,
        auto_config_url: Some("http://wpad.invalid/proxy.pac".into()),
        ..Default::default()
    }
}

fn prior_disabled_old_server() -> SystemProxyState {
    SystemProxyState {
        enabled: false,
        server: Some("old-proxy.test:3128".into()),
        bypass: Some("*.old.invalid".into()),
        auto_config_url: Some("http://old.invalid/proxy.pac".into()),
        ..Default::default()
    }
}

fn disabled_cleared() -> SystemProxyState {
    SystemProxyState::default()
}

fn extra_values() -> BTreeMap<String, winreg::RegValue> {
    BTreeMap::from([
        ("ProxyHttp1.1".into(), winreg::RegValue::Dword(1)),
        ("DisableCachingOfSSLPages".into(), winreg::RegValue::Dword(0)),
        ("User Agent".into(), winreg::RegValue::Sz("Mozilla/4.0".into())),
    ])
}

fn raw_for(state: &SystemProxyState) -> BTreeMap<String, winreg::RegValue> {
    let mut values = BTreeMap::new();
    values.insert("ProxyEnable".into(), winreg::RegValue::Dword(u32::from(state.enabled)));
    if let Some(server) = &state.server {
        values.insert("ProxyServer".into(), winreg::RegValue::Sz(server.clone()));
    }
    if let Some(bypass) = &state.bypass {
        values.insert("ProxyOverride".into(), winreg::RegValue::Sz(bypass.clone()));
    }
    if let Some(url) = &state.auto_config_url {
        values.insert("AutoConfigURL".into(), winreg::RegValue::Sz(url.clone()));
    }
    values
}

fn raw_with_extras(state: &SystemProxyState) -> BTreeMap<String, winreg::RegValue> {
    let mut values = raw_for(state);
    values.extend(extra_values());
    values
}

fn seed(state: &SystemProxyState) -> BTreeMap<String, winreg::RegValue> {
    let values = raw_with_extras(state);
    winreg::test_seed(KEY, values.clone());
    winreg::test_seed_extra_key(
        OTHER_KEY,
        BTreeMap::from([("DefaultConnectionSettings".into(), winreg::RegValue::Sz("synthetic".into()))]),
    );
    values
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ManagedSnapshot {
    enabled: bool,
    server: Option<String>,
    bypass: Option<String>,
    pac: Option<String>,
}

fn managed(map: &BTreeMap<String, winreg::RegValue>) -> ManagedSnapshot {
    let string = |name: &str| match map.get(name) {
        Some(winreg::RegValue::Sz(text)) if !text.is_empty() => Some(text.clone()),
        _ => None,
    };
    ManagedSnapshot {
        enabled: matches!(map.get("ProxyEnable"), Some(winreg::RegValue::Dword(value)) if *value != 0),
        server: string("ProxyServer"),
        bypass: string("ProxyOverride"),
        pac: string("AutoConfigURL"),
    }
}

fn managed_of(state: &SystemProxyState) -> ManagedSnapshot {
    managed(&raw_for(state))
}

fn third_party(map: &BTreeMap<String, winreg::RegValue>) -> BTreeMap<String, winreg::RegValue> {
    map.iter()
        .filter(|(name, _)| {
            !matches!(name.as_str(), "ProxyEnable" | "ProxyServer" | "ProxyOverride" | "AutoConfigURL")
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect()
}

fn assert_extras_preserved(
    ops: &[winreg::OpRecord],
    extras: &BTreeMap<String, winreg::RegValue>,
    context: &str,
) {
    for (index, record) in ops.iter().enumerate() {
        assert_eq!(
            &third_party(&record.after),
            extras,
            "{context}: шаг {index} {:?} изменил сторонние настройки",
            record.kind
        );
    }
}

fn assert_safe_trace(
    ops: &[winreg::OpRecord],
    extras: &BTreeMap<String, winreg::RegValue>,
    allowed: &[ManagedSnapshot],
    context: &str,
) {
    assert_extras_preserved(ops, extras, context);
    for (index, record) in ops.iter().enumerate() {
        let state = managed(&record.after);
        if state.enabled {
            assert!(
                allowed.iter().any(|candidate| candidate.enabled && candidate == &state),
                "{context}: шаг {index} {:?} (failed={}) оставил активный прокси с неполным/чужим снимком: {state:?}; допустимые: {allowed:?}",
                record.kind,
                record.failed
            );
            assert!(
                state.server.as_deref().is_some_and(|server| !server.is_empty()),
                "{context}: шаг {index} {:?} оставил активный прокси с пустым сервером: {state:?}",
                record.kind
            );
        }
    }
}

fn assert_param_edits_only_while_disabled(ops: &[winreg::OpRecord], context: &str) {
    for record in ops {
        let param = match &record.kind {
            winreg::OpKind::Set { name, .. } | winreg::OpKind::Delete { name } => name.as_str(),
            winreg::OpKind::Notify(_) => continue,
        };
        if param == "ProxyEnable" {
            continue;
        }
        assert!(
            !record.enabled_before,
            "{context}: изменение {param} началось при включённом прокси: {:?}",
            record.kind
        );
    }
}

fn assert_success_order(
    ops: &[winreg::OpRecord],
    initial: Option<ManagedSnapshot>,
    target: &SystemProxyState,
    context: &str,
) {
    let mutations: Vec<_> = ops
        .iter()
        .filter(|record| matches!(record.kind, winreg::OpKind::Set { .. } | winreg::OpKind::Delete { .. }))
        .collect();
    assert!(!mutations.is_empty(), "{context}: запись не дала ни одной операции с реестром");
    assert_param_edits_only_while_disabled(ops, context);

    if initial.is_some_and(|state| state.enabled) {
        let first = mutations[0];
        assert!(
            matches!(
                &first.kind,
                winreg::OpKind::Set { name, value: winreg::RegValue::Dword(0) } if name == "ProxyEnable"
            ),
            "{context}: исходно включённый прокси не отключён первым шагом: {:?}",
            first.kind
        );
    }

    if target.enabled {
        let enable_index = mutations
            .iter()
            .rposition(|record| {
                matches!(
                    &record.kind,
                    winreg::OpKind::Set { name, value: winreg::RegValue::Dword(1) } if name == "ProxyEnable"
                )
            })
            .unwrap_or_else(|| panic!("{context}: нет записи ProxyEnable=1"));
        assert_eq!(
            enable_index,
            mutations.len() - 1,
            "{context}: ProxyEnable=1 не последняя операция изменения реестра: {:?}",
            mutations.iter().map(|r| &r.kind).collect::<Vec<_>>()
        );
        for record in &mutations[..enable_index] {
            assert!(
                !matches!(
                    &record.kind,
                    winreg::OpKind::Set { name, value: winreg::RegValue::Dword(value) }
                        if name == "ProxyEnable" && *value != 0
                ),
                "{context}: включение ProxyEnable до подготовки параметров: {:?}",
                record.kind
            );
        }
    } else {
        assert!(
            !mutations.iter().any(|record| matches!(
                &record.kind,
                winreg::OpKind::Set { name, value: winreg::RegValue::Dword(value) } if name == "ProxyEnable" && *value != 0
            )),
            "{context}: выключенный снимок не должен включать прокси"
        );
    }

    let first_notify = ops
        .iter()
        .position(|record| matches!(record.kind, winreg::OpKind::Notify(_)))
        .unwrap_or_else(|| panic!("{context}: WinINet не уведомлён об изменении"));
    assert!(
        ops.iter().skip(first_notify).all(|record| matches!(record.kind, winreg::OpKind::Notify(_))),
        "{context}: после уведомления WinINet были изменения реестра"
    );
}

fn assert_final_safe(raw: &BTreeMap<String, winreg::RegValue>, allowed: &[ManagedSnapshot], context: &str) {
    let state = managed(raw);
    if state.enabled {
        assert!(
            allowed.iter().any(|candidate| candidate.enabled && candidate == &state),
            "{context}: итоговый активный прокси не соответствует ни одному полному снимку: {state:?}"
        );
        assert!(
            state.server.as_deref().is_some_and(|server| !server.is_empty()),
            "{context}: итоговый активный прокси с пустым сервером: {state:?}"
        );
    }
}

struct RealProxyOps;

impl SystemOps for RealProxyOps {
    fn read_system_proxy(&self) -> io::Result<SystemProxyState> {
        proxy::read()
    }

    fn write_system_proxy(&self, state: &SystemProxyState) -> io::Result<()> {
        proxy::write(state)
    }

    fn add_route(&self, _: &RouteSpec) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "маршруты не относятся к задаче"))
    }

    fn delete_route(&self, _: &RouteSpec) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "маршруты не относятся к задаче"))
    }

    fn remove_tun_adapter(&self, _: &str) -> io::Result<()> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "адаптеры не относятся к задаче"))
    }
}

fn journal_path(dir: &std::path::Path) -> PathBuf {
    dir.join("journal.json")
}

fn set_fault(name: &str) -> winreg::Fault {
    winreg::Fault::SetValue { name: name.into(), value: None }
}

fn set_value_fault(name: &str, value: winreg::RegValue) -> winreg::Fault {
    winreg::Fault::SetValue { name: name.into(), value: Some(value) }
}

fn delete_fault(name: &str) -> winreg::Fault {
    winreg::Fault::DeleteValue { name: name.into() }
}

#[test]
fn read_maps_registry_values_and_ignores_empty_strings() {
    let _guard = lock();
    let prior = prior_full();
    seed(&prior);
    assert_eq!(proxy::read().unwrap(), prior);

    let mut custom = raw_for(&prior);
    custom.insert("ProxyEnable".into(), winreg::RegValue::Dword(1));
    custom.insert("ProxyServer".into(), winreg::RegValue::Sz(String::new()));
    custom.insert("ProxyOverride".into(), winreg::RegValue::Sz(String::new()));
    winreg::test_seed(KEY, custom);
    let read = proxy::read().unwrap();
    assert!(read.enabled);
    assert_eq!(read.server, None);
    assert_eq!(read.bypass, None);
    assert_eq!(read.auto_config_url.as_deref(), Some("http://wpad.invalid/proxy.pac"));

    winreg::test_seed(KEY, BTreeMap::new());
    let read = proxy::read().unwrap();
    assert!(!read.enabled);
    assert_eq!(read.server, None);
    assert_eq!(read.bypass, None);
    assert_eq!(read.auto_config_url, None);
}

#[test]
fn write_disabled_proxy_prepares_parameters_before_enabling() {
    let _guard = lock();
    let prior = prior_disabled_pac();
    let initial_raw = seed(&prior);
    let extras = extra_values();

    proxy::write(&ours()).unwrap();

    assert_eq!(winreg::test_snapshot(KEY), raw_with_extras(&ours()));
    let ops = winreg::test_ops();
    let target = managed_of(&ours());
    assert_safe_trace(&ops, &extras, std::slice::from_ref(&target), "apply from disabled PAC");
    assert_param_edits_only_while_disabled(&ops, "apply from disabled PAC");
    assert_success_order(&ops, Some(managed_of(&prior)), &ours(), "apply from disabled PAC");
    assert_final_safe(&winreg::test_snapshot(KEY), &[target], "apply from disabled PAC");
    assert_ne!(initial_raw, winreg::test_snapshot(KEY));
}

#[test]
fn write_enabled_proxy_disables_first_and_enables_last_with_full_snapshot() {
    let _guard = lock();
    let prior = prior_full();
    seed(&prior);
    let extras = extra_values();

    proxy::write(&ours()).unwrap();

    assert_eq!(winreg::test_snapshot(KEY), raw_with_extras(&ours()));
    let ops = winreg::test_ops();
    let allowed = [managed_of(&prior), managed_of(&ours())];
    assert_safe_trace(&ops, &extras, &allowed, "apply over enabled proxy");
    assert_success_order(&ops, Some(managed_of(&prior)), &ours(), "apply over enabled proxy");
    assert_final_safe(&winreg::test_snapshot(KEY), &allowed, "apply over enabled proxy");
}

#[test]
fn write_disabled_snapshot_clears_without_enabling() {
    let _guard = lock();
    let prior = prior_full();
    seed(&prior);
    let extras = extra_values();
    let target = disabled_cleared();

    proxy::write(&target).unwrap();

    assert_eq!(winreg::test_snapshot(KEY), raw_with_extras(&target));
    let ops = winreg::test_ops();
    let allowed = [managed_of(&prior)];
    assert_safe_trace(&ops, &extras, &allowed, "apply disabled snapshot");
    assert_success_order(&ops, Some(managed_of(&prior)), &target, "apply disabled snapshot");
    assert_final_safe(&winreg::test_snapshot(KEY), &allowed, "apply disabled snapshot");
}

#[test]
fn write_rejects_linux_snapshots_without_touching_registry() {
    let _guard = lock();
    let prior = prior_full();
    let initial = seed(&prior);

    let gnome = SystemProxyState { gnome: Some(BTreeMap::new()), ..ours() };
    let err = proxy::write(&gnome).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);

    let kde = SystemProxyState {
        kde: Some(KdeProxyState {
            config_file: PathBuf::from("/tmp/synthetic-kioslaverc"),
            values: BTreeMap::new(),
        }),
        ..ours()
    };
    let err = proxy::write(&kde).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Unsupported);

    assert_eq!(winreg::test_snapshot(KEY), initial);
    assert!(winreg::test_ops().is_empty(), "отказ должен произойти до операций с реестром");
}

#[test]
fn failed_direct_write_never_leaves_active_empty_or_hybrid_proxy() {
    let _guard = lock();
    let installed = ours();
    let target_value = winreg::RegValue::Sz("127.0.0.1:18080".into());
    let cases: Vec<(&str, SystemProxyState, winreg::Fault)> = vec![
        (
            "выключенный пустой: отказ записи ProxyServer",
            SystemProxyState::default(),
            set_value_fault("ProxyServer", target_value.clone()),
        ),
        (
            "выключенный пустой: отказ записи ProxyOverride",
            SystemProxyState::default(),
            set_value_fault("ProxyOverride", winreg::RegValue::Sz("<local>".into())),
        ),
        (
            "выключенный пустой: отказ включения ProxyEnable=1",
            SystemProxyState::default(),
            set_value_fault("ProxyEnable", winreg::RegValue::Dword(1)),
        ),
        (
            "выключенный с PAC: отказ удаления AutoConfigURL",
            prior_disabled_pac(),
            delete_fault("AutoConfigURL"),
        ),
        (
            "включённый: отказ отключения ProxyEnable=0",
            prior_full(),
            set_value_fault("ProxyEnable", winreg::RegValue::Dword(0)),
        ),
        ("включённый: отказ записи ProxyServer", prior_full(), set_value_fault("ProxyServer", target_value)),
        (
            "включённый: отказ записи ProxyOverride",
            prior_full(),
            set_value_fault("ProxyOverride", winreg::RegValue::Sz("<local>".into())),
        ),
        ("включённый: отказ удаления AutoConfigURL", prior_full(), delete_fault("AutoConfigURL")),
    ];

    for (label, prior, fault) in cases {
        winreg::test_reset();
        let initial_raw = seed(&prior);
        let extras = extra_values();
        winreg::test_fail(fault, 1);

        let err = proxy::write(&installed).expect_err(label);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{label}");

        let ops = winreg::test_ops();
        let mut allowed = vec![managed_of(&installed)];
        if prior.enabled {
            allowed.push(managed_of(&prior));
        }
        let context = format!("прямая запись: {label}");
        assert_safe_trace(&ops, &extras, &allowed, &context);
        assert_param_edits_only_while_disabled(&ops, &context);
        assert_final_safe(&winreg::test_snapshot(KEY), &allowed, &context);
        assert_eq!(
            third_party(&winreg::test_snapshot(KEY)),
            extras,
            "{context}: сторонние настройки изменены"
        );
        if label.contains("отключения ProxyEnable=0") {
            assert_eq!(initial_raw, winreg::test_snapshot(KEY), "отказ отключения не должен менять реестр");
            assert!(ops.iter().any(|record| {
                record.failed
                    && matches!(
                        &record.kind,
                        winreg::OpKind::Set { name, value: winreg::RegValue::Dword(0) } if name == "ProxyEnable"
                    )
            }));
        }
    }
}

#[test]
fn failed_disabled_target_never_leaves_partial_active_proxy() {
    let _guard = lock();
    let prior = prior_full();
    let target = disabled_cleared();
    for fault in [delete_fault("ProxyServer"), delete_fault("ProxyOverride"), delete_fault("AutoConfigURL")] {
        winreg::test_reset();
        seed(&prior);
        let extras = extra_values();
        winreg::test_fail(fault.clone(), 1);

        let err = proxy::write(&target).expect_err("ошибка удаления параметра должна вернуться");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let ops = winreg::test_ops();
        assert!(ops.iter().any(|record| record.failed), "имитация отказа не сработала: {fault:?}");
        let context = format!("выключение снимка: {fault:?}");
        assert_safe_trace(&ops, &extras, &[managed_of(&prior)], &context);
        assert_param_edits_only_while_disabled(&ops, &context);
        assert_final_safe(&winreg::test_snapshot(KEY), &[managed_of(&prior)], &context);
        assert_eq!(third_party(&winreg::test_snapshot(KEY)), extras);
    }
}

#[test]
fn failed_apply_through_journal_restores_prior_and_retry_succeeds() {
    let _guard = lock();
    let installed = ours();
    let cases: Vec<(&str, SystemProxyState, winreg::Fault)> = vec![
        ("disabled empty / ProxyServer", SystemProxyState::default(), set_fault("ProxyServer")),
        ("disabled empty / ProxyOverride", SystemProxyState::default(), set_fault("ProxyOverride")),
        ("disabled PAC / AutoConfigURL", prior_disabled_pac(), delete_fault("AutoConfigURL")),
        ("enabled / ProxyEnable=0", prior_full(), set_value_fault("ProxyEnable", winreg::RegValue::Dword(0))),
        ("enabled / ProxyServer", prior_full(), set_fault("ProxyServer")),
        ("enabled / ProxyOverride", prior_full(), set_fault("ProxyOverride")),
        ("enabled / AutoConfigURL", prior_full(), delete_fault("AutoConfigURL")),
        ("enabled / ProxyEnable=1", prior_full(), set_value_fault("ProxyEnable", winreg::RegValue::Dword(1))),
    ];

    for (label, prior, fault) in cases {
        winreg::test_reset();
        let initial_raw = seed(&prior);
        let extras = extra_values();
        let dir = tempfile::tempdir().unwrap();
        winreg::test_fail(fault, 1);

        let (mut changes, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none());
        let err = changes.set_system_proxy(&installed).expect_err(label);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{label}");

        let ops = winreg::test_ops();
        let mut allowed = vec![managed_of(&installed)];
        if prior.enabled {
            allowed.push(managed_of(&prior));
        }
        let context = format!("сбой применения через журнал: {label}");
        assert_safe_trace(&ops, &extras, &allowed, &context);
        assert_param_edits_only_while_disabled(&ops, &context);
        assert_final_safe(&winreg::test_snapshot(KEY), &allowed, &context);
        assert_eq!(
            winreg::test_snapshot(KEY),
            initial_raw,
            "{context}: штатный откат должен точно восстановить исходный снимок"
        );
        assert!(changes.changes().is_empty(), "{context}: неудачное изменение осталось в сеансе");
        assert!(!journal_path(dir.path()).exists(), "{context}: журнал не закрыт");
        drop(changes);

        // Повторное применение после устранения причины сбоя и штатный откат.
        let ops_before = winreg::test_ops().len();
        winreg::test_clear_faults();
        let (mut changes, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none(), "{label}: после чистого отката журнала быть не должно");
        changes.set_system_proxy(&installed).unwrap();
        assert_eq!(winreg::test_snapshot(KEY), raw_with_extras(&installed), "{label}");
        let retry_ops = &winreg::test_ops()[ops_before..];
        assert_safe_trace(retry_ops, &extras, &allowed, &format!("{context}; повтор"));
        assert_param_edits_only_while_disabled(retry_ops, &format!("{context}; повтор"));
        assert_success_order(retry_ops, Some(managed_of(&prior)), &installed, &format!("{context}; повтор"));
        let report = changes.rollback();
        assert!(report.is_clean(), "{label}: {:?}", report.failed);
        assert_eq!(winreg::test_snapshot(KEY), initial_raw, "{label}: повторный откат");
        assert!(!journal_path(dir.path()).exists());
    }
}

#[test]
fn persistent_apply_failure_keeps_safe_state_and_recovers_after_restart() {
    let _guard = lock();
    let prior = prior_full();
    let installed = ours();
    let cases = [
        ("ProxyEnable=0", set_value_fault("ProxyEnable", winreg::RegValue::Dword(0))),
        ("ProxyServer", set_fault("ProxyServer")),
        ("ProxyOverride", set_fault("ProxyOverride")),
        ("AutoConfigURL", delete_fault("AutoConfigURL")),
        ("ProxyEnable=1", set_value_fault("ProxyEnable", winreg::RegValue::Dword(1))),
    ];

    for (label, fault) in cases {
        winreg::test_reset();
        let initial_raw = seed(&prior);
        let extras = extra_values();
        let dir = tempfile::tempdir().unwrap();
        winreg::test_fail(fault, usize::MAX);

        let (mut changes, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none());
        let err = changes.set_system_proxy(&installed).expect_err(label);
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{label}");

        let allowed = [managed_of(&prior), managed_of(&installed)];
        let context = format!("постоянный сбой применения: {label}");
        let ops = winreg::test_ops();
        assert_safe_trace(&ops, &extras, &allowed, &context);
        assert_param_edits_only_while_disabled(&ops, &context);
        assert_final_safe(&winreg::test_snapshot(KEY), &allowed, &context);

        if changes.changes().is_empty() {
            // Немедленный откат смог восстановить снимок, хотя исходная запись не удалась.
            assert_eq!(winreg::test_snapshot(KEY), initial_raw, "{context}: немедленное восстановление");
            assert!(
                !journal_path(dir.path()).exists(),
                "{context}: журнал не закрыт после немедленного отката"
            );
            drop(changes);
        } else {
            assert_eq!(changes.changes().len(), 1, "{context}: неудачный откат должен остаться в журнале");
            assert!(journal_path(dir.path()).exists(), "{context}: журнал потерян");

            // Имитация остановки/падения процесса: журнал остаётся, блокировка снята.
            changes.keep_journal_for_recovery();

            // Перезапуск после устранения причины сбоя.
            winreg::test_clear_faults();
            let ops_before_recovery = winreg::test_ops().len();
            let (restarted, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
            let recovered = recovered.expect("журнал должен быть найден после перезапуска");
            assert!(recovered.is_clean(), "{context}: {:?}", recovered.failed);
            assert_eq!(recovered.undone.len(), 1, "{context}");
            assert_eq!(winreg::test_snapshot(KEY), initial_raw, "{context}: снимок не восстановлен точно");
            assert!(!journal_path(dir.path()).exists(), "{context}: журнал не закрыт после восстановления");
            let recovery_ops = &winreg::test_ops()[ops_before_recovery..];
            assert_safe_trace(recovery_ops, &extras, &allowed, &format!("{context}; восстановление"));
            assert_param_edits_only_while_disabled(recovery_ops, &format!("{context}; восстановление"));
            drop(restarted);
        }

        winreg::test_clear_faults();
        let ops_before_repeat = winreg::test_ops().len();
        let (mut again, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none(), "{context}: повторный запуск не должен находить журнал");
        assert_eq!(winreg::test_ops().len(), ops_before_repeat, "{context}: повторный запуск писал реестр");
        assert_eq!(winreg::test_snapshot(KEY), initial_raw);
        again.set_system_proxy(&installed).unwrap();
        assert!(again.rollback().is_clean(), "{context}: повторное применение после восстановления");
        assert_eq!(winreg::test_snapshot(KEY), initial_raw);
    }
}

#[test]
fn rollback_failure_keeps_safe_state_and_recovers_after_restart() {
    let _guard = lock();
    let installed = ours();
    let cases: Vec<(&str, SystemProxyState, winreg::Fault)> = vec![
        (
            "disabled / ProxyEnable=0",
            prior_disabled_old_server(),
            set_value_fault("ProxyEnable", winreg::RegValue::Dword(0)),
        ),
        ("disabled / ProxyServer", prior_disabled_old_server(), set_fault("ProxyServer")),
        ("disabled / ProxyOverride", prior_disabled_old_server(), set_fault("ProxyOverride")),
        ("disabled / AutoConfigURL", prior_disabled_old_server(), set_fault("AutoConfigURL")),
        ("enabled / ProxyEnable=0", prior_full(), set_value_fault("ProxyEnable", winreg::RegValue::Dword(0))),
        ("enabled / ProxyServer", prior_full(), set_fault("ProxyServer")),
        ("enabled / ProxyOverride", prior_full(), set_fault("ProxyOverride")),
        ("enabled / AutoConfigURL", prior_full(), set_fault("AutoConfigURL")),
        ("enabled / ProxyEnable=1", prior_full(), set_fault("ProxyEnable")),
    ];

    for (label, prior, fault) in cases {
        winreg::test_reset();
        let initial_raw = seed(&prior);
        let extras = extra_values();
        let dir = tempfile::tempdir().unwrap();

        let (mut changes, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none());
        changes.set_system_proxy(&installed).unwrap();
        let apply_ops_len = winreg::test_ops().len();
        let allowed = [managed_of(&prior), managed_of(&installed)];
        let context = format!("сбой отката: {label}");
        {
            let apply_ops = &winreg::test_ops()[..apply_ops_len];
            assert_safe_trace(apply_ops, &extras, &allowed, &format!("{context}; применение"));
            assert_param_edits_only_while_disabled(apply_ops, &format!("{context}; применение"));
            assert_success_order(
                apply_ops,
                Some(managed_of(&prior)),
                &installed,
                &format!("{context}; применение"),
            );
        }

        winreg::test_fail(fault, usize::MAX);
        let report = changes.rollback();
        assert!(!report.is_clean(), "{label}: неудачный откат нельзя считать успехом");
        assert_eq!(report.failed.len(), 1, "{label}: {:?}", report.failed);
        assert!(journal_path(dir.path()).exists(), "{label}: журнал должен остаться");

        let ops = winreg::test_ops();
        assert_safe_trace(&ops, &extras, &allowed, &context);
        assert_param_edits_only_while_disabled(&ops, &context);
        assert_final_safe(&winreg::test_snapshot(KEY), &allowed, &context);
        assert_eq!(third_party(&winreg::test_snapshot(KEY)), extras);

        winreg::test_clear_faults();
        let ops_before_recovery = winreg::test_ops().len();
        let (restarted, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        let recovered = recovered.expect("журнал неудачного отката должен быть найден");
        assert!(recovered.is_clean(), "{label}: {:?}", recovered.failed);
        assert_eq!(recovered.undone.len(), 1, "{label}");
        assert_eq!(winreg::test_snapshot(KEY), initial_raw, "{label}: снимок не восстановлен точно");
        assert!(!journal_path(dir.path()).exists(), "{label}: журнал не закрыт");
        let recovery_ops = &winreg::test_ops()[ops_before_recovery..];
        assert_safe_trace(recovery_ops, &extras, &allowed, &format!("{context}; перезапуск"));
        assert_param_edits_only_while_disabled(recovery_ops, &format!("{context}; перезапуск"));
        drop(restarted);

        let ops_before_repeat = winreg::test_ops().len();
        let (next, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none(), "{label}: журнал должен быть закрыт");
        assert_eq!(winreg::test_ops().len(), ops_before_repeat, "{label}: лишние записи при перезапуске");
        drop(next);
    }
}

#[test]
fn repeated_apply_rollback_and_crash_recovery_restore_exact_snapshot() {
    let _guard = lock();
    let prior = prior_full();
    let initial_raw = seed(&prior);
    let extras = extra_values();
    let dir = tempfile::tempdir().unwrap();

    for (cycle, port) in [18080u16, 18081, 18082].into_iter().enumerate() {
        let target = ours_on(port);
        let allowed = [managed_of(&prior), managed_of(&target)];
        let ops_start = winreg::test_ops().len();

        let (mut changes, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none(), "цикл {cycle}: неожиданный журнал");
        changes.set_system_proxy(&target).unwrap();
        assert_eq!(winreg::test_snapshot(KEY), raw_with_extras(&target), "цикл {cycle}");
        let apply_ops = &winreg::test_ops()[ops_start..];
        assert_safe_trace(apply_ops, &extras, &allowed, &format!("цикл {cycle}: применение"));
        assert_param_edits_only_while_disabled(apply_ops, &format!("цикл {cycle}: применение"));
        assert_success_order(
            apply_ops,
            Some(managed_of(&prior)),
            &target,
            &format!("цикл {cycle}: применение"),
        );

        if cycle == 1 {
            // Аварийное завершение без штатного отката: журнал остаётся на диске.
            changes.keep_journal_for_recovery();
            assert!(journal_path(dir.path()).exists(), "цикл {cycle}: журнал должен остаться после сбоя");
            assert_eq!(winreg::test_snapshot(KEY), raw_with_extras(&target));

            let recovery_start = winreg::test_ops().len();
            let (restarted, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
            let recovered = recovered.expect("после сбоя журнал должен быть найден");
            assert!(recovered.is_clean(), "цикл {cycle}: {:?}", recovered.failed);
            assert_eq!(recovered.undone.len(), 1);
            assert_eq!(winreg::test_snapshot(KEY), initial_raw, "цикл {cycle}: восстановление после сбоя");
            assert!(!journal_path(dir.path()).exists());
            let recovery_ops = &winreg::test_ops()[recovery_start..];
            assert_safe_trace(recovery_ops, &extras, &allowed, &format!("цикл {cycle}: восстановление"));
            assert_param_edits_only_while_disabled(recovery_ops, &format!("цикл {cycle}: восстановление"));
            drop(restarted);

            let noop_start = winreg::test_ops().len();
            let (noop, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
            assert!(recovered.is_none());
            assert_eq!(winreg::test_ops().len(), noop_start, "цикл {cycle}: повторный запуск писал реестр");
            assert_eq!(winreg::test_snapshot(KEY), initial_raw);
            drop(noop);
        } else {
            let report = changes.rollback();
            assert!(report.is_clean(), "цикл {cycle}: {:?}", report.failed);
            assert_eq!(report.undone.len(), 1);
            assert_eq!(winreg::test_snapshot(KEY), initial_raw, "цикл {cycle}: откат");
            assert!(!journal_path(dir.path()).exists());
            let all_ops = &winreg::test_ops()[ops_start..];
            assert_safe_trace(all_ops, &extras, &allowed, &format!("цикл {cycle}: откат"));
            assert_param_edits_only_while_disabled(all_ops, &format!("цикл {cycle}: откат"));
        }
    }
}

#[test]
fn disabled_pac_snapshot_restores_exactly_with_bypass_and_pac_fields() {
    let _guard = lock();
    for prior in [prior_disabled_pac(), prior_disabled_old_server()] {
        winreg::test_reset();
        let initial_raw = seed(&prior);
        let extras = extra_values();
        let dir = tempfile::tempdir().unwrap();

        let (mut changes, recovered) = SystemChanges::begin(dir.path(), Arc::new(RealProxyOps)).unwrap();
        assert!(recovered.is_none());
        changes.set_system_proxy(&ours()).unwrap();
        assert_eq!(winreg::test_snapshot(KEY), raw_with_extras(&ours()));
        let apply_ops = winreg::test_ops();
        assert_safe_trace(&apply_ops, &extras, &[managed_of(&ours())], "исходно выключенный PAC: применение");
        assert_param_edits_only_while_disabled(&apply_ops, "исходно выключенный PAC: применение");
        assert_success_order(
            &apply_ops,
            Some(managed_of(&prior)),
            &ours(),
            "исходно выключенный PAC: применение",
        );

        let report = changes.rollback();
        assert!(report.is_clean(), "{:?}", report.failed);
        assert_eq!(report.undone.len(), 1);
        assert_eq!(winreg::test_snapshot(KEY), initial_raw, "точное восстановление выключенного снимка");
        assert!(!journal_path(dir.path()).exists());
        let all_ops = winreg::test_ops();
        assert_safe_trace(&all_ops, &extras, &[managed_of(&ours())], "исходно выключенный PAC: откат");
        assert_param_edits_only_while_disabled(&all_ops, "исходно выключенный PAC: откат");
    }
}
