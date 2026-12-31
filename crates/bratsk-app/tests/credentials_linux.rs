//! Запускать scripts/test-secret-service-linux.sh: отдельный D-Bus и тестовый keyring.
#![cfg(target_os = "linux")]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::io;

use bratsk_app::secrets::linux::SecretServiceStore;
use bratsk_app::SecretStore;
use secret_service::blocking::SecretService;
use secret_service::EncryptionType;

const VALUE_A_INITIAL: &str = "пароль с пробелом и 🔑";
const VALUE_A_REPLACED: &str = "второй пароль";
const VALUE_B_REPLACED: &str = "другой профиль";
const VALUE_KEEP_LOCKED: &str = "keep-when-locked";
const DEFAULT_STRESS_CYCLES: u32 = 10;
const MAX_STRESS_CYCLES: u32 = 50;

fn stress_value_a(cycle: u32) -> String {
    format!("bratsk-stress-a-{cycle}")
}

fn stress_value_b(cycle: u32) -> String {
    format!("bratsk-stress-b-{cycle}")
}

fn stress_cycles() -> Result<u32, &'static str> {
    match std::env::var("BRATSK_KWALLET_STRESS_CYCLES") {
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_STRESS_CYCLES),
        Err(_) => Err("cycles_invalid"),
        Ok(value) => value
            .parse::<u32>()
            .ok()
            .filter(|cycles| (1..=MAX_STRESS_CYCLES).contains(cycles))
            .ok_or("cycles_invalid"),
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct KindCount {
    planned: u32,
    executed: u32,
    succeeded: u32,
    failed: u32,
}

impl KindCount {
    fn skipped(self) -> u32 {
        self.planned.saturating_sub(self.executed)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpKind {
    Create,
    Replace,
    Read,
    Delete,
    Search,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Counts {
    create: KindCount,
    replace: KindCount,
    read: KindCount,
    delete: KindCount,
    search: KindCount,
}

impl Counts {
    fn kind_mut(&mut self, kind: OpKind) -> &mut KindCount {
        match kind {
            OpKind::Create => &mut self.create,
            OpKind::Replace => &mut self.replace,
            OpKind::Read => &mut self.read,
            OpKind::Delete => &mut self.delete,
            OpKind::Search => &mut self.search,
        }
    }

    fn plan(&mut self, kind: OpKind, planned: u32) {
        self.kind_mut(kind).planned = planned;
    }

    fn record<T>(&mut self, kind: OpKind, result: &io::Result<T>) {
        let count = self.kind_mut(kind);
        count.executed = count.executed.saturating_add(1);
        match result {
            Ok(_) => count.succeeded = count.succeeded.saturating_add(1),
            Err(_) => count.failed = count.failed.saturating_add(1),
        }
    }
}

fn counted<T>(counts: &mut Counts, kind: OpKind, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let result = operation();
    counts.record(kind, &result);
    result
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CheckCount {
    NotChecked,
    Unknown,
    Count(u32),
}

impl CheckCount {
    fn render(self) -> String {
        match self {
            CheckCount::NotChecked => "not_checked".to_string(),
            CheckCount::Unknown => "unknown".to_string(),
            CheckCount::Count(value) => value.to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Category {
    Ok,
    Error,
    DataLoss,
    Isolation,
    Precondition,
}

impl Category {
    fn as_str(self) -> &'static str {
        match self {
            Category::Ok => "ok",
            Category::Error => "error",
            Category::DataLoss => "data-loss",
            Category::Isolation => "isolation",
            Category::Precondition => "precondition",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ValueState {
    Absent,
    Previous,
    Expected,
    Other,
    Unknown,
}

impl ValueState {
    fn as_str(self) -> &'static str {
        match self {
            ValueState::Absent => "absent",
            ValueState::Previous => "previous",
            ValueState::Expected => "expected",
            ValueState::Other => "other",
            ValueState::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Check {
    profile: &'static str,
    matches: Option<usize>,
    value: ValueState,
}

impl Check {
    fn render(self, phase: &'static str) -> String {
        let matches = match self.matches {
            Some(value) => value.to_string(),
            None => "unknown".to_string(),
        };
        format!(
            "BRATSK_WALLET_CHECK phase={} profile={} matches={} value={}",
            phase,
            self.profile,
            matches,
            self.value.as_str()
        )
    }
}

struct Summary {
    phase: &'static str,
    status_ok: bool,
    category: Category,
    failure_step: &'static str,
    counts: Counts,
    duplicates: CheckCount,
    restart_mismatch: CheckCount,
}

impl Summary {
    fn render(&self) -> String {
        let status = if self.status_ok { "ok" } else { "failed" };
        format!(
            "BRATSK_WALLET_SUMMARY phase={} status={} category={} failure_step={} \
             planned_create={} executed_create={} succeeded_create={} failed_create={} skipped_create={} \
             planned_replace={} executed_replace={} succeeded_replace={} failed_replace={} skipped_replace={} \
             planned_read={} executed_read={} succeeded_read={} failed_read={} skipped_read={} \
             planned_delete={} executed_delete={} succeeded_delete={} failed_delete={} skipped_delete={} \
             planned_search={} executed_search={} succeeded_search={} failed_search={} skipped_search={} \
             duplicates={} restart_mismatch={}",
            self.phase,
            status,
            self.category.as_str(),
            self.failure_step,
            self.counts.create.planned,
            self.counts.create.executed,
            self.counts.create.succeeded,
            self.counts.create.failed,
            self.counts.create.skipped(),
            self.counts.replace.planned,
            self.counts.replace.executed,
            self.counts.replace.succeeded,
            self.counts.replace.failed,
            self.counts.replace.skipped(),
            self.counts.read.planned,
            self.counts.read.executed,
            self.counts.read.succeeded,
            self.counts.read.failed,
            self.counts.read.skipped(),
            self.counts.delete.planned,
            self.counts.delete.executed,
            self.counts.delete.succeeded,
            self.counts.delete.failed,
            self.counts.delete.skipped(),
            self.counts.search.planned,
            self.counts.search.executed,
            self.counts.search.succeeded,
            self.counts.search.failed,
            self.counts.search.skipped(),
            self.duplicates.render(),
            self.restart_mismatch.render()
        )
    }
}

struct Outcome {
    summary: Summary,
    checks: Vec<Check>,
}

impl Outcome {
    fn render_lines(&self) -> Vec<String> {
        let mut lines: Vec<String> =
            self.checks.iter().map(|check| check.render(self.summary.phase)).collect();
        lines.push(self.summary.render());
        lines
    }
}

fn failed_outcome(
    phase: &'static str,
    counts: Counts,
    step: &'static str,
    category: Category,
    checks: Vec<Check>,
    duplicates: CheckCount,
    restart_mismatch: CheckCount,
) -> Outcome {
    Outcome {
        summary: Summary {
            phase,
            status_ok: false,
            category,
            failure_step: step,
            counts,
            duplicates,
            restart_mismatch,
        },
        checks,
    }
}

trait WalletOps {
    fn get(&self, key: &str) -> io::Result<Option<String>>;
    fn set(&self, key: &str, secret: &str) -> io::Result<()>;
    fn delete(&self, key: &str) -> io::Result<()>;
    fn search_count(&self, key: &str) -> io::Result<usize>;
    fn invalidate_inspection(&self) {}
}

fn attributes(key: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", "bratsk"), ("profile", key)])
}

struct ServiceOps {
    inspection_unavailable: Cell<bool>,
}

impl ServiceOps {
    fn new() -> Self {
        Self { inspection_unavailable: Cell::new(false) }
    }
}

impl WalletOps for ServiceOps {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        if self.inspection_unavailable.get() {
            return Err(io::Error::other("inspection unavailable"));
        }
        let store = SecretServiceStore;
        store.get(key)
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        let store = SecretServiceStore;
        store.set(key, secret)
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        let store = SecretServiceStore;
        store.delete(key)
    }

    fn search_count(&self, key: &str) -> io::Result<usize> {
        if self.inspection_unavailable.get() {
            return Err(io::Error::other("inspection unavailable"));
        }
        let service =
            SecretService::connect(EncryptionType::Dh).map_err(|_| io::Error::other("search unavailable"))?;
        let collection =
            service.get_default_collection().map_err(|_| io::Error::other("search unavailable"))?;
        collection.ensure_unlocked().map_err(|_| io::Error::other("search unavailable"))?;
        let items =
            collection.search_items(attributes(key)).map_err(|_| io::Error::other("search unavailable"))?;
        Ok(items.len())
    }

    fn invalidate_inspection(&self) {
        self.inspection_unavailable.set(true);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    None,
    BeforeWrite,
    AfterWrite,
    InspectionUnavailable,
}

fn fault_from_env() -> Result<Fault, &'static str> {
    match std::env::var("BRATSK_SECRET_TEST_FAULT") {
        Err(std::env::VarError::NotPresent) => Ok(Fault::None),
        Err(_) => Err("fault_invalid"),
        Ok(value) if value.is_empty() => Ok(Fault::None),
        Ok(value) if value == "before-write" => Ok(Fault::BeforeWrite),
        Ok(value) if value == "after-write" => Ok(Fault::AfterWrite),
        Ok(value) if value == "inspection-unavailable" => Ok(Fault::InspectionUnavailable),
        Ok(_) => Err("fault_invalid"),
    }
}

struct Expectations {
    previous_a: Option<String>,
    expected_a: Option<String>,
    b_must_exist: bool,
    previous_b: Option<String>,
    expected_b: Option<String>,
}

struct FaultContext {
    step: &'static str,
    expectations: Expectations,
    precondition: bool,
}

struct Inspection {
    checks: Vec<Check>,
    duplicates: u32,
    isolation: bool,
}

fn loss_for_step(step: &str, state_a: ValueState, state_b: ValueState, b_must_exist: bool) -> bool {
    let not_expected = |state| !matches!(state, ValueState::Expected | ValueState::Unknown);
    match step {
        "precondition_a" | "precondition_b" => false,
        "create_a" => matches!(state_a, ValueState::Other),
        "simulated_before_write" | "replace_a" => {
            matches!(state_a, ValueState::Absent | ValueState::Other)
        }
        "create_b" => not_expected(state_a) || matches!(state_b, ValueState::Other),
        "simulated_after_write" | "read_a" | "read_b" | "search_a" | "search_b" => {
            not_expected(state_a) || not_expected(state_b)
        }
        "delete_b" | "verify_b_absent" => not_expected(state_a) || matches!(state_b, ValueState::Other),
        "verify_a_preserved" => not_expected(state_a) || matches!(state_b, ValueState::Other),
        "verify_a" | "verify_b" | "verify_search_a" | "verify_search_b" => {
            not_expected(state_a) || not_expected(state_b)
        }
        "cleanup_delete_a" | "cleanup_delete_b" | "cleanup_verify_absent" => false,
        _ => {
            matches!(state_a, ValueState::Absent | ValueState::Other)
                || (b_must_exist && matches!(state_b, ValueState::Absent | ValueState::Other))
        }
    }
}

fn value_state(
    value: &io::Result<Option<String>>,
    previous: Option<&str>,
    expected: Option<&str>,
) -> ValueState {
    match value {
        Err(_) => ValueState::Unknown,
        Ok(None) => ValueState::Absent,
        Ok(Some(actual)) => {
            if Some(actual.as_str()) == previous {
                ValueState::Previous
            } else if Some(actual.as_str()) == expected {
                ValueState::Expected
            } else {
                ValueState::Other
            }
        }
    }
}

fn inspect_failure(ops: &dyn WalletOps, key_a: &str, key_b: &str, expectations: &Expectations) -> Inspection {
    let value_a = ops.get(key_a);
    let value_b = ops.get(key_b);
    let state_a =
        value_state(&value_a, expectations.previous_a.as_deref(), expectations.expected_a.as_deref());
    let state_b =
        value_state(&value_b, expectations.previous_b.as_deref(), expectations.expected_b.as_deref());
    let matches_a = ops.search_count(key_a).ok();
    let matches_b = ops.search_count(key_b).ok();
    let duplicates: u32 = matches_a
        .into_iter()
        .chain(matches_b)
        .map(|matches| u32::try_from(matches.saturating_sub(1)).unwrap_or(u32::MAX))
        .sum();

    let actual_a = match &value_a {
        Ok(Some(value)) => Some(value.as_str()),
        _ => None,
    };
    let actual_b = match &value_b {
        Ok(Some(value)) => Some(value.as_str()),
        _ => None,
    };
    let cross_profile = actual_a.is_some_and(|value| {
        Some(value) == expectations.expected_b.as_deref()
            && expectations.expected_b != expectations.expected_a
    }) || actual_b.is_some_and(|value| {
        Some(value) == expectations.expected_a.as_deref()
            && expectations.expected_a != expectations.expected_b
    }) || actual_b.is_some_and(|value| Some(value) == expectations.previous_a.as_deref());
    let isolation = cross_profile || duplicates > 0;

    Inspection {
        checks: vec![
            Check { profile: "A", matches: matches_a, value: state_a },
            Check { profile: "B", matches: matches_b, value: state_b },
        ],
        duplicates,
        isolation,
    }
}

fn inspect_from_fault(
    ops: &dyn WalletOps,
    key_a: &str,
    key_b: &str,
    fault: Fault,
    context: FaultContext,
) -> Outcome {
    if fault == Fault::InspectionUnavailable {
        ops.invalidate_inspection();
    }
    let inspection = inspect_failure(ops, key_a, key_b, &context.expectations);
    let state_a = inspection
        .checks
        .iter()
        .find(|check| check.profile == "A")
        .map(|check| check.value)
        .unwrap_or(ValueState::Unknown);
    let state_b = inspection
        .checks
        .iter()
        .find(|check| check.profile == "B")
        .map(|check| check.value)
        .unwrap_or(ValueState::Unknown);
    let loss = loss_for_step(context.step, state_a, state_b, context.expectations.b_must_exist);
    let category = if context.precondition {
        Category::Precondition
    } else if inspection.isolation {
        Category::Isolation
    } else if loss {
        Category::DataLoss
    } else {
        Category::Error
    };
    let duplicates = if inspection.checks.iter().any(|check| check.matches.is_none()) {
        CheckCount::Unknown
    } else {
        CheckCount::Count(inspection.duplicates)
    };
    failed_outcome(
        "write-stress",
        Counts::default(),
        context.step,
        category,
        inspection.checks,
        duplicates,
        CheckCount::NotChecked,
    )
}

fn op_get(ops: &dyn WalletOps, counts: &mut Counts, key: &str) -> io::Result<Option<String>> {
    counted(counts, OpKind::Read, || ops.get(key))
}

fn op_set(ops: &dyn WalletOps, counts: &mut Counts, kind: OpKind, key: &str, value: &str) -> io::Result<()> {
    counted(counts, kind, || ops.set(key, value))
}

fn op_delete(ops: &dyn WalletOps, counts: &mut Counts, key: &str) -> io::Result<()> {
    counted(counts, OpKind::Delete, || ops.delete(key))
}

fn op_search(ops: &dyn WalletOps, counts: &mut Counts, key: &str) -> io::Result<usize> {
    counted(counts, OpKind::Search, || ops.search_count(key))
}

fn matches_expected(result: &io::Result<Option<String>>, expected: Option<&str>) -> bool {
    match (result, expected) {
        (Ok(None), None) => true,
        (Ok(Some(actual)), Some(expected)) => actual == expected,
        _ => false,
    }
}

#[allow(clippy::result_large_err)]
fn run_write_stress(
    ops: &dyn WalletOps,
    key: &str,
    cycles: u32,
    fault: Fault,
    mut counts: Counts,
) -> Outcome {
    let key_b = format!("{key}-other");
    let mut previous_a = String::new();
    let result: Result<(), FaultContext> = (|| {
        let absent_a = op_get(ops, &mut counts, key);
        if !matches_expected(&absent_a, None) {
            return Err(FaultContext {
                step: "precondition_a",
                expectations: Expectations {
                    previous_a: None,
                    expected_a: None,
                    b_must_exist: false,
                    previous_b: None,
                    expected_b: None,
                },
                precondition: true,
            });
        }
        let absent_b = op_get(ops, &mut counts, &key_b);
        if !matches_expected(&absent_b, None) {
            return Err(FaultContext {
                step: "precondition_b",
                expectations: Expectations {
                    previous_a: None,
                    expected_a: None,
                    b_must_exist: false,
                    previous_b: None,
                    expected_b: None,
                },
                precondition: true,
            });
        }
        let initial_a = stress_value_a(0);
        if op_set(ops, &mut counts, OpKind::Create, key, &initial_a).is_err() {
            return Err(FaultContext {
                step: "create_a",
                expectations: Expectations {
                    previous_a: None,
                    expected_a: Some(initial_a),
                    b_must_exist: false,
                    previous_b: None,
                    expected_b: Some(stress_value_b(0)),
                },
                precondition: false,
            });
        }
        previous_a = initial_a;

        for cycle in 1..=cycles {
            let expected_a = stress_value_a(cycle);
            let expected_b = stress_value_b(cycle);
            if cycle == 1 && matches!(fault, Fault::BeforeWrite | Fault::InspectionUnavailable) {
                return Err(FaultContext {
                    step: "simulated_before_write",
                    expectations: Expectations {
                        previous_a: Some(previous_a.clone()),
                        expected_a: Some(expected_a),
                        b_must_exist: false,
                        previous_b: None,
                        expected_b: Some(expected_b),
                    },
                    precondition: false,
                });
            }
            if op_set(ops, &mut counts, OpKind::Replace, key, &expected_a).is_err() {
                return Err(FaultContext {
                    step: "replace_a",
                    expectations: Expectations {
                        previous_a: Some(previous_a.clone()),
                        expected_a: Some(expected_a),
                        b_must_exist: false,
                        previous_b: None,
                        expected_b: Some(expected_b),
                    },
                    precondition: false,
                });
            }
            if op_set(ops, &mut counts, OpKind::Create, &key_b, &expected_b).is_err() {
                let expectations = Expectations {
                    previous_a: Some(previous_a.clone()),
                    expected_a: Some(expected_a),
                    b_must_exist: false,
                    previous_b: None,
                    expected_b: Some(expected_b),
                };
                return Err(FaultContext { step: "create_b", expectations, precondition: false });
            }
            if cycle == 1 && fault == Fault::AfterWrite {
                return Err(FaultContext {
                    step: "simulated_after_write",
                    expectations: Expectations {
                        previous_a: Some(previous_a.clone()),
                        expected_a: Some(expected_a),
                        b_must_exist: true,
                        previous_b: None,
                        expected_b: Some(expected_b),
                    },
                    precondition: false,
                });
            }
            let read_a = op_get(ops, &mut counts, key);
            if !matches_expected(&read_a, Some(&expected_a)) {
                return Err(FaultContext {
                    step: "read_a",
                    expectations: Expectations {
                        previous_a: Some(previous_a.clone()),
                        expected_a: Some(expected_a),
                        b_must_exist: true,
                        previous_b: None,
                        expected_b: Some(expected_b),
                    },
                    precondition: false,
                });
            }
            let read_b = op_get(ops, &mut counts, &key_b);
            if !matches_expected(&read_b, Some(&expected_b)) {
                return Err(FaultContext {
                    step: "read_b",
                    expectations: Expectations {
                        previous_a: Some(previous_a.clone()),
                        expected_a: Some(expected_a),
                        b_must_exist: true,
                        previous_b: None,
                        expected_b: Some(expected_b),
                    },
                    precondition: false,
                });
            }
            let search_a = op_search(ops, &mut counts, key);
            if !matches!(search_a, Ok(1)) {
                return Err(FaultContext {
                    step: "search_a",
                    expectations: Expectations {
                        previous_a: Some(previous_a.clone()),
                        expected_a: Some(expected_a),
                        b_must_exist: true,
                        previous_b: None,
                        expected_b: Some(expected_b),
                    },
                    precondition: false,
                });
            }
            let search_b = op_search(ops, &mut counts, &key_b);
            if !matches!(search_b, Ok(1)) {
                return Err(FaultContext {
                    step: "search_b",
                    expectations: Expectations {
                        previous_a: Some(previous_a.clone()),
                        expected_a: Some(expected_a),
                        b_must_exist: true,
                        previous_b: None,
                        expected_b: Some(expected_b),
                    },
                    precondition: false,
                });
            }
            if cycle < cycles {
                if op_delete(ops, &mut counts, &key_b).is_err() {
                    return Err(FaultContext {
                        step: "delete_b",
                        expectations: Expectations {
                            previous_a: Some(previous_a.clone()),
                            expected_a: Some(expected_a),
                            b_must_exist: true,
                            previous_b: Some(expected_b),
                            expected_b: None,
                        },
                        precondition: false,
                    });
                }
                let absent_b = op_get(ops, &mut counts, &key_b);
                if !matches_expected(&absent_b, None) {
                    return Err(FaultContext {
                        step: "verify_b_absent",
                        expectations: Expectations {
                            previous_a: Some(previous_a.clone()),
                            expected_a: Some(expected_a),
                            b_must_exist: false,
                            previous_b: Some(expected_b),
                            expected_b: None,
                        },
                        precondition: false,
                    });
                }
                let preserved_a = op_get(ops, &mut counts, key);
                if !matches_expected(&preserved_a, Some(&expected_a)) {
                    return Err(FaultContext {
                        step: "verify_a_preserved",
                        expectations: Expectations {
                            previous_a: Some(previous_a.clone()),
                            expected_a: Some(expected_a),
                            b_must_exist: false,
                            previous_b: None,
                            expected_b: None,
                        },
                        precondition: false,
                    });
                }
            }
            previous_a = expected_a;
        }
        Ok(())
    })();

    match result {
        Ok(()) => Outcome {
            summary: Summary {
                phase: "write-stress",
                status_ok: true,
                category: Category::Ok,
                failure_step: "none",
                counts,
                duplicates: CheckCount::Count(0),
                restart_mismatch: CheckCount::NotChecked,
            },
            checks: Vec::new(),
        },
        Err(context) => {
            let mut outcome = inspect_from_fault(ops, key, &key_b, fault, context);
            // Keep the counters accumulated before the first unexpected error.
            outcome.summary.counts = counts;
            outcome
        }
    }
}

#[allow(clippy::result_large_err)]
fn run_verify_stress(ops: &dyn WalletOps, key: &str, cycles: u32, mut counts: Counts) -> Outcome {
    let key_b = format!("{key}-other");
    let expected_a = stress_value_a(cycles);
    let expected_b = stress_value_b(cycles);
    let result: Result<(), FaultContext> = (|| {
        let read_a = op_get(ops, &mut counts, key);
        if !matches_expected(&read_a, Some(&expected_a)) {
            return Err(FaultContext {
                step: "verify_a",
                expectations: Expectations {
                    previous_a: None,
                    expected_a: Some(expected_a.clone()),
                    b_must_exist: true,
                    previous_b: None,
                    expected_b: Some(expected_b.clone()),
                },
                precondition: false,
            });
        }
        let read_b = op_get(ops, &mut counts, &key_b);
        if !matches_expected(&read_b, Some(&expected_b)) {
            return Err(FaultContext {
                step: "verify_b",
                expectations: Expectations {
                    previous_a: None,
                    expected_a: Some(expected_a.clone()),
                    b_must_exist: true,
                    previous_b: None,
                    expected_b: Some(expected_b.clone()),
                },
                precondition: false,
            });
        }
        let search_a = op_search(ops, &mut counts, key);
        if !matches!(search_a, Ok(1)) {
            return Err(FaultContext {
                step: "verify_search_a",
                expectations: Expectations {
                    previous_a: None,
                    expected_a: Some(expected_a.clone()),
                    b_must_exist: true,
                    previous_b: None,
                    expected_b: Some(expected_b.clone()),
                },
                precondition: false,
            });
        }
        let search_b = op_search(ops, &mut counts, &key_b);
        if !matches!(search_b, Ok(1)) {
            return Err(FaultContext {
                step: "verify_search_b",
                expectations: Expectations {
                    previous_a: None,
                    expected_a: Some(expected_a.clone()),
                    b_must_exist: true,
                    previous_b: None,
                    expected_b: Some(expected_b.clone()),
                },
                precondition: false,
            });
        }
        if op_delete(ops, &mut counts, key).is_err() {
            return Err(FaultContext {
                step: "cleanup_delete_a",
                expectations: Expectations {
                    previous_a: Some(expected_a.clone()),
                    expected_a: None,
                    b_must_exist: true,
                    previous_b: None,
                    expected_b: Some(expected_b.clone()),
                },
                precondition: false,
            });
        }
        if op_delete(ops, &mut counts, &key_b).is_err() {
            return Err(FaultContext {
                step: "cleanup_delete_b",
                expectations: Expectations {
                    previous_a: Some(expected_a.clone()),
                    expected_a: None,
                    b_must_exist: true,
                    previous_b: Some(expected_b.clone()),
                    expected_b: None,
                },
                precondition: false,
            });
        }
        let absent_a = op_get(ops, &mut counts, key);
        let absent_b = op_get(ops, &mut counts, &key_b);
        if !matches_expected(&absent_a, None) || !matches_expected(&absent_b, None) {
            return Err(FaultContext {
                step: "cleanup_verify_absent",
                expectations: Expectations {
                    previous_a: Some(expected_a.clone()),
                    expected_a: None,
                    b_must_exist: false,
                    previous_b: Some(expected_b.clone()),
                    expected_b: None,
                },
                precondition: false,
            });
        }
        Ok(())
    })();

    match result {
        Ok(()) => Outcome {
            summary: Summary {
                phase: "verify-stress",
                status_ok: true,
                category: Category::Ok,
                failure_step: "none",
                counts,
                duplicates: CheckCount::Count(0),
                restart_mismatch: CheckCount::Count(0),
            },
            checks: Vec::new(),
        },
        Err(context) => {
            let mut outcome = inspect_from_fault(ops, key, &key_b, Fault::None, context);
            outcome.summary.phase = "verify-stress";
            outcome.summary.counts = counts;
            let unknown = outcome
                .checks
                .iter()
                .any(|check| check.value == ValueState::Unknown || check.matches.is_none());
            let mismatches =
                outcome.checks.iter().filter(|check| check.value != ValueState::Expected).count();
            outcome.summary.restart_mismatch = if unknown {
                CheckCount::Unknown
            } else {
                CheckCount::Count(u32::try_from(mismatches).unwrap_or(u32::MAX))
            };
            if outcome.summary.category == Category::Error && mismatches > 0 {
                outcome.summary.category = Category::DataLoss;
            }
            outcome
        }
    }
}

fn stress_plan(phase: &str, cycles: u32) -> Counts {
    let mut counts = Counts::default();
    if phase == "write-stress" {
        counts.plan(OpKind::Create, cycles.saturating_add(1));
        counts.plan(OpKind::Replace, cycles);
        counts.plan(OpKind::Delete, cycles.saturating_sub(1));
        counts.plan(OpKind::Read, cycles.saturating_mul(4));
        counts.plan(OpKind::Search, cycles.saturating_mul(2));
    } else {
        counts.plan(OpKind::Read, 4);
        counts.plan(OpKind::Delete, 2);
        counts.plan(OpKind::Search, 2);
    }
    counts
}

fn run_stress_phase(phase: &str, key: &str) -> Outcome {
    let static_phase = if phase == "write-stress" { "write-stress" } else { "verify-stress" };
    let cycles = match stress_cycles() {
        Ok(cycles) => cycles,
        Err(step) => {
            return failed_outcome(
                static_phase,
                Counts::default(),
                step,
                Category::Precondition,
                Vec::new(),
                CheckCount::NotChecked,
                CheckCount::NotChecked,
            );
        }
    };
    let ops = ServiceOps::new();
    if phase == "write-stress" {
        let fault = match fault_from_env() {
            Ok(fault) => fault,
            Err(step) => {
                return failed_outcome(
                    static_phase,
                    stress_plan(phase, cycles),
                    step,
                    Category::Precondition,
                    Vec::new(),
                    CheckCount::NotChecked,
                    CheckCount::NotChecked,
                );
            }
        };
        run_write_stress(&ops, key, cycles, fault, stress_plan(phase, cycles))
    } else {
        run_verify_stress(&ops, key, cycles, stress_plan(phase, cycles))
    }
}

fn direct_search(key: &str) -> Result<usize, &'static str> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|_| "provider_connect")?;
    let collection = service.get_default_collection().map_err(|_| "provider_default")?;
    collection.ensure_unlocked().map_err(|_| "provider_unlock")?;
    let items = collection.search_items(attributes(key)).map_err(|_| "provider_search")?;
    Ok(items.len())
}

fn direct_lock() -> Result<(), &'static str> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|_| "provider_connect")?;
    let collection = service.get_default_collection().map_err(|_| "provider_default")?;
    collection.ensure_unlocked().map_err(|_| "provider_unlock")?;
    collection.lock().map_err(|_| "provider_lock")?;
    match collection.is_locked() {
        Ok(true) => Ok(()),
        _ => Err("provider_locked_check"),
    }
}

fn direct_delete_default() -> Result<(), &'static str> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|_| "provider_connect")?;
    let collection = service.get_default_collection().map_err(|_| "provider_default")?;
    collection.ensure_unlocked().map_err(|_| "provider_unlock")?;
    collection.delete().map_err(|_| "provider_delete_default")
}

fn value_is(result: &io::Result<Option<String>>, expected: Option<&str>) -> bool {
    matches_expected(result, expected)
}

fn error_kind_is(result: &io::Result<Option<String>>, kind: io::ErrorKind) -> bool {
    matches!(result, Err(error) if error.kind() == kind)
}

fn error_kind_is_unit(result: &io::Result<()>, kind: io::ErrorKind) -> bool {
    matches!(result, Err(error) if error.kind() == kind)
}

fn run_standard_phase(store: &SecretServiceStore, phase: &str, key: &str) -> Outcome {
    let static_phase = match phase {
        "write" => "write",
        "replace" => "replace",
        "delete" => "delete",
        "locked" => "locked",
        "after-lock" => "after-lock",
        "read-after-lock" => "read-after-lock",
        "repeat" => "repeat",
        "no-default" => "no-default",
        "missing-default" => "missing-default",
        "unavailable" => "unavailable",
        _ => "unknown",
    };
    let key_b = format!("{key}-other");
    let mut counts = Counts::default();
    let duplicates = CheckCount::NotChecked;
    let mut restart_mismatch = CheckCount::NotChecked;

    let result: Result<(), &'static str> = match phase {
        "write" => {
            counts.plan(OpKind::Create, 1);
            counts.plan(OpKind::Read, 1);
            counts.plan(OpKind::Delete, 1);
            (|| {
                direct_search(key)?;
                counted(&mut counts, OpKind::Delete, || store.delete(key)).map_err(|_| "delete")?;
                let absent = counted(&mut counts, OpKind::Read, || store.get(key));
                if !value_is(&absent, None) {
                    return Err("get_absent");
                }
                counted(&mut counts, OpKind::Create, || store.set(key, VALUE_A_INITIAL))
                    .map_err(|_| "create")?;
                Ok(())
            })()
        }
        "replace" => {
            counts.plan(OpKind::Read, 2);
            counts.plan(OpKind::Replace, 1);
            counts.plan(OpKind::Create, 1);
            (|| {
                let first = counted(&mut counts, OpKind::Read, || store.get(key));
                if !value_is(&first, Some(VALUE_A_INITIAL)) {
                    restart_mismatch = CheckCount::Count(1);
                    return Err("read_a");
                }
                let second = counted(&mut counts, OpKind::Read, || store.get(&key_b));
                if !value_is(&second, None) {
                    return Err("read_b_absent");
                }
                counted(&mut counts, OpKind::Replace, || store.set(key, VALUE_A_REPLACED))
                    .map_err(|_| "replace_a")?;
                counted(&mut counts, OpKind::Create, || store.set(&key_b, VALUE_B_REPLACED))
                    .map_err(|_| "create_b")?;
                restart_mismatch = CheckCount::Count(0);
                Ok(())
            })()
        }
        "delete" => {
            counts.plan(OpKind::Read, 3);
            counts.plan(OpKind::Delete, 3);
            (|| {
                let first = counted(&mut counts, OpKind::Read, || store.get(key));
                if !value_is(&first, Some(VALUE_A_REPLACED)) {
                    return Err("read_a");
                }
                counted(&mut counts, OpKind::Delete, || store.delete(key)).map_err(|_| "delete_a")?;
                let absent = counted(&mut counts, OpKind::Read, || store.get(key));
                if !value_is(&absent, None) {
                    return Err("get_a_absent");
                }
                counted(&mut counts, OpKind::Delete, || store.delete(key)).map_err(|_| "delete_a_again")?;
                let other = counted(&mut counts, OpKind::Read, || store.get(&key_b));
                if !value_is(&other, Some(VALUE_B_REPLACED)) {
                    restart_mismatch = CheckCount::Count(1);
                    return Err("read_b");
                }
                counted(&mut counts, OpKind::Delete, || store.delete(&key_b)).map_err(|_| "delete_b")?;
                restart_mismatch = CheckCount::Count(0);
                Ok(())
            })()
        }
        "locked" => {
            counts.plan(OpKind::Create, 1);
            counts.plan(OpKind::Read, 1);
            counts.plan(OpKind::Replace, 1);
            counts.plan(OpKind::Delete, 1);
            (|| {
                counted(&mut counts, OpKind::Create, || store.set(key, VALUE_KEEP_LOCKED))
                    .map_err(|_| "create_keep")?;
                direct_lock()?;
                let get = counted(&mut counts, OpKind::Read, || store.get(key));
                if !error_kind_is(&get, io::ErrorKind::PermissionDenied) {
                    return Err("locked_get");
                }
                if get.as_ref().is_ok_and(|value| {
                    value.as_deref().is_some_and(|secret| secret.contains(VALUE_KEEP_LOCKED))
                }) {
                    return Err("locked_get_leak");
                }
                let set = counted(&mut counts, OpKind::Replace, || store.set(key, "lost"));
                if !error_kind_is_unit(&set, io::ErrorKind::PermissionDenied) {
                    return Err("locked_set");
                }
                let delete = counted(&mut counts, OpKind::Delete, || store.delete(key));
                if !error_kind_is_unit(&delete, io::ErrorKind::PermissionDenied) {
                    return Err("locked_delete");
                }
                Ok(())
            })()
        }
        "after-lock" => {
            counts.plan(OpKind::Read, 1);
            counts.plan(OpKind::Delete, 1);
            (|| {
                let value = counted(&mut counts, OpKind::Read, || store.get(key));
                if !value_is(&value, Some(VALUE_KEEP_LOCKED)) {
                    return Err("read_keep");
                }
                counted(&mut counts, OpKind::Delete, || store.delete(key)).map_err(|_| "delete_keep")?;
                Ok(())
            })()
        }
        "read-after-lock" => {
            counts.plan(OpKind::Read, 1);
            (|| {
                let value = counted(&mut counts, OpKind::Read, || store.get(key));
                if !value_is(&value, Some(VALUE_KEEP_LOCKED)) {
                    return Err("read_keep");
                }
                Ok(())
            })()
        }
        "repeat" => (|| {
            for _ in 1..=500 {
                let service = SecretService::connect(EncryptionType::Dh).map_err(|_| "repeat_connect")?;
                let collection = service.get_default_collection().map_err(|_| "repeat_default")?;
                collection.ensure_unlocked().map_err(|_| "repeat_unlock")?;
            }
            Ok(())
        })(),
        "no-default" | "missing-default" => {
            counts.plan(OpKind::Create, 1);
            counts.plan(OpKind::Read, 1);
            counts.plan(OpKind::Delete, 1);
            (|| {
                if phase == "no-default" {
                    direct_delete_default()?;
                }
                let get = counted(&mut counts, OpKind::Read, || store.get(key));
                if !error_kind_is(&get, io::ErrorKind::NotFound) {
                    return Err("no_default_get");
                }
                let set = counted(&mut counts, OpKind::Create, || store.set(key, "not-stored"));
                if !error_kind_is_unit(&set, io::ErrorKind::NotFound) {
                    return Err("no_default_set");
                }
                let delete = counted(&mut counts, OpKind::Delete, || store.delete(key));
                if !error_kind_is_unit(&delete, io::ErrorKind::NotFound) {
                    return Err("no_default_delete");
                }
                Ok(())
            })()
        }
        "unavailable" => {
            counts.plan(OpKind::Create, 1);
            counts.plan(OpKind::Read, 1);
            counts.plan(OpKind::Delete, 1);
            (|| {
                let get = counted(&mut counts, OpKind::Read, || store.get(key));
                if get.is_ok() {
                    return Err("unavailable_get");
                }
                let set = counted(&mut counts, OpKind::Create, || store.set(key, "not-stored"));
                if set.is_ok() {
                    return Err("unavailable_set");
                }
                let delete = counted(&mut counts, OpKind::Delete, || store.delete(key));
                if delete.is_ok() {
                    return Err("unavailable_delete");
                }
                Ok(())
            })()
        }
        _ => Err("unknown_phase"),
    };

    match result {
        Ok(()) => Outcome {
            summary: Summary {
                phase: static_phase,
                status_ok: true,
                category: Category::Ok,
                failure_step: "none",
                counts,
                duplicates,
                restart_mismatch,
            },
            checks: Vec::new(),
        },
        Err(step) => failed_outcome(
            static_phase,
            counts,
            step,
            Category::Error,
            Vec::new(),
            duplicates,
            restart_mismatch,
        ),
    }
}

#[test]
#[ignore = "requires an isolated Secret Service; run scripts/test-secret-service-linux.sh"]
fn secret_service_integration() {
    let key = std::env::var("BRATSK_SECRET_TEST_KEY").expect("isolated test key required");
    let phase = std::env::var("BRATSK_SECRET_TEST_PHASE").expect("test phase required");
    let store = SecretServiceStore;
    if !store.persistent() {
        let outcome = failed_outcome(
            "unknown",
            Counts::default(),
            "persistent",
            Category::Precondition,
            Vec::new(),
            CheckCount::NotChecked,
            CheckCount::NotChecked,
        );
        for line in outcome.render_lines() {
            println!("{line}");
        }
        panic!("wallet test phase failed");
    }
    let outcome = match phase.as_str() {
        "write-stress" | "verify-stress" => run_stress_phase(&phase, &key),
        _ => run_standard_phase(&store, &phase, &key),
    };
    for line in outcome.render_lines() {
        println!("{line}");
    }
    if !outcome.summary.status_ok {
        panic!("wallet test phase failed");
    }
}

#[cfg(test)]
struct FakeOps {
    values: RefCell<HashMap<String, String>>,
    calls: RefCell<Vec<(&'static str, String)>>,
    unavailable: Cell<bool>,
    fail_set: RefCell<Option<(String, bool, usize)>>,
    fail_get: Cell<bool>,
    fail_search: Cell<bool>,
    search_override: Cell<Option<usize>>,
    delete_also_removes_a: Cell<bool>,
    swap_b_to_a: Cell<bool>,
}

#[cfg(test)]
impl FakeOps {
    fn new() -> Self {
        Self {
            values: RefCell::new(HashMap::new()),
            calls: RefCell::new(Vec::new()),
            unavailable: Cell::new(false),
            fail_set: RefCell::new(None),
            fail_get: Cell::new(false),
            fail_search: Cell::new(false),
            search_override: Cell::new(None),
            delete_also_removes_a: Cell::new(false),
            swap_b_to_a: Cell::new(false),
        }
    }

    fn with_values(values: &[(&str, &str)]) -> Self {
        let ops = Self::new();
        for (key, value) in values {
            ops.values.borrow_mut().insert((*key).to_string(), (*value).to_string());
        }
        ops
    }

    fn value(&self, key: &str) -> Option<String> {
        self.values.borrow().get(key).cloned()
    }

    fn calls(&self, operation: &str) -> usize {
        self.calls.borrow().iter().filter(|(name, _)| *name == operation).count()
    }
}

#[cfg(test)]
impl WalletOps for FakeOps {
    fn get(&self, key: &str) -> io::Result<Option<String>> {
        self.calls.borrow_mut().push(("get", key.to_string()));
        if self.unavailable.get() || self.fail_get.get() {
            return Err(io::Error::other("fake get failure"));
        }
        if self.swap_b_to_a.get() && key.ends_with("-other") {
            let base = key.strip_suffix("-other").unwrap_or(key);
            return Ok(self.values.borrow().get(base).cloned());
        }
        Ok(self.values.borrow().get(key).cloned())
    }

    fn set(&self, key: &str, secret: &str) -> io::Result<()> {
        self.calls.borrow_mut().push(("set", key.to_string()));
        if self.unavailable.get() {
            return Err(io::Error::other("fake set failure"));
        }
        let pending = self.fail_set.borrow().clone();
        if let Some((failed_key, apply_first, skip)) = pending {
            if failed_key == key {
                if skip > 0 {
                    *self.fail_set.borrow_mut() = Some((failed_key, apply_first, skip - 1));
                } else {
                    *self.fail_set.borrow_mut() = None;
                    if apply_first {
                        self.values.borrow_mut().insert(key.to_string(), secret.to_string());
                    }
                    return Err(io::Error::other("fake set failure"));
                }
            }
        }
        self.values.borrow_mut().insert(key.to_string(), secret.to_string());
        Ok(())
    }

    fn delete(&self, key: &str) -> io::Result<()> {
        self.calls.borrow_mut().push(("delete", key.to_string()));
        if self.unavailable.get() {
            return Err(io::Error::other("fake delete failure"));
        }
        self.values.borrow_mut().remove(key);
        if self.delete_also_removes_a.get() && key.ends_with("-other") {
            let base = key.strip_suffix("-other").unwrap_or(key);
            self.values.borrow_mut().remove(base);
        }
        Ok(())
    }

    fn search_count(&self, key: &str) -> io::Result<usize> {
        self.calls.borrow_mut().push(("search", key.to_string()));
        if self.unavailable.get() || self.fail_search.get() {
            return Err(io::Error::other("fake search failure"));
        }
        if let Some(count) = self.search_override.get() {
            return Ok(count);
        }
        Ok(usize::from(self.values.borrow().contains_key(key)))
    }

    fn invalidate_inspection(&self) {
        self.unavailable.set(true);
    }
}

#[cfg(test)]
fn test_key() -> &'static str {
    "Bratsk/тест-синтетика"
}

#[cfg(test)]
fn test_counts(phase: &str) -> Counts {
    stress_plan(phase, 2)
}

#[test]
#[cfg(test)]
fn write_stress_normal_reports_counts_and_leaves_records() {
    let ops = FakeOps::new();
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 2, Fault::None, test_counts("write-stress"));
    assert!(outcome.summary.status_ok);
    assert_eq!(outcome.summary.category, Category::Ok);
    assert_eq!(outcome.summary.counts.create.planned, 3);
    assert_eq!(outcome.summary.counts.create.executed, 3);
    assert_eq!(outcome.summary.counts.replace.executed, 2);
    assert_eq!(outcome.summary.counts.delete.executed, 1);
    assert_eq!(outcome.summary.counts.read.executed, 8);
    assert_eq!(outcome.summary.counts.search.executed, 4);
    assert_eq!(outcome.summary.counts.create.skipped(), 0);
    assert_eq!(outcome.summary.duplicates, CheckCount::Count(0));
    assert_eq!(ops.value(key).as_deref(), Some(stress_value_a(2).as_str()));
    assert_eq!(ops.value(&format!("{key}-other")).as_deref(), Some(stress_value_b(2).as_str()));
}

#[test]
#[cfg(test)]
fn write_stress_failure_before_write_keeps_previous_and_does_not_retry() {
    let ops = FakeOps::new();
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 2, Fault::BeforeWrite, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "simulated_before_write");
    assert_eq!(outcome.summary.category, Category::Error);
    let checks: HashMap<_, _> = outcome.checks.iter().map(|check| (check.profile, check.value)).collect();
    assert_eq!(checks.get("A"), Some(&ValueState::Previous));
    assert_eq!(checks.get("B"), Some(&ValueState::Absent));
    assert_eq!(outcome.summary.counts.replace.executed, 0);
    assert_eq!(outcome.summary.counts.delete.executed, 0);
    assert_eq!(outcome.summary.counts.replace.skipped(), 2);
    assert_eq!(ops.calls("set"), 1);
    assert_eq!(ops.calls("delete"), 0);
    assert_eq!(ops.value(key).as_deref(), Some(stress_value_a(0).as_str()));
    assert_eq!(ops.value(&format!("{key}-other")), None);
}

#[test]
#[cfg(test)]
fn write_stress_failure_after_save_reports_expected_and_does_not_retry() {
    let ops = FakeOps::new();
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 2, Fault::AfterWrite, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "simulated_after_write");
    assert_eq!(outcome.summary.category, Category::Error);
    let checks: HashMap<_, _> = outcome.checks.iter().map(|check| (check.profile, check.value)).collect();
    assert_eq!(checks.get("A"), Some(&ValueState::Expected));
    assert_eq!(checks.get("B"), Some(&ValueState::Expected));
    assert_eq!(outcome.summary.counts.replace.executed, 1);
    assert_eq!(outcome.summary.counts.replace.succeeded, 1);
    assert_eq!(outcome.summary.counts.delete.executed, 0);
    assert_eq!(ops.calls("set"), 3);
    assert_eq!(ops.calls("delete"), 0);
    assert_eq!(ops.value(key).as_deref(), Some(stress_value_a(1).as_str()));
    assert_eq!(ops.value(&format!("{key}-other")).as_deref(), Some(stress_value_b(1).as_str()));
}

#[test]
#[cfg(test)]
fn write_stress_unavailable_inspection_reports_unknown() {
    let ops = FakeOps::new();
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 2, Fault::InspectionUnavailable, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "simulated_before_write");
    assert_eq!(outcome.summary.category, Category::Error);
    for check in &outcome.checks {
        assert_eq!(check.matches, None);
        assert_eq!(check.value, ValueState::Unknown);
    }
    assert_eq!(outcome.summary.duplicates, CheckCount::Unknown);
    assert_eq!(ops.calls("set"), 1);
    assert_eq!(ops.calls("delete"), 0);
}

#[test]
#[cfg(test)]
fn write_stress_real_set_error_classifies_previous_without_retry() {
    let ops = FakeOps::new();
    let key = test_key();
    *ops.fail_set.borrow_mut() = Some((key.to_string(), false, 1));
    let outcome = run_write_stress(&ops, key, 2, Fault::None, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "replace_a");
    assert_eq!(outcome.summary.category, Category::Error);
    assert_eq!(outcome.summary.counts.replace.executed, 1);
    assert_eq!(outcome.summary.counts.replace.failed, 1);
    assert_eq!(outcome.summary.counts.replace.succeeded, 0);
    assert_eq!(ops.calls("set"), 2);
    assert_eq!(ops.calls("delete"), 0);
    let checks: HashMap<_, _> = outcome.checks.iter().map(|check| (check.profile, check.value)).collect();
    assert_eq!(checks.get("A"), Some(&ValueState::Previous));
    assert_eq!(checks.get("B"), Some(&ValueState::Absent));
}

#[test]
#[cfg(test)]
fn write_stress_detects_data_loss_and_stops_without_delete() {
    let ops = FakeOps::new();
    ops.delete_also_removes_a.set(true);
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 2, Fault::None, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "verify_a_preserved");
    assert_eq!(outcome.summary.category, Category::DataLoss);
    let checks: HashMap<_, _> = outcome.checks.iter().map(|check| (check.profile, check.value)).collect();
    assert_eq!(checks.get("A"), Some(&ValueState::Absent));
    assert_eq!(outcome.summary.counts.delete.executed, 1);
    assert_eq!(ops.calls("delete"), 1);
    assert_eq!(ops.value(&format!("{key}-other")), None);
}

#[test]
#[cfg(test)]
fn write_stress_detects_profile_isolation_swap() {
    let ops = FakeOps::new();
    ops.swap_b_to_a.set(true);
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 2, Fault::None, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "read_b");
    assert_eq!(outcome.summary.category, Category::Isolation);
    assert_eq!(outcome.summary.counts.delete.executed, 0);
    assert_eq!(ops.calls("delete"), 0);
}

#[test]
#[cfg(test)]
fn write_stress_detects_duplicate_attribute_matches() {
    let ops = FakeOps::new();
    ops.search_override.set(Some(2));
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 1, Fault::None, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "search_a");
    assert_eq!(outcome.summary.category, Category::Isolation);
    assert_eq!(outcome.summary.duplicates, CheckCount::Count(2));
    assert_eq!(outcome.summary.counts.delete.executed, 0);
    assert_eq!(ops.calls("delete"), 0);
}

#[test]
#[cfg(test)]
fn verify_stress_reports_restart_mismatch_and_preserves_records() {
    let key = test_key();
    let key_b = format!("{key}-other");
    let stale_a = stress_value_a(1);
    let expected_b = stress_value_b(2);
    let ops = FakeOps::with_values(&[(key, &stale_a), (&key_b, &expected_b)]);
    let outcome = run_verify_stress(&ops, key, 2, test_counts("verify-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "verify_a");
    assert_eq!(outcome.summary.category, Category::DataLoss);
    assert_eq!(outcome.summary.restart_mismatch, CheckCount::Count(1));
    assert_eq!(outcome.summary.counts.delete.executed, 0);
    assert_eq!(ops.calls("delete"), 0);
    assert_eq!(ops.value(key).as_deref(), Some(stale_a.as_str()));
    assert_eq!(ops.value(&key_b).as_deref(), Some(expected_b.as_str()));
}

#[test]
#[cfg(test)]
fn verify_stress_cleans_records_after_success() {
    let key = test_key();
    let key_b = format!("{key}-other");
    let expected_a = stress_value_a(2);
    let expected_b = stress_value_b(2);
    let ops = FakeOps::with_values(&[(key, &expected_a), (&key_b, &expected_b)]);
    let outcome = run_verify_stress(&ops, key, 2, test_counts("verify-stress"));
    assert!(outcome.summary.status_ok);
    assert_eq!(outcome.summary.category, Category::Ok);
    assert_eq!(outcome.summary.duplicates, CheckCount::Count(0));
    assert_eq!(outcome.summary.restart_mismatch, CheckCount::Count(0));
    assert_eq!(outcome.summary.counts.delete.executed, 2);
    assert_eq!(outcome.summary.counts.read.executed, 4);
    assert_eq!(outcome.summary.counts.search.executed, 2);
    assert_eq!(ops.value(key), None);
    assert_eq!(ops.value(&key_b), None);
}

#[test]
#[cfg(test)]
fn write_stress_create_b_failure_keeps_new_a_and_absent_b() {
    let ops = FakeOps::new();
    let key = test_key();
    *ops.fail_set.borrow_mut() = Some((format!("{key}-other"), false, 0));
    let outcome = run_write_stress(&ops, key, 1, Fault::None, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "create_b");
    assert_eq!(outcome.summary.category, Category::Error);
    let checks: HashMap<_, _> = outcome.checks.iter().map(|check| (check.profile, check.value)).collect();
    assert_eq!(checks.get("A"), Some(&ValueState::Expected));
    assert_eq!(checks.get("B"), Some(&ValueState::Absent));
    assert_eq!(outcome.summary.counts.replace.succeeded, 1);
    assert_eq!(outcome.summary.counts.create.failed, 1);
    assert_eq!(ops.calls("delete"), 0);
}

#[test]
#[cfg(test)]
fn write_stress_create_failure_is_not_misclassified_as_data_loss() {
    let ops = FakeOps::new();
    let key = test_key();
    *ops.fail_set.borrow_mut() = Some((key.to_string(), false, 0));
    let outcome = run_write_stress(&ops, key, 1, Fault::None, test_counts("write-stress"));
    assert!(!outcome.summary.status_ok);
    assert_eq!(outcome.summary.failure_step, "create_a");
    assert_eq!(outcome.summary.category, Category::Error);
    let checks: HashMap<_, _> = outcome.checks.iter().map(|check| (check.profile, check.value)).collect();
    assert_eq!(checks.get("A"), Some(&ValueState::Absent));
    assert_eq!(checks.get("B"), Some(&ValueState::Absent));
}

#[test]
#[cfg(test)]
fn rendered_report_contains_only_allowed_fields() {
    let ops = FakeOps::new();
    let key = test_key();
    let outcome = run_write_stress(&ops, key, 2, Fault::BeforeWrite, test_counts("write-stress"));
    let report = outcome.render_lines().join("\n");
    assert!(report.contains("BRATSK_WALLET_CHECK phase=write-stress profile=A"));
    assert!(report.contains("value=previous"));
    assert!(report.contains("BRATSK_WALLET_SUMMARY phase=write-stress status=failed"));
    assert!(report.contains("planned_create=3 executed_create=1"));
    assert!(report.contains("skipped_replace=2"));
    assert!(!report.contains(key));
    assert!(!report.contains("bratsk-stress-"));
    assert!(!report.contains(VALUE_A_INITIAL));
    assert!(!report.contains("пароль"));
    assert!(!report.contains("Bratsk/"));
}
