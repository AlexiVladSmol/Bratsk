//! Общие помощники автономных Linux-тестов завершения подпроцессов.
//!
//! Тесты используют только синтетические скрипты в отдельном каталоге PATH,
//! временный XDG-каталог и изолированную группу процессов.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;

/// Согласованный срок возврата потоков и потомков к исходному числу после операции.
pub const CLEANUP_WITHIN: Duration = Duration::from_secs(5);
/// Верхняя граница всей операции с таймаутом, включая очистку внутри неё.
pub const OPERATION_LIMIT: Duration = Duration::from_secs(15);
/// Ограничение времени worker-процесса для одного сценария.
pub const WORKER_LIMIT: Duration = Duration::from_secs(25);
/// Ограничение времени worker-процесса для серии таймаутов.
pub const SERIES_WORKER_LIMIT: Duration = Duration::from_secs(35);

pub fn write_script(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

const HARNESS_THREAD_PREFIX: &str = "bratsk-";

pub fn thread_count() -> usize {
    fs::read_dir("/proc/self/task").expect("Linux /proc/self/task").count()
}

/// Число потоков, созданных тестовой обвязкой или проверяемым кодом.
///
/// libtest называет потоки тестов их функциями и в многопоточном режиме
/// может создать поток следующего теста уже после снятия базового замера.
/// Поэтому в тестовом процессе с несколькими тестами общий счётчик потоков
/// непригоден для проверки уборки; свои потоки имеют префикс `bratsk-`.
pub fn harness_thread_count() -> usize {
    fs::read_dir("/proc/self/task")
        .expect("Linux /proc/self/task")
        .flatten()
        .filter(|entry| {
            fs::read_to_string(entry.path().join("comm"))
                .is_ok_and(|comm| comm.starts_with(HARNESS_THREAD_PREFIX))
        })
        .count()
}

fn thread_names() -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir("/proc/self/task")
        .expect("Linux /proc/self/task")
        .flatten()
        .map(|entry| {
            fs::read_to_string(entry.path().join("comm"))
                .unwrap_or_else(|_| "<нет comm>".to_owned())
                .trim()
                .to_owned()
        })
        .collect();
    names.sort();
    names
}

#[derive(Clone, Copy)]
struct ProcStat {
    state: char,
    ppid: u32,
    pgrp: u32,
    session: u32,
    starttime: u64,
}

fn proc_stat(pid: u32) -> Option<ProcStat> {
    let text = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = text.rsplit_once(')')?.1;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let state = fields.first()?.chars().next()?;
    let ppid = fields.get(1)?.parse().ok()?;
    let pgrp = fields.get(2)?.parse().ok()?;
    let session = fields.get(3)?.parse().ok()?;
    // После comm: state(3), ppid(4), pgrp(5), session(6), ..., starttime(22).
    let starttime = fields.get(19)?.parse().ok()?;
    Some(ProcStat { state, ppid, pgrp, session, starttime })
}

pub fn process_alive(pid: u32) -> bool {
    proc_stat(pid).is_some_and(|stat| stat.state != 'Z' && stat.state != 'X')
}

pub fn session_of(pid: u32) -> Option<u32> {
    proc_stat(pid).map(|stat| stat.session)
}

/// Возвращает живые (не зомби) PID указанной сессии.
pub fn session_pids(sid: u32) -> Vec<u32> {
    let mut pids = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if let Some(stat) = proc_stat(pid) {
            if stat.session == sid && stat.state != 'Z' && stat.state != 'X' {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids
}

pub fn direct_children() -> Vec<u32> {
    let me = std::process::id();
    let mut children = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return children;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        let Some(stat) = proc_stat(pid) else {
            continue;
        };
        // Зомби — тоже невозвращённый дочерний процесс: родитель не выполнил wait.
        if stat.ppid == me && stat.state != 'X' {
            children.push(pid);
        }
    }
    children
}

/// Возвращает всех потомков процесса `root` (без самого `root`).
pub fn descendant_pids(root: u32) -> Vec<u32> {
    let mut parents: HashMap<u32, u32> = HashMap::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if let Some(stat) = proc_stat(pid) {
            parents.insert(pid, stat.ppid);
        }
    }
    let mut result = Vec::new();
    let mut frontier = vec![root];
    while let Some(parent) = frontier.pop() {
        for (&pid, &ppid) in &parents {
            if ppid == parent && pid != root && !result.contains(&pid) {
                result.push(pid);
                frontier.push(pid);
            }
        }
    }
    result
}

pub fn recorded_pids(pidfile: &str) -> Vec<u32> {
    fs::read_to_string(pidfile)
        .unwrap_or_default()
        .split_whitespace()
        .filter_map(|value| value.parse().ok())
        .collect()
}

fn wait_clean_with(
    threads_before: usize,
    pidfile: Option<&str>,
    context: &str,
    threads_now: fn() -> usize,
) -> Result<(), String> {
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let threads = threads_now();
        let children = direct_children();
        let alive: Vec<u32> = pidfile
            .map(recorded_pids)
            .unwrap_or_default()
            .into_iter()
            .filter(|pid| process_alive(*pid))
            .collect();
        if threads <= threads_before && children.is_empty() && alive.is_empty() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{context}: за {CLEANUP_WITHIN:?} ресурсы не освободились: потоков {threads} (было {threads_before}), дочерние {children:?}, живые потомки {alive:?}, потоки {:?}",
                thread_names()
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Ждёт возврата общего числа потоков и отсутствия дочерних/записанных
/// потомков в пределах [`CLEANUP_WITHIN`]. Используется в процессе, где
/// запущен ровно один тест (например, worker-процессе).
pub fn wait_clean(threads_before: usize, pidfile: Option<&str>, context: &str) -> Result<(), String> {
    wait_clean_with(threads_before, pidfile, context, thread_count)
}

/// Как [`wait_clean`], но учитывает только потоки тестовой обвязки и
/// проверяемого кода — для многопоточного прогона libtest, который может
/// добавлять потоки других тестов во время замера.
pub fn wait_harness_clean(threads_before: usize, pidfile: Option<&str>, context: &str) -> Result<(), String> {
    wait_clean_with(threads_before, pidfile, context, harness_thread_count)
}

fn ancestor_pids() -> HashSet<u32> {
    let mut ancestors = HashSet::new();
    let mut pid = std::process::id();
    loop {
        if !ancestors.insert(pid) {
            break;
        }
        let Some(stat) = proc_stat(pid) else {
            break;
        };
        if stat.ppid <= 1 || stat.ppid == pid {
            break;
        }
        pid = stat.ppid;
    }
    ancestors
}

fn own_pgrp() -> Option<u32> {
    proc_stat(std::process::id()).map(|stat| stat.pgrp)
}

fn effective_uid_of(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

/// Проверяет, что PID положительный, живой, принадлежит тому же пользователю
/// и не относится к текущему процессу, его предкам или его группе процессов.
fn verified_target(
    pid: u32,
    ancestors: &HashSet<u32>,
    own_group: Option<u32>,
    own_uid: Option<u32>,
) -> Option<ProcStat> {
    if pid <= 1 || ancestors.contains(&pid) {
        return None;
    }
    let stat = proc_stat(pid)?;
    if stat.state == 'Z' || stat.state == 'X' {
        return None;
    }
    if Some(stat.pgrp) == own_group {
        return None;
    }
    let uid = effective_uid_of(pid)?;
    if Some(uid) != own_uid {
        return None;
    }
    Some(stat)
}

/// Завершает проверенные собственные положительные PID одним вызовом
/// встроенного `kill` в `/bin/sh` с разделителем `--`.
pub fn kill_pids(pids: &[u32]) -> Result<(), String> {
    let ancestors = ancestor_pids();
    let own_group = own_pgrp();
    let own_uid = effective_uid_of(std::process::id());
    let mut verified = Vec::new();
    for &pid in pids {
        if verified_target(pid, &ancestors, own_group, own_uid).is_some() && !verified.contains(&pid) {
            verified.push(pid);
        }
    }
    let mut errors = Vec::new();
    for pid in verified {
        let pid_text = pid.to_string();
        let result = Command::new("/bin/sh")
            .args(["-c", "kill -s KILL -- \"$1\" >/dev/null 2>&1", "sh", &pid_text])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match result {
            Ok(status) if status.success() => {}
            Ok(status) => {
                if process_alive(pid) {
                    errors.push(format!(
                        "kill_pids: /bin/sh завершился с кодом {:?} для PID {pid}",
                        status.code()
                    ));
                }
            }
            Err(error) => errors.push(format!("kill_pids: запуск /bin/sh для PID {pid}: {error}")),
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

type Snapshot = HashMap<u32, u64>;

fn snapshot_recorded(path: &str, snapshot: &mut Snapshot) {
    let ancestors = ancestor_pids();
    let own_group = own_pgrp();
    let own_uid = effective_uid_of(std::process::id());
    for pid in recorded_pids(path) {
        if snapshot.contains_key(&pid) {
            continue;
        }
        if let Some(stat) = verified_target(pid, &ancestors, own_group, own_uid) {
            snapshot.insert(pid, stat.starttime);
        }
    }
}

fn kill_recorded(path: &str, snapshot: &Snapshot) -> Result<(), String> {
    let ancestors = ancestor_pids();
    let own_group = own_pgrp();
    let own_uid = effective_uid_of(std::process::id());
    let mut targets: Vec<(u32, u64)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for pid in recorded_pids(path) {
        if targets.iter().any(|(seen, _)| *seen == pid) {
            continue;
        }
        let Some(stat) = verified_target(pid, &ancestors, own_group, own_uid) else {
            continue;
        };
        if let Some(expected) = snapshot.get(&pid) {
            if *expected != stat.starttime {
                errors.push(format!("PID {pid} переиспользован после записи, сигнал не отправлен"));
                continue;
            }
        }
        targets.push((pid, stat.starttime));
    }
    if targets.is_empty() {
        return if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) };
    }
    let pids: Vec<u32> = targets.iter().map(|(pid, _)| *pid).collect();
    if let Err(error) = kill_pids(&pids) {
        errors.push(error);
    }
    let deadline = Instant::now() + CLEANUP_WITHIN;
    loop {
        let alive: Vec<u32> = targets
            .iter()
            .filter(|(pid, start)| {
                proc_stat(*pid)
                    .is_some_and(|stat| stat.state != 'Z' && stat.state != 'X' && stat.starttime == *start)
            })
            .map(|(pid, _)| *pid)
            .collect();
        if alive.is_empty() {
            break;
        }
        if Instant::now() >= deadline {
            errors.push(format!("записанные потомки не завершились за {CLEANUP_WITHIN:?}: {alive:?}"));
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
    }
}

/// Завершает только собственную группу процессов по её PGID.
///
/// Используется встроенный `kill` POSIX-оболочки с явным `--`, чтобы не
/// зависеть от внешнего `kill`: в procps 3.3.17 (Ubuntu 22.04) команда
/// `kill -9 -<pgid>` ошибочно разбирается как `kill(0, SIGKILL)` и завершает
/// группу вызывающего процесса, включая оболочку или runner CI.
pub fn kill_group(pid: u32) -> Result<(), String> {
    if pid <= 1 {
        return Ok(());
    }
    if pid == std::process::id() || own_pgrp() == Some(pid) {
        return Err(format!("kill_group({pid}): отказ сигналить собственной группе"));
    }
    let negative = format!("-{pid}");
    let status = Command::new("/bin/sh")
        .args(["-c", "kill -s KILL -- \"$1\" >/dev/null 2>&1", "sh", &negative])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| format!("kill_group({pid}): запуск /bin/sh: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("kill_group({pid}): /bin/sh завершился с кодом {:?}", status.code()))
    }
}

type StreamResult = io::Result<Vec<u8>>;

struct StreamReader {
    rx: Receiver<StreamResult>,
    handle: Option<JoinHandle<()>>,
    partial: Arc<Mutex<Vec<u8>>>,
}

struct OutputReaders {
    stdout: StreamReader,
    stderr: StreamReader,
}

struct CollectedOutput {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    errors: Vec<String>,
}

fn partial_snapshot(partial: &Arc<Mutex<Vec<u8>>>) -> Vec<u8> {
    partial.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone()
}

fn spawn_reader<R: Read + Send + 'static>(mut pipe: R, name: &str) -> io::Result<StreamReader> {
    let (tx, rx) = mpsc::channel();
    let partial = Arc::new(Mutex::new(Vec::new()));
    let thread_partial = Arc::clone(&partial);
    let handle = thread::Builder::new().name(name.to_owned()).spawn(move || {
        let mut chunk = [0u8; 8192];
        let result = loop {
            match pipe.read(&mut chunk) {
                Ok(0) => {
                    break Ok(thread_partial.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).clone());
                }
                Ok(read) => thread_partial
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => break Err(error),
            }
        };
        let _ = tx.send(result);
    })?;
    Ok(StreamReader { rx, handle: Some(handle), partial })
}

fn collect_one(reader: &mut StreamReader, deadline: Instant, label: &str) -> (Vec<u8>, Option<String>) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    match reader.rx.recv_timeout(remaining) {
        Ok(Ok(data)) => {
            let join_error = reader
                .handle
                .take()
                .and_then(|handle| handle.join().err())
                .map(|_| format!("{label}: поток чтения завершился паникой"));
            (data, join_error)
        }
        Ok(Err(error)) => {
            if let Some(handle) = reader.handle.take() {
                let _ = handle.join();
            }
            (partial_snapshot(&reader.partial), Some(format!("{label}: ошибка чтения: {error}")))
        }
        Err(RecvTimeoutError::Timeout) => {
            (partial_snapshot(&reader.partial), Some(format!("{label}: вывод не закрыт за отведённое время")))
        }
        Err(RecvTimeoutError::Disconnected) => {
            let panicked = reader.handle.take().is_some_and(|handle| handle.join().is_err());
            let message = if panicked {
                format!("{label}: поток чтения завершился паникой")
            } else {
                format!("{label}: поток чтения завершился без данных")
            };
            (partial_snapshot(&reader.partial), Some(message))
        }
    }
}

impl OutputReaders {
    fn collect(&mut self, deadline: Instant) -> CollectedOutput {
        let (stdout, stdout_error) = collect_one(&mut self.stdout, deadline, "stdout");
        let (stderr, stderr_error) = collect_one(&mut self.stderr, deadline, "stderr");
        let mut errors = Vec::new();
        if let Some(error) = stdout_error {
            errors.push(error);
        }
        if let Some(error) = stderr_error {
            errors.push(error);
        }
        CollectedOutput { stdout, stderr, errors }
    }
}

fn append_output_diagnostics(text: &mut String, output: &CollectedOutput) {
    text.push_str("\n--- stdout ---\n");
    text.push_str(&String::from_utf8_lossy(&output.stdout));
    text.push_str("\n--- stderr ---\n");
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    for error in &output.errors {
        text.push_str("\n--- вывод ---\n");
        text.push_str(error);
    }
}

fn append_cleanup_diagnostics(text: &mut String, cleanup: &[String]) {
    if !cleanup.is_empty() {
        text.push_str("\n--- очистка ---");
        for error in cleanup {
            text.push('\n');
            text.push_str(error);
        }
    }
}

fn terminate_worker(pid: u32, child: &mut Child, pidfile: Option<&str>, snapshot: &Snapshot) -> Vec<String> {
    let mut errors = Vec::new();
    // Группа адресуется до wait(): PID/PGID лидера ещё не может быть переиспользован.
    if let Err(error) = kill_group(pid) {
        errors.push(error);
    }
    if let Err(error) = child.kill() {
        errors.push(format!("child.kill: {error}"));
    }
    if let Err(error) = child.wait() {
        errors.push(format!("child.wait: {error}"));
    }
    if let Some(path) = pidfile {
        if let Err(error) = kill_recorded(path, snapshot) {
            errors.push(error);
        }
    }
    errors
}

/// Запускает тест-worker отдельным процессом в собственной группе процессов,
/// чтобы зависание в проверяемом коде не остановило весь прогон.
pub fn run_worker(worker: &str, envs: &[(&str, &str)], limit: Duration) -> Result<(), String> {
    let pidfile = envs.iter().find(|(key, _)| *key == "BRATSK_FAKE_PIDFILE").map(|(_, value)| *value);
    let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    cmd.args(["--ignored", "--exact", worker, "--nocapture"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let mut child = cmd.spawn().map_err(|e| format!("{worker}: запуск не удался: {e}"))?;
    let pid = child.id();
    let snapshot = Snapshot::new();
    let stdout_pipe = match child.stdout.take() {
        Some(pipe) => pipe,
        None => {
            let cleanup = terminate_worker(pid, &mut child, pidfile, &snapshot);
            let mut message = format!("{worker}: stdout не захвачен");
            append_cleanup_diagnostics(&mut message, &cleanup);
            return Err(message);
        }
    };
    let stderr_pipe = match child.stderr.take() {
        Some(pipe) => pipe,
        None => {
            let cleanup = terminate_worker(pid, &mut child, pidfile, &snapshot);
            let mut message = format!("{worker}: stderr не захвачен");
            append_cleanup_diagnostics(&mut message, &cleanup);
            return Err(message);
        }
    };
    let stdout_reader = match spawn_reader(stdout_pipe, "bratsk-worker-stdout") {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = terminate_worker(pid, &mut child, pidfile, &snapshot);
            let mut message = format!("{worker}: не удалось запустить чтение stdout: {error}");
            append_cleanup_diagnostics(&mut message, &cleanup);
            return Err(message);
        }
    };
    let stderr_reader = match spawn_reader(stderr_pipe, "bratsk-worker-stderr") {
        Ok(reader) => reader,
        Err(error) => {
            let cleanup = terminate_worker(pid, &mut child, pidfile, &snapshot);
            let mut message = format!("{worker}: не удалось запустить чтение stderr: {error}");
            append_cleanup_diagnostics(&mut message, &cleanup);
            return Err(message);
        }
    };
    let mut readers = OutputReaders { stdout: stdout_reader, stderr: stderr_reader };
    let mut recorded_snapshot = Snapshot::new();
    let deadline = Instant::now() + limit;
    let status = loop {
        if let Some(path) = pidfile {
            snapshot_recorded(path, &mut recorded_snapshot);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let cleanup = terminate_worker(pid, &mut child, pidfile, &recorded_snapshot);
                let output = readers.collect(Instant::now() + CLEANUP_WITHIN);
                let mut message = format!("{worker}: worker не завершился за {limit:?} (зависание)");
                append_output_diagnostics(&mut message, &output);
                append_cleanup_diagnostics(&mut message, &cleanup);
                return Err(message);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(error) => {
                let cleanup = terminate_worker(pid, &mut child, pidfile, &recorded_snapshot);
                let output = readers.collect(Instant::now() + CLEANUP_WITHIN);
                let mut message = format!("{worker}: ошибка ожидания: {error}");
                append_output_diagnostics(&mut message, &output);
                append_cleanup_diagnostics(&mut message, &cleanup);
                return Err(message);
            }
        }
    };
    if status.success() {
        // Успешный worker сам проверил отсутствие потомков; после wait()
        // повторно сигналить по освобождённому PID/PGID нельзя.
        let output = readers.collect(Instant::now() + CLEANUP_WITHIN);
        if output.errors.is_empty() {
            return Ok(());
        }
        let mut cleanup = Vec::new();
        if let Some(path) = pidfile {
            if let Err(error) = kill_recorded(path, &recorded_snapshot) {
                cleanup.push(error);
            }
        }
        let mut message = format!("{worker}: worker завершился успешно, но вывод не закрыт");
        append_output_diagnostics(&mut message, &output);
        append_cleanup_diagnostics(&mut message, &cleanup);
        return Err(message);
    }
    // До блокирующего чтения вывода завершаем записанных потомков, которые
    // могли унаследовать stdout/stderr и удерживать каналы открытыми.
    let mut cleanup = Vec::new();
    if let Some(path) = pidfile {
        if let Err(error) = kill_recorded(path, &recorded_snapshot) {
            cleanup.push(error);
        }
    }
    let output = readers.collect(Instant::now() + CLEANUP_WITHIN);
    let mut message = format!("{worker}: код {:?}", status.code());
    append_output_diagnostics(&mut message, &output);
    append_cleanup_diagnostics(&mut message, &cleanup);
    Err(message)
}
