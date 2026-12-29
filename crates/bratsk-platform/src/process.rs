//! Ограниченный по времени и объёму вывод системных утилит.
//!
//! Вывод читается параллельно с ожиданием процесса, иначе запись больше ёмкости
//! канала блокирует утилиту до таймаута. Утилита запускается в отдельной группе
//! процессов, чтобы при ошибке, таймауте или превышении лимита завершить и её
//! потомков, удерживающих канал открытым.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::io::{self, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);
const CLEANUP: Duration = Duration::from_millis(500);
const LIMIT: usize = 1024 * 1024;

pub(crate) struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
}

enum ReadOutcome {
    Data(Vec<u8>),
    TooLarge,
    Error(io::Error),
}

fn read_limited(mut pipe: impl Read) -> ReadOutcome {
    let mut data = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        match pipe.read(&mut buffer) {
            Ok(0) => return ReadOutcome::Data(data),
            Ok(n) => {
                if data.len() + n > LIMIT {
                    return ReadOutcome::TooLarge;
                }
                data.extend_from_slice(&buffer[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return ReadOutcome::Error(e),
        }
    }
}

#[cfg(unix)]
fn start_kill_group(pid: u32) -> Option<Child> {
    // Штатный kill без unsafe-вызовов и новых зависимостей: отрицательный pid
    // адресует только группу потомка, созданную через process_group(0).
    Command::new("/bin/sh")
        .args(["-c", "kill -s KILL -- \"-$1\" >/dev/null 2>&1", "sh", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

#[cfg(not(unix))]
fn start_kill_group(_pid: u32) -> Option<Child> {
    None
}

fn terminate(child: &mut Child, pid: u32, rx: &mpsc::Receiver<ReadOutcome>) {
    let until = Instant::now() + CLEANUP;
    let _ = child.kill();
    let mut helper = start_kill_group(pid);
    let mut child_done = false;
    loop {
        if !child_done {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => child_done = true,
                Ok(None) => {}
            }
        }
        let helper_done = match helper.as_mut() {
            Some(helper) => matches!(helper.try_wait(), Ok(Some(_)) | Err(_)),
            None => false,
        };
        if helper_done {
            helper = None;
        }
        if child_done && helper.is_none() {
            break;
        }
        if Instant::now() >= until {
            if let Some(mut helper) = helper.take() {
                let _ = helper.kill();
                let _ = helper.wait();
            }
            if !child_done {
                let _ = child.kill();
                let _ = child.wait();
            }
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    // Поток чтения владеет каналом; после завершения группы он получает EOF.
    let _ = rx.recv_timeout(until.saturating_duration_since(Instant::now()));
}

pub(crate) fn run(
    program: &str,
    command: &mut Command,
    spawn_error: impl FnOnce() -> io::Error,
    too_large: &str,
) -> io::Result<Output> {
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|_| spawn_error())?;
    let pid = child.id();
    let mut pipe = child.stdout.take().ok_or_else(|| io::Error::other("Канал вывода не создан"))?;
    let (tx, rx) = mpsc::channel();
    if thread::Builder::new()
        .name("bratsk-cmd".into())
        .spawn(move || {
            let _ = tx.send(read_limited(&mut pipe));
        })
        .is_err()
    {
        terminate(&mut child, pid, &rx);
        return Err(io::Error::other(format!("{program}: не удалось запустить поток чтения")));
    }
    let deadline = Instant::now() + TIMEOUT;
    let mut status = None;
    let mut read = None;
    loop {
        if read.is_none() {
            match rx.try_recv() {
                Ok(outcome) => read = Some(outcome),
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    terminate(&mut child, pid, &rx);
                    return Err(io::Error::other(format!("{program}: поток чтения завершился без ответа")));
                }
            }
        }
        if matches!(read.as_ref(), Some(ReadOutcome::TooLarge)) {
            terminate(&mut child, pid, &rx);
            return Err(io::Error::new(io::ErrorKind::InvalidInput, too_large));
        }
        if matches!(read.as_ref(), Some(ReadOutcome::Error(_))) {
            let Some(ReadOutcome::Error(e)) = read.take() else { unreachable!() };
            terminate(&mut child, pid, &rx);
            return Err(e);
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(s)) => status = Some(s),
                Ok(None) => {}
                Err(e) => {
                    terminate(&mut child, pid, &rx);
                    return Err(e);
                }
            }
        }
        if status.is_some() && read.is_some() {
            break;
        }
        if Instant::now() >= deadline {
            terminate(&mut child, pid, &rx);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{program}: превышено время ожидания"),
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
    let Some(ReadOutcome::Data(stdout)) = read else { unreachable!() };
    Ok(Output { status: status.expect("статус получен"), stdout })
}
