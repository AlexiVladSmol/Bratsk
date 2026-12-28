//! Завершение сеанса Windows для окна GUI.
//!
//! Это единственный изолированный модуль #12 с новым `unsafe`: он ставит
//! подкласс окна через `SetWindowLongPtrW`, чтобы перехватить
//! `WM_QUERYENDSESSION` и `WM_ENDSESSION`, и снимает его при разрушении окна
//! или объекта-хранителя. Все остальные сообщения передаются прежней оконной
//! процедуре.
//!
//! * `WM_QUERYENDSESSION` сразу возвращает TRUE: приложение не блокирует
//!   выключение, не ставит вето и не начинает необратимую остановку.
//! * `WM_ENDSESSION` с `wParam = FALSE` (отмена) ничего не делает.
//! * `WM_ENDSESSION` с `wParam = TRUE` (подтверждение) вызывает обработчик
//!   приложения: он выполняет ограниченную общим бюджетом остановку и откат.
//!   Повторные события одного выхода не продлевают бюджет и не запускают
//!   второй откат (это обеспечивает обработчик приложения).
//!
//! Паника никогда не пересекает границу оконной процедуры Windows.

use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CallWindowProcW, DefWindowProcW, GetWindowLongPtrW, IsWindow, SetWindowLongPtrW, GWLP_WNDPROC,
    WM_ENDSESSION, WM_NCDESTROY, WM_QUERYENDSESSION, WNDPROC,
};

type Callback = Arc<dyn Fn() + Send + Sync + 'static>;

struct InstalledHook {
    hwnd: usize,
    previous: WNDPROC,
    callback: Callback,
}

static HOOK: Mutex<Option<InstalledHook>> = Mutex::new(None);
/// Защита от повторного входа в обработчик подтверждения: вложенный
/// `WM_ENDSESSION` не запускает второй проход, пока идёт первый.
static CALLBACK_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Хранитель подкласса окна для `WM_QUERYENDSESSION`/`WM_ENDSESSION`.
///
/// Пока объект жив, окно получает сообщения завершения сеанса. При
/// `WM_NCDESTROY` или разрушении хранителя подкласс снимается, а callback
/// освобождается; повторное снятие безопасно.
pub struct SessionShutdownHook {
    hwnd: usize,
}

impl SessionShutdownHook {
    /// Ставит обработчик на окно, полученное через `raw-window-handle 0.6`.
    pub fn install<W>(window: &W, callback: impl Fn() + Send + Sync + 'static) -> io::Result<Self>
    where
        W: HasWindowHandle + ?Sized,
    {
        let raw = window
            .window_handle()
            .map_err(|e| io::Error::new(io::ErrorKind::Unsupported, format!("нет дескриптора окна: {e}")))?
            .as_raw();
        let RawWindowHandle::Win32(handle) = raw else {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "окно не является Win32-окном"));
        };
        Self::install_hwnd(handle.hwnd.get() as HWND, Arc::new(callback))
    }

    fn install_hwnd(hwnd: HWND, callback: Callback) -> io::Result<Self> {
        let mut state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
        if state.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "обработчик завершения сеанса уже установлен",
            ));
        }

        // SAFETY: hwnd получен из действующего окна вызывающего потока;
        // wndproc имеет совместимую сигнатуру WNDPROC и живёт всё время
        // программы. Прежняя процедура сохраняется для передачи сообщений.
        let previous_raw = unsafe { SetWindowLongPtrW(hwnd, GWLP_WNDPROC, wndproc_addr()) };
        if previous_raw == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: ненулевой адрес прежней оконной процедуры Windows имеет
        // тип WNDPROC; размеры указателя и isize совпадают.
        let previous = unsafe { std::mem::transmute::<isize, WNDPROC>(previous_raw) };
        let hwnd = hwnd as usize;
        *state = Some(InstalledHook { hwnd, previous, callback });
        Ok(Self { hwnd })
    }
}

impl Drop for SessionShutdownHook {
    fn drop(&mut self) {
        let installed = {
            let mut state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
            match state.as_ref() {
                Some(hook) if hook.hwnd == self.hwnd => state.take(),
                _ => None,
            }
        };
        let Some(hook) = installed else { return };
        let hwnd = self.hwnd as HWND;
        // SAFETY: проверяем, что окно ещё существует и его процедура всё ещё
        // наша, прежде чем вернуть сохранённую прежнюю процедуру. Если окно
        // разрушено, WM_NCDESTROY уже снял состояние и этот путь не нужен.
        unsafe {
            if IsWindow(hwnd) != 0 && GetWindowLongPtrW(hwnd, GWLP_WNDPROC) == wndproc_addr() {
                if let Some(previous) = hook.previous {
                    SetWindowLongPtrW(hwnd, GWLP_WNDPROC, previous as *const () as isize);
                }
            }
        }
        // callback освобождается вне блокировки и после снятия подкласса.
        drop(hook);
    }
}

fn wndproc_addr() -> isize {
    wndproc as *const () as isize
}

fn call_previous(previous: WNDPROC, hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match previous {
        // SAFETY: previous — сохранённая оконная процедура этого же окна,
        // аргументы переданы без изменений из нашей процедуры.
        Some(previous) => unsafe { CallWindowProcW(Some(previous), hwnd, msg, wparam, lparam) },
        // SAFETY: запасной путь для сообщений без сохранённой процедуры.
        None => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn previous_proc(hwnd: HWND) -> WNDPROC {
    let state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    match state.as_ref() {
        Some(hook) if hook.hwnd == hwnd as usize => hook.previous,
        _ => None,
    }
}

fn hook_and_callback(hwnd: HWND) -> (WNDPROC, Option<Callback>) {
    let state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    match state.as_ref() {
        Some(hook) if hook.hwnd == hwnd as usize => (hook.previous, Some(hook.callback.clone())),
        _ => (None, None),
    }
}

fn detach_for_destroy(hwnd: HWND) -> WNDPROC {
    let installed = {
        let mut state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
        match state.as_ref() {
            Some(hook) if hook.hwnd == hwnd as usize => state.take(),
            _ => None,
        }
    };
    match installed {
        Some(hook) => {
            let previous = hook.previous;
            drop(hook);
            previous
        }
        None => None,
    }
}

fn invoke_callback(callback: Callback) {
    if CALLBACK_ACTIVE.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    struct ResetActive;
    impl Drop for ResetActive {
        fn drop(&mut self) {
            CALLBACK_ACTIVE.store(false, Ordering::Release);
        }
    }
    let _reset = ResetActive;
    // Паника callback не должна пересекать границу оконной процедуры.
    if catch_unwind(AssertUnwindSafe(|| callback())).is_err() {
        tracing::error!("обработчик завершения сеанса окна завершился паникой");
    }
}

fn handle_message(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_QUERYENDSESSION {
        // Быстро разрешаем завершение, не запуская остановку и не ставя вето.
        return 1;
    }
    if msg == WM_ENDSESSION {
        if wparam == 0 {
            // Завершение отменено: ничего не останавливаем и не меняем.
            return call_previous(previous_proc(hwnd), hwnd, msg, wparam, lparam);
        }
        let (previous, callback) = hook_and_callback(hwnd);
        if let Some(callback) = callback {
            invoke_callback(callback);
        }
        return call_previous(previous, hwnd, msg, wparam, lparam);
    }
    if msg == WM_NCDESTROY {
        let previous = detach_for_destroy(hwnd);
        return call_previous(previous, hwnd, msg, wparam, lparam);
    }
    call_previous(previous_proc(hwnd), hwnd, msg, wparam, lparam)
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match catch_unwind(AssertUnwindSafe(|| handle_message(hwnd, msg, wparam, lparam))) {
        Ok(result) => result,
        Err(_) => {
            // Даже сообщение в журнал не должно выпустить панику через FFI.
            let _ = catch_unwind(|| tracing::error!("паника в оконной процедуре Bratsk"));
            if msg == WM_QUERYENDSESSION {
                1
            } else {
                0
            }
        }
    }
}
