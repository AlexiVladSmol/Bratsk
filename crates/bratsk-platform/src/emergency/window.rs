//! Завершение сеанса Windows для окна GUI.
//!
//! Это единственный изолированный модуль #12 с новым `unsafe`: он ставит
//! подкласс окна через `SetWindowSubclass`, чтобы перехватить
//! `WM_QUERYENDSESSION` и `WM_ENDSESSION`, и снимает его при разрушении окна
//! или объекта-хранителя через `RemoveWindowSubclass`. Все остальные сообщения
//! передаются дальше по цепочке подклассов через `DefSubclassProc` (в итоге —
//! прежней оконной процедуре `winit`). Блокировка состояния не удерживается
//! во время вызовов Win32 и пользовательского обработчика.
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
use std::marker::PhantomData;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IsWindow, WM_ENDSESSION, WM_NCDESTROY, WM_QUERYENDSESSION,
};

type Callback = Arc<dyn Fn() + Send + Sync + 'static>;

/// Идентификатор нашего подкласса окна в цепочке comctl32.
const SUBCLASS_ID: usize = 1;

struct InstalledHook {
    hwnd: usize,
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
///
/// # Контракт потока-владельца Win32
///
/// Объект создаётся (`install`) и разрушается (`Drop`) строго в потоке-владельце
/// окна `hwnd` — том же потоке, где создано окно (UI-потоке `eframe`/`winit`):
/// `SetWindowSubclass` и `RemoveWindowSubclass` из comctl32 требуют вызова из
/// потока-владельца окна. Хранитель нельзя создавать в одном потоке и
/// разрушать в другом до уничтожения окна; вызывающий код обязан удерживать
/// его до возврата цикла событий в UI-потоке. При `WM_NCDESTROY` подкласс
/// снимается в самом UI-потоке, поэтому последующий `Drop` уже не обращается к
/// `RemoveWindowSubclass`.
///
/// Тип намеренно `!Send` и `!Sync`: безопасный Rust не позволит перенести или
/// разделить хранитель между потоками, поэтому `install` и `Drop` (включая
/// `RemoveWindowSubclass`) гарантированно выполняются в одном потоке.
pub struct SessionShutdownHook {
    hwnd: usize,
    /// `*const ()` не реализует `Send`/`Sync`; поле-маркер закрывает
    /// перемещение и совместное использование хранителя вне UI-потока.
    _owner_thread_only: PhantomData<*const ()>,
}

impl SessionShutdownHook {
    /// Ставит обработчик на окно, полученное через `raw-window-handle 0.6`.
    ///
    /// Должен вызываться в потоке-владельце окна (см. контракт потока-владельца
    /// у [`SessionShutdownHook`]).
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
        {
            let mut state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
            if state.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "обработчик завершения сеанса уже установлен",
                ));
            }
            // Публикуем состояние до установки подкласса: сообщения,
            // пришедшие сразу после `SetWindowSubclass`, уже найдут callback,
            // а замок не удерживается через вызов Win32.
            *state = Some(InstalledHook { hwnd: hwnd as usize, callback });
        }

        // SAFETY: hwnd получен из действующего окна вызывающего потока;
        // subclass_proc имеет сигнатуру SUBCLASSPROC и живёт всё время
        // программы. comctl32 хранит подкласс в цепочке окна и сам передаёт
        // сообщения следующей процедуре через DefSubclassProc.
        let installed = unsafe { SetWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID, 0) };
        if installed == 0 {
            let error = io::Error::last_os_error();
            let error = if error.raw_os_error() == Some(0) {
                io::Error::other("SetWindowSubclass не установил обработчик окна")
            } else {
                error
            };
            let mut state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(state.as_ref(), Some(hook) if hook.hwnd == hwnd as usize) {
                *state = None;
            }
            return Err(error);
        }
        Ok(Self { hwnd: hwnd as usize, _owner_thread_only: PhantomData })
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
        // SAFETY: RemoveWindowSubclass снимает именно наш подкласс из цепочки,
        // не затрагивая установленные поверх чужие подклассы. Если окно уже
        // разрушено, WM_NCDESTROY уже снял состояние и этот путь не нужен.
        unsafe {
            if IsWindow(hwnd) != 0 {
                RemoveWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID);
            }
        }
        // callback освобождается вне блокировки и после снятия подкласса.
        drop(hook);
    }
}

fn current_callback(hwnd: HWND) -> Option<Callback> {
    let state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
    match state.as_ref() {
        Some(hook) if hook.hwnd == hwnd as usize => Some(hook.callback.clone()),
        _ => None,
    }
}

fn detach_for_destroy(hwnd: HWND) {
    let installed = {
        let mut state = HOOK.lock().unwrap_or_else(|e| e.into_inner());
        match state.as_ref() {
            Some(hook) if hook.hwnd == hwnd as usize => state.take(),
            _ => None,
        }
    };
    // SAFETY: WM_NCDESTROY пришло через наш подкласс; снимаем его до передачи
    // сообщения дальше. Повторное снятие безопасно.
    unsafe {
        RemoveWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID);
    }
    // callback освобождается вне блокировки.
    drop(installed);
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
        if wparam != 0 {
            // wParam = FALSE (отмена) ничего не останавливает и не меняет.
            if let Some(callback) = current_callback(hwnd) {
                invoke_callback(callback);
            }
        }
        // SAFETY: подкласс установлен на этом окне; DefSubclassProc передаёт
        // сообщение дальше по цепочке к прежней процедуре окна.
        return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
    }
    if msg == WM_NCDESTROY {
        detach_for_destroy(hwnd);
        // SAFETY: подкласс снят; DefSubclassProc завершает штатную обработку
        // WM_NCDESTROY в оставшейся цепочке подклассов и процедуре окна.
        return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
    }
    // SAFETY: сообщение получено нашим подклассом этого окна; передаём его
    // дальше без изменений.
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

unsafe extern "system" fn subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uid_subclass: usize,
    _dw_ref_data: usize,
) -> LRESULT {
    if uid_subclass != SUBCLASS_ID {
        // SAFETY: чужой подкласс не наш; пропускаем сообщение дальше.
        return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
    }
    match catch_unwind(AssertUnwindSafe(|| handle_message(hwnd, msg, wparam, lparam))) {
        Ok(result) => result,
        Err(_) => {
            // Даже сообщение в журнал не должно выпустить панику через FFI.
            let _ = catch_unwind(|| tracing::error!("паника в подкласс-процедуре окна Bratsk"));
            if msg == WM_QUERYENDSESSION {
                1
            } else {
                // SAFETY: подкласс всё ещё в цепочке; не обрываем обработку
                // сообщения из-за паники нашей части.
                unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // Если `SessionShutdownHook` начнёт реализовывать `Send` или `Sync`,
    // вывод типа маркера `_` станет неоднозначным и сборка тестов упадёт.
    // Признаки проверяются отдельно, тип указан полным путём без импорта.
    const _: fn() = || {
        trait AmbiguousIfSend<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfSend<()> for T {}
        impl<T: ?Sized + ::core::marker::Send> AmbiguousIfSend<u8> for T {}
        let _ = <crate::emergency::window::SessionShutdownHook as AmbiguousIfSend<_>>::check;
    };

    const _: fn() = || {
        trait AmbiguousIfSync<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfSync<()> for T {}
        impl<T: ?Sized + ::core::marker::Sync> AmbiguousIfSync<u8> for T {}
        let _ = <crate::emergency::window::SessionShutdownHook as AmbiguousIfSync<_>>::check;
    };
}
