//! Кольцевой буфер событий для окна лога + слой `tracing`, который его наполняет.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};

use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::Context;
use tracing_subscriber::Layer;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine {
    /// Сквозной номер — окно запрашивает только новые строки.
    pub seq: u64,
    pub time: String,
    pub level: Level,
    pub message: String,
}

impl LogLine {
    pub fn level_label(&self) -> &'static str {
        match self.level {
            Level::ERROR => "ОШИБКА",
            Level::WARN => "ВНИМ.",
            Level::INFO => "ИНФО",
            Level::DEBUG => "ОТЛАДКА",
            Level::TRACE => "ТРАССА",
        }
    }
}

impl std::fmt::Display for LogLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {:<7} {}", self.time, self.level_label(), self.message)
    }
}

struct Inner {
    lines: VecDeque<LogLine>,
    next_seq: u64,
}

#[derive(Clone)]
pub struct LogBuffer {
    inner: Arc<Mutex<Inner>>,
    capacity: usize,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner { lines: VecDeque::with_capacity(capacity), next_seq: 1 })),
            capacity,
        }
    }

    pub fn push(&self, level: Level, message: String) {
        let time = chrono::Local::now().format("%H:%M:%S").to_string();
        let mut g = self.inner.lock().unwrap();
        let seq = g.next_seq;
        g.next_seq += 1;
        if g.lines.len() == self.capacity {
            g.lines.pop_front();
        }
        g.lines.push_back(LogLine { seq, time, level, message });
    }

    /// Строки с номером больше `after_seq`.
    pub fn since(&self, after_seq: u64) -> Vec<LogLine> {
        let g = self.inner.lock().unwrap();
        g.lines.iter().filter(|l| l.seq > after_seq).cloned().collect()
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().lines.clear();
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn layer(&self) -> LogLayer {
        LogLayer(self.clone())
    }
}

/// Слой `tracing`: каждое событие — строка в [`LogBuffer`].
pub struct LogLayer(LogBuffer);

struct MessageVisitor(String);

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        // Служебные поля моста log→tracing (log.target, log.file, …) не показываем.
        if field.name().starts_with("log.") {
            return;
        }
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        // Служебные поля моста log→tracing (log.target, log.file, …) не показываем.
        if field.name().starts_with("log.") {
            return;
        }
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }
}

impl<S: Subscriber> Layer<S> for LogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut v = MessageVisitor(String::new());
        event.record(&mut v);
        self.0.push(*event.metadata().level(), v.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    #[test]
    fn ring_and_since() {
        let b = LogBuffer::new(3);
        for i in 0..5 {
            b.push(Level::INFO, format!("m{i}"));
        }
        let all = b.since(0);
        assert_eq!(all.iter().map(|l| l.message.as_str()).collect::<Vec<_>>(), ["m2", "m3", "m4"]);
        assert_eq!(b.since(4).len(), 1);
        b.clear();
        assert!(b.is_empty());
        b.push(Level::WARN, "x".into());
        assert_eq!(b.since(0)[0].seq, 6, "номера не сбрасываются при очистке");
    }

    #[test]
    fn layer_captures_events() {
        let b = LogBuffer::new(10);
        let sub = tracing_subscriber::registry().with(b.layer());
        tracing::subscriber::with_default(sub, || {
            tracing::warn!(peer = "1.2.3.4", "прокси {} недоступен", "squid");
        });
        let l = &b.since(0)[0];
        assert_eq!(l.level, Level::WARN);
        assert_eq!(l.message, "прокси squid недоступен peer=1.2.3.4");
        assert!(l.to_string().contains("ВНИМ."));
    }
}
