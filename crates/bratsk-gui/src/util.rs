use std::time::Duration;

/// 1536 → «1,5 КБ».
pub fn bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} Б")
    } else {
        format!("{v:.1} {}", UNITS[i]).replace('.', ",")
    }
}

/// 3725 с → «1:02:05».
pub fn uptime(d: Duration) -> String {
    let s = d.as_secs();
    format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// 1536 байт/с → «1,5 КБ/с».
pub fn rate(bytes_per_second: u64) -> String {
    format!("{}/с", bytes(bytes_per_second))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        assert_eq!(bytes(512), "512 Б");
        assert_eq!(bytes(1536), "1,5 КБ");
        assert_eq!(bytes(5 * 1024 * 1024), "5,0 МБ");
        assert_eq!(uptime(Duration::from_secs(3725)), "1:02:05");
    }
}
