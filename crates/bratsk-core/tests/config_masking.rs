//! PR #91, замечание Helium №1: маскировка значений в сообщениях TOML не
//! должна преждевременно закрывать кавычку на экранированной `\"` и оставлять
//! хвост значения в тексте ошибки. Конфигурация синтетическая, секрет —
//! тестовая строка.

use bratsk_core::Config;

fn config_with_port_literal(literal: &str) -> String {
    format!(
        "[listen]\n\
         profile = \"p\"\n\
         \n\
         [[profiles]]\n\
         name = \"p\"\n\
         kind = \"http\"\n\
         host = \"127.0.0.1\"\n\
         port = {literal}\n"
    )
}

fn parse_error(literal: &str) -> String {
    let source = config_with_port_literal(literal);
    Config::from_toml(&source).expect_err("некорректный порт должен отклоняться").to_string()
}

#[test]
fn escaped_quote_in_value_does_not_expose_tail_of_secret() {
    // TOML-значение: abc"secret-tail; в сообщении serde/toml оно появится как
    // Debug-строка "abc\"secret-tail".
    let err = parse_error(r#""abc\"secret-tail""#);
    assert!(err.contains("TOML"), "ошибка разбора TOML потеряна: {err}");
    assert!(!err.contains("secret-tail"), "хвост значения после \\\" раскрыт в ошибке: {err}");
    assert!(!err.contains("abc"), "значение в кавычках раскрыто в ошибке: {err}");
    assert!(err.contains("\"***\""), "значение в кавычках не замаскировано целиком: {err}");
    assert!(err.contains("expected u16"), "остаток диагностики после значения скрыт: {err}");
}

#[test]
fn escaped_backslash_and_quote_do_not_misalign_quote_mask() {
    // TOML-значение: abc\"secret-tail. Debug-строка содержит `\\\"`;
    // чётность обратных косых черт не должна преждевременно закрыть кавычку.
    let err = parse_error(r#""abc\\\"secret-tail""#);
    assert!(err.contains("TOML"), "ошибка разбора TOML потеряна: {err}");
    assert!(!err.contains("secret-tail"), "хвост значения после \\\\\\\" раскрыт в ошибке: {err}");
    assert!(!err.contains("abc"), "значение в кавычках раскрыто в ошибке: {err}");
    assert!(err.contains("\"***\""), "значение в кавычках не замаскировано целиком: {err}");
    assert!(err.contains("expected u16"), "остаток диагностики после значения скрыт: {err}");
}

#[test]
fn multiple_escaped_quotes_stay_inside_one_masked_value() {
    // В значении две экранированные кавычки и два синтетических хвоста:
    // ни один из них не должен попасть в текст ошибки.
    let err = parse_error(r#""one\"secret-one\"secret-two""#);
    assert!(err.contains("TOML"), "ошибка разбора TOML потеряна: {err}");
    assert!(!err.contains("secret-one"), "первый хвост раскрыт в ошибке: {err}");
    assert!(!err.contains("secret-two"), "второй хвост раскрыт в ошибке: {err}");
    assert!(err.contains("\"***\""), "значение в кавычках не замаскировано целиком: {err}");
    assert!(err.contains("expected u16"), "остаток диагностики после значения скрыт: {err}");
}
