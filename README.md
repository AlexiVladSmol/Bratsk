# Bratsk

Клиент прокси-серверов (Squid, Dante, 3proxy, …) для Windows (затем Linux),
который отправляет TCP-трафик приложений через выбранный прокси.
Название — в честь Братской ГЭС: плотина управляет потоком, а её шлюзы
пропускают, задерживают или направляют воду, как Bratsk поступает с трафиком.

![Окно Bratsk](docs/screenshot.png)

## Состояние

| Этап | Содержание | Статус |
|---|---|---|
| 1 | Ядро: HTTP CONNECT / SOCKS5 (+TLS), локальный прокси, CLI | ✅ |
| 2 | Защита от петли трафика, откат сетевых настроек при сбое | ✅ |
| 3 | GUI (egui), режим «Системный прокси», пароли в диспетчере учётных данных | ✅ |

| 4 | Режим «Полный перехват» (Wintun), передача SNI/Host | ⏳ |
| 5 | UDP и DNS | |
| 6 | Правила для приложений, несколько профилей, failover, kill switch | |
| 7 | Дистрибутив Windows (MSI, служба, подпись) | |
| 8 | Linux: X11/Wayland, GNOME Keyring/KWallet, системный прокси GNOME/KDE; GUI и виртуальные экраны с разным масштабом проверены, физический GPU — далее | ⏳ |

## Связь с Angara

Bratsk — клиент прокси-серверов Angara: локальный прокси Bratsk принимает трафик
приложений и передаёт его через выбранный сервер Angara (HTTP CONNECT/SOCKS5).
Вход по самоподписанному сертификату (TOFU) планируется в задаче H2 по
[контракту M13](https://github.com/AlexiVladSmol/Angara2/blob/main/docs/tasks/M13_TUI2_TOFU.md).

## Структура

```
crates/
  bratsk-core/   ядро: профили, upstream-коннекторы, локальный прокси
  bratsk-platform/ ОС-зависимое: защищённые сокеты, маршруты, системный прокси,
                  журнал изменений с откатом (Windows; логика ОС-независима)
  bratsk-app/    движок приложения: старт/стоп, статус, настройки, пароли, журнал
  bratsk-gui/    окно программы (egui) — bratsk.exe
  bratsk-cli/    консольный клиент для проверки и отладки
docs/            настройка прокси-серверов, устройство защиты от петли
scripts/         сквозные тесты на настоящих Squid/Dante/stunnel
```

## Linux

Экспериментальная сборка GUI и CLI для Linux x86_64: [скачивание и запуск](docs/linux.md).
Начиная с v0.2.0 пароли GUI на Linux сохраняются через Secret Service
(проверены GNOME Keyring и KWallet 5/6); в v0.1.0 этой возможности нет.
Архивы публикуются в [GitHub Releases](https://github.com/AlexiVladSmol/Bratsk/releases).
Если готового архива нет, клиент собирается из исходников — см. раздел [«Сборка»](#сборка).
Основные сценарии GUI проверены в GNOME/KDE под X11 и нативным Wayland:
[результаты и воспроизведение](docs/gui-validation-linux.md).
Дробный масштаб KDE Wayland и два виртуальных экрана также проверены;
новая сборка требует glibc 2.35. Аппаратная проверка ALT Linux / RTX 5070 Ti
остаётся открытой: [методика и результаты](docs/display-validation-linux.md).

## Сборка

```
cargo build --release

# Проверка Windows target из Linux:
rustup target add x86_64-pc-windows-gnu
sudo apt-get update && sudo apt-get install -y gcc-mingw-w64-x86-64
cargo check --workspace --all-targets --locked --target x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-pc-windows-gnu
```

Нужен Rust 1.95 или новее (MSRV). CI проверяет MSRV на Rust 1.95.0,
а Windows target дополнительно проверяется из Linux с `gcc-mingw-w64-x86-64`;
нативная проверка Windows сохраняется в отдельном задании.

## Использование (окно)

Запустите `bratsk.exe`:

1. **Добавить** профиль: тип (HTTP / SOCKS5), IP-адрес, порт, логин, пароль,
   при возможности — TLS. **Проверить** — открыть тестовый туннель.
2. Выбрать активный профиль и режим:
   * **Системный прокси** — Bratsk включает прокси Windows на время работы
     и восстанавливает прежние настройки при остановке (права администратора не нужны);
   * **Только локальный прокси** — приложения настраиваются вручную на `127.0.0.1:18080`
     (HTTP или SOCKS5);
   * **Полный перехват** — этап 4.
3. **Старт** / **Стоп**. В журнале внизу — все соединения и ошибки
   (фильтр, поиск, сохранение в файл).

Настройки: `%APPDATA%\Bratsk\settings.toml`. Пароли в файл не пишутся —
они хранятся в диспетчере учётных данных Windows (записи `Bratsk/<профиль>`).
Если Bratsk был завершён аварийно, при следующем запуске системный прокси
будет восстановлен автоматически. При выходе из системы и выключении Windows
окно Bratsk не блокирует завершение: запрос разрешается сразу, а при
подтверждении выполняется ограниченный по времени откат системного прокси
(подробности: [docs/loop-protection.md](docs/loop-protection.md)).

## Использование (консоль)

```
cp bratsk.example.toml bratsk.toml     # заполнить адреса и пароли
bratsk-cli check -c bratsk.toml -t ya.ru:443   # проверить все профили
bratsk-cli run   -c bratsk.toml                # локальный прокси 127.0.0.1:18080
bratsk-cli run   -c bratsk.toml --system-proxy # + системный прокси Windows (откат при выходе)
bratsk-cli recover                             # откатить изменения после аварии
bratsk-cli route 8.8.8.8 10.0.0.5              # через какой интерфейс пойдёт Bratsk
```

Устройство защиты от петли и отката: [docs/loop-protection.md](docs/loop-protection.md).

После запуска укажите в приложении прокси `127.0.0.1:18080` — подходит и
HTTP-прокси, и SOCKS5. Подробности уровня логирования: `RUST_LOG=debug`.

Настройка серверов (в т.ч. почему Squid по умолчанию режет не-443 порты):
[docs/proxy-servers.md](docs/proxy-servers.md).

## Тесты

```
cargo test                     # модульные и интеграционные (эмуляторы прокси, TLS, журнал)

# e2e с готовым бинарником, без сборки под root:
cargo build --locked -p bratsk-cli
sudo env "BRATSK_BIN=$PWD/target/debug/bratsk-cli" scripts/e2e-linux.sh

# или одной командой: скрипт соберёт от текущего пользователя через SUDO_USER
sudo scripts/e2e-linux.sh
```

Сквозной тест использует настоящие Squid, Dante и stunnel (Ubuntu/Debian).

CI (GitHub Actions) на каждый push: тесты и clippy на Linux, проверка MSRV
на Rust 1.95.0 и cross-check Windows target `x86_64-pc-windows-gnu` из Linux;
тесты и clippy на **Windows** (в т.ч. реальные маршруты и системный прокси),
сквозной тест со Squid/Dante, сборка `bratsk.exe` и `bratsk-cli.exe` —
скачиваются из артефактов запуска (Actions → последний запуск → Artifacts →
`bratsk-windows-x64`).
