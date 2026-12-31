//! bratsk-cli — консольная обёртка над ядром для проверки и отладки.
//!
//!   bratsk-cli run   -c bratsk.toml                  # локальный прокси
//!   bratsk-cli run   -c bratsk.toml --system-proxy   # + системный прокси Windows
//!   bratsk-cli check -c bratsk.toml -t ya.ru:443     # проверить профили
//!   bratsk-cli recover                               # откатить изменения после сбоя
//!   bratsk-cli route 8.8.8.8 10.0.0.5                # через какой интерфейс пойдёт Bratsk

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use bratsk_core::dialer::{Dialer, DirectDialer};
use bratsk_core::inbound::{check_listen_policy, system_proxy_addr, LocalProxy};
use bratsk_core::{Config, ProxyProfile, TargetAddr, Upstream};
use bratsk_platform::journal::JournalError;
use bratsk_platform::{emergency, RecoveryReport, SystemChanges, SystemProxyState};
use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

#[derive(Parser)]
#[command(name = "bratsk-cli", version, about = "Bratsk — клиент прокси-серверов (консоль)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Запустить локальный прокси (HTTP + SOCKS5) через профиль из [listen].
    Run {
        #[arg(short, long, default_value = "bratsk.toml")]
        config: PathBuf,
        /// Переопределить профиль из конфигурации.
        #[arg(short, long)]
        profile: Option<String>,
        /// Включить системный прокси Windows/GNOME/KDE на время работы (с откатом при выходе).
        #[arg(long)]
        system_proxy: bool,
        /// Не привязывать сокеты к физическому интерфейсу.
        #[arg(long)]
        no_protect: bool,
        /// Явно разрешить внешние адреса и wildcard (0.0.0.0, ::) для локального прокси.
        #[arg(long)]
        allow_external: bool,
        /// Каталог журнала изменений (по умолчанию %LOCALAPPDATA%\Bratsk).
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Проверить профиль(и): открыть туннель до целевого адреса.
    Check {
        #[arg(short, long, default_value = "bratsk.toml")]
        config: PathBuf,
        /// Имя профиля; без него проверяются все.
        #[arg(short, long)]
        profile: Option<String>,
        /// Куда открыть тестовый туннель.
        #[arg(short, long, default_value = "www.google.com:443")]
        target: String,
        #[arg(long)]
        no_protect: bool,
    },
    /// Откатить изменения системы, оставшиеся после аварийного завершения.
    Recover {
        #[arg(long)]
        state_dir: Option<PathBuf>,
    },
    /// Показать, через какой интерфейс Bratsk пойдёт к адресам (в обход TUN).
    Route {
        /// Адреса назначения.
        #[arg(required = true)]
        dest: Vec<IpAddr>,
        /// Индексы интерфейсов, которые считать туннелем и обходить.
        #[arg(long, value_delimiter = ',')]
        exclude: Vec<u32>,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().cmd {
        Cmd::Run { config, profile, system_proxy, no_protect, allow_external, state_dir } => {
            run(config, profile, system_proxy, no_protect, allow_external, state_dir).await
        }
        Cmd::Check { config, profile, target, no_protect } => {
            check(config, profile, target, no_protect).await
        }
        Cmd::Recover { state_dir } => recover(state_dir),
        Cmd::Route { dest, exclude } => route(dest, exclude),
    }
}

/// Dialer для соединений к прокси: на Windows — защищённый (физический интерфейс).
async fn make_dialer(no_protect: bool, profiles: &[&ProxyProfile]) -> Arc<dyn Dialer> {
    if !no_protect {
        if let Some(d) = bratsk_platform::protected_dialer() {
            for p in profiles {
                // Имя прокси разрешаем заранее: при поднятом TUN системный DNS идёт через туннель.
                match d.pin_host(&p.host, p.port).await {
                    Ok(ips) => info!("прокси «{}»: {} → {:?}", p.name, p.host, ips),
                    Err(e) => warn!("прокси «{}»: не удалось разрешить {}: {e}", p.name, p.host),
                }
            }
            info!("защищённые сокеты включены: соединения с прокси идут через физический интерфейс");
            return d;
        }
    }
    Arc::new(DirectDialer::default())
}

fn report_recovery(r: Option<RecoveryReport>) {
    let Some(r) = r else { return };
    if r.is_clean() {
        warn!(
            "предыдущий сеанс (PID {}) завершился аварийно — изменения откатаны: {}",
            r.previous_pid.map_or("?".into(), |p| p.to_string()),
            r.undone.join("; ")
        );
    } else {
        warn!("восстановление после сбоя: откатано {:?}, ошибки {:?}", r.undone, r.failed);
    }
}

async fn run(
    path: PathBuf,
    profile: Option<String>,
    system_proxy: bool,
    no_protect: bool,
    allow_external: bool,
    state_dir: Option<PathBuf>,
) -> anyhow::Result<()> {
    let cfg = Config::load(&path)?;
    // Проверяем до открытия слушателя и изменения системных настроек.
    check_listen_policy(cfg.listen.addr, allow_external)?;
    let name = profile.unwrap_or_else(|| cfg.listen.profile.clone());
    let p = cfg.profile(&name)?.clone();
    let dialer = make_dialer(no_protect, &[&p]).await;
    let upstream = Upstream::new(p, dialer)?;
    let listener = TcpListener::bind(cfg.listen.addr)
        .await
        .with_context(|| format!("не удалось занять {}", cfg.listen.addr))?;
    let listen = listener.local_addr().context("не удалось определить адрес локального прокси")?;

    if system_proxy {
        let dir = state_dir.unwrap_or_else(bratsk_platform::default_state_dir);
        let (mut changes, rec) = match SystemChanges::begin(&dir, bratsk_platform::system_ops()) {
            Err(JournalError::AlreadyRunning(_)) => {
                anyhow::bail!("Bratsk уже запущен — остановите его сначала")
            }
            r => r?,
        };
        report_recovery(rec);
        let server = system_proxy_addr(listen);
        changes
            .set_system_proxy(&SystemProxyState {
                enabled: true,
                server: Some(server.to_string()),
                bypass: Some(cfg.listen.bypass.clone()),
                // PAC-скрипт имеет приоритет над ручным прокси — на время работы отключаем.
                auto_config_url: None,
                ..Default::default()
            })
            .context("не удалось включить системный прокси")?;
        emergency::guard(changes);
        emergency::install_console_handler();
    }

    let token = CancellationToken::new();
    let t = token.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        info!("получен сигнал остановки…");
        t.cancel();
    });

    let proxy = LocalProxy::new(Arc::new(upstream));
    let served = proxy.serve(listener, token).await;

    if let Some(r) = emergency::rollback() {
        if r.is_clean() {
            info!("системные настройки восстановлены");
        } else {
            warn!("не всё удалось откатить (повторю при следующем запуске): {:?}", r.failed);
        }
    }
    served?;
    let s = proxy.stats().snapshot();
    info!("итого: соединений {}, ошибок {}, ↑{} Б ↓{} Б", s.total, s.failed, s.bytes_up, s.bytes_down);
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(windows)]
    {
        use tokio::signal::windows;
        let (mut a, mut b, mut c) =
            (windows::ctrl_c().unwrap(), windows::ctrl_break().unwrap(), windows::ctrl_close().unwrap());
        tokio::select! { _ = a.recv() => {}, _ = b.recv() => {}, _ = c.recv() => {} }
    }
    #[cfg(not(windows))]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = signal(SignalKind::terminate()).unwrap();
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
    }
}

async fn check(
    path: PathBuf,
    profile: Option<String>,
    target: String,
    no_protect: bool,
) -> anyhow::Result<()> {
    let cfg = Config::load(&path)?;
    let target = TargetAddr::parse(target.trim(), Some(443))?;
    let profiles: Vec<&ProxyProfile> = match &profile {
        Some(n) => vec![cfg.profile(n)?],
        None => cfg.profiles.iter().collect(),
    };
    let dialer = make_dialer(no_protect, &profiles).await;
    let mut failed = 0;
    for p in profiles {
        let label = format!("«{}» [{} {}:{}]", p.name, p.kind_label(), p.host, p.port);
        if let Some(w) = p.security_warning() {
            warn!("{w}");
        }
        let res = match Upstream::new(p.clone(), dialer.clone()) {
            Ok(up) => up.probe(&target).await,
            Err(e) => Err(e),
        };
        match res {
            Ok(d) => println!("OK    {label} → {target}: {} мс", d.as_millis()),
            Err(e) => {
                failed += 1;
                let text = e.redact(|text| p.redact_secrets(text)).to_string();
                println!("ОШИБКА {label} → {target}: {text}");
            }
        }
    }
    if failed > 0 {
        anyhow::bail!("профилей с ошибками: {failed}");
    }
    Ok(())
}

fn recover(state_dir: Option<PathBuf>) -> anyhow::Result<()> {
    let dir = state_dir.unwrap_or_else(bratsk_platform::default_state_dir);
    match SystemChanges::begin(&dir, bratsk_platform::system_ops()) {
        Err(JournalError::AlreadyRunning(_)) => {
            anyhow::bail!("Bratsk сейчас запущен — остановите его, откат выполнится автоматически")
        }
        Err(e) => Err(e.into()),
        Ok((_, None)) => {
            println!("незавершённых изменений нет ({})", dir.display());
            Ok(())
        }
        Ok((_, Some(r))) => {
            for u in &r.undone {
                println!("откатано: {u}");
            }
            for f in &r.failed {
                println!("ОШИБКА: {f}");
            }
            if r.is_clean() {
                Ok(())
            } else {
                anyhow::bail!("часть изменений не откатилась")
            }
        }
    }
}

fn route(dest: Vec<IpAddr>, exclude: Vec<u32>) -> anyhow::Result<()> {
    let Some(d) = bratsk_platform::protected_dialer() else {
        anyhow::bail!("команда пока доступна только на Windows");
    };
    let sel = d.selector();
    sel.set_excluded(exclude);
    for ip in dest {
        match sel.route_for(ip) {
            Ok(r) => println!(
                "{ip}: интерфейс {}, {} (префикс {}, метрика {})",
                r.if_index,
                r.next_hop.map_or("напрямую (on-link)".into(), |g| format!("шлюз {g}")),
                r.prefix,
                r.metric
            ),
            Err(e) => println!("{ip}: {e}"),
        }
    }
    Ok(())
}
