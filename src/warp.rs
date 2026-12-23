use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex as StdMutex;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::Mutex as AsyncMutex;

use crate::config::{AppConfig, SiteListKind};
use crate::ecosystem::{is_english, loc};
use crate::updater::CURRENT_APP_VERSION;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const WARP_CLI_TIMEOUT: Duration = Duration::from_secs(15);
const WARP_CONNECT_POLL_STEPS: usize = 60;
const WARP_CONNECT_POLL_INTERVAL: Duration = Duration::from_millis(350);
const WARP_CONNECT_MAX_ATTEMPTS: usize = 3;
const WARP_CONNECT_RETRY_DELAY: Duration = Duration::from_millis(450);
const WARP_INSTALL_TIMEOUT: Duration = Duration::from_secs(300);
const WARP_MSI_DOWNLOAD_URL: &str = "https://1111-releases.cloudflareclient.com/win/latest";
const MAX_WARP_EXTRA_HOSTS: usize = 64;
const MAX_WARP_EXTRA_IPS: usize = 64;

pub const RU_TLD_WILDCARDS: &[&str] = &["*.ru", "*.su", "*.xn--p1ai"];

pub type WarpLogFn<'a> = &'a (dyn Fn(&str, String) + Send + Sync);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpRoutingMode {
    #[default]
    OpenwayExcludes,
    AllTraffic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WarpConnectionState {
    NotInstalled,
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Installing,
    Uninstalling,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpSnapshot {
    pub installed: bool,
    pub cli_path: Option<String>,
    pub registered: bool,
    pub state: WarpConnectionState,
    pub busy: bool,
    pub installing: bool,
    #[serde(default)]
    pub uninstalling: bool,
    pub colo: Option<String>,
    pub protocol: Option<String>,
    pub latency_ms: Option<u32>,
    pub loss_pct: Option<f32>,
    pub excluded_hosts_count: usize,
    pub excluded_ips_count: usize,
    pub last_error: Option<String>,
}

impl Default for WarpSnapshot {
    fn default() -> Self {
        Self {
            installed: false,
            cli_path: None,
            registered: false,
            state: WarpConnectionState::NotInstalled,
            busy: false,
            installing: false,
            uninstalling: false,
            colo: None,
            protocol: None,
            latency_ms: None,
            loss_pct: None,
            excluded_hosts_count: 0,
            excluded_ips_count: 0,
            last_error: None,
        }
    }
}

pub struct WarpManager {
    op_lock: AsyncMutex<()>,
    snapshot: StdMutex<WarpSnapshot>,
    managed_active: AtomicBool,
    installing: AtomicBool,
    uninstalling: AtomicBool,
    busy: AtomicBool,
}

impl WarpManager {
    pub fn new() -> Self {
        let cli = detect_warp_cli();
        let initial = WarpSnapshot {
            installed: cli.is_some(),
            cli_path: cli.as_ref().map(|p| p.to_string_lossy().into_owned()),
            state: if cli.is_some() {
                WarpConnectionState::Disconnected
            } else {
                WarpConnectionState::NotInstalled
            },
            ..WarpSnapshot::default()
        };
        Self {
            op_lock: AsyncMutex::new(()),
            snapshot: StdMutex::new(initial),
            managed_active: AtomicBool::new(false),
            installing: AtomicBool::new(false),
            uninstalling: AtomicBool::new(false),
            busy: AtomicBool::new(false),
        }
    }

    pub fn cached_snapshot(&self) -> WarpSnapshot {
        let mut snap = self
            .snapshot
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        snap.busy = self.busy.load(Ordering::Relaxed);
        snap.installing = self.installing.load(Ordering::Relaxed);
        snap.uninstalling = self.uninstalling.load(Ordering::Relaxed);
        if snap.installing {
            snap.state = WarpConnectionState::Installing;
        } else if snap.uninstalling {
            snap.state = WarpConnectionState::Uninstalling;
        }
        snap
    }

    pub fn is_connected_cached(&self) -> bool {
        matches!(
            self.snapshot.lock().ok().map(|g| g.state),
            Some(WarpConnectionState::Connected)
        )
    }

    pub fn is_active_or_connecting(&self) -> bool {
        matches!(
            self.snapshot.lock().ok().map(|g| g.state),
            Some(WarpConnectionState::Connected | WarpConnectionState::Connecting)
        )
    }

    pub fn is_managed_active(&self) -> bool {
        self.managed_active.load(Ordering::SeqCst)
    }

    pub fn is_busy(&self) -> bool {
        self.busy.load(Ordering::SeqCst)
            || self.installing.load(Ordering::SeqCst)
            || self.uninstalling.load(Ordering::SeqCst)
    }

    pub async fn needs_tos_acceptance(&self, tos_accepted: bool) -> bool {
        if tos_accepted {
            return false;
        }
        let Some(cli) = detect_warp_cli() else {
            return false;
        };
        match run_warp_cli(&cli, &["registration", "show"], true, WARP_CLI_TIMEOUT).await {
            Ok(out) => out.contains("Missing registration") || out.contains("Registration Missing"),
            Err(e) if is_outdated_cli_error(&e) => false,
            Err(_) => true,
        }
    }

    fn update_snapshot<F: FnOnce(&mut WarpSnapshot)>(&self, f: F) -> WarpSnapshot {
        if let Ok(mut g) = self.snapshot.lock() {
            f(&mut g);
            g.busy = self.busy.load(Ordering::Relaxed);
            g.installing = self.installing.load(Ordering::Relaxed);
            g.uninstalling = self.uninstalling.load(Ordering::Relaxed);
            g.clone()
        } else {
            WarpSnapshot::default()
        }
    }

    pub async fn refresh_status(&self) -> WarpSnapshot {
        if self.installing.load(Ordering::SeqCst) || self.uninstalling.load(Ordering::SeqCst) {
            return self.cached_snapshot();
        }
        let Some(cli) = detect_warp_cli() else {
            self.managed_active.store(false, Ordering::SeqCst);
            return self.update_snapshot(|s| {
                *s = WarpSnapshot::default();
            });
        };

        let status_res = run_warp_cli(&cli, &["status"], true, WARP_CLI_TIMEOUT).await;
        let cli_str = cli.to_string_lossy().into_owned();

        let (state, registered_opt, reason_err) = match status_res {
            Ok(out) => {
                let (st, reg, reason) = parse_warp_status_output(&out);
                (st, Some(reg), reason)
            }
            Err(err) if is_daemon_stopped_error(&err) => {
                (WarpConnectionState::Disconnected, None, None)
            }
            Err(err) => (WarpConnectionState::Error, Some(false), Some(err)),
        };

        if state != WarpConnectionState::Connected && state != WarpConnectionState::Connecting {
            self.managed_active.store(false, Ordering::SeqCst);
        }

        let stats = if state == WarpConnectionState::Connected {
            run_warp_cli(&cli, &["tunnel", "stats"], true, WARP_CLI_TIMEOUT)
                .await
                .ok()
                .map(|out| parse_warp_tunnel_stats(&out))
        } else {
            None
        };

        self.update_snapshot(|s| {
            s.installed = true;
            s.cli_path = Some(cli_str);
            if let Some(reg) = registered_opt {
                s.registered = reg;
            }
            s.state = state;
            if let Some(st) = stats {
                s.colo = st.colo;
                s.protocol = st.protocol;
                s.latency_ms = st.latency_ms;
                s.loss_pct = st.loss_pct;
            } else if state != WarpConnectionState::Connected {
                s.colo = None;
                s.protocol = None;
                s.latency_ms = None;
                s.loss_pct = None;
            }
            if state == WarpConnectionState::Connected {
                s.last_error = None;
            } else if state == WarpConnectionState::Disconnected {
                if reason_err
                    .as_deref()
                    .map(is_non_error_reason)
                    .unwrap_or(true)
                {
                    s.last_error = None;
                }
            } else if let Some(err) = reason_err {
                s.last_error = Some(err);
            }
        })
    }

    pub async fn connect(
        &self,
        cfg: &AppConfig,
        log: WarpLogFn<'_>,
        on_tunnel_established: &(dyn Fn() + Send + Sync),
    ) -> Result<WarpSnapshot, String> {
        let _guard = self.op_lock.lock().await;
        self.busy.store(true, Ordering::SeqCst);
        let res = self.connect_inner(cfg, log, on_tunnel_established).await;
        self.busy.store(false, Ordering::SeqCst);
        match res {
            Ok(snap) => Ok(snap),
            Err(err) => {
                self.managed_active.store(false, Ordering::SeqCst);
                self.update_snapshot(|s| {
                    if s.state == WarpConnectionState::Connecting {
                        s.state = WarpConnectionState::Disconnected;
                    }
                    s.last_error = Some(err.clone());
                });
                Err(err)
            }
        }
    }

    async fn connect_inner(
        &self,
        cfg: &AppConfig,
        log: WarpLogFn<'_>,
        on_tunnel_established: &(dyn Fn() + Send + Sync),
    ) -> Result<WarpSnapshot, String> {
        let Some(cli) = detect_warp_cli() else {
            let msg = if is_english() {
                "Cloudflare WARP is not installed".to_string()
            } else {
                "Cloudflare WARP не установлен".to_string()
            };
            log("error", format!("[WARP] {msg}"));
            return Err(msg);
        };
        log(
            "info",
            if is_english() {
                format!("[WARP] CLI detected: {}", cli.display())
            } else {
                format!("[WARP] CLI найден: {}", cli.display())
            },
        );

        ensure_warp_daemon_running(&cli, log).await?;

        let reg_out = run_warp_cli(&cli, &["registration", "show"], true, WARP_CLI_TIMEOUT).await;
        if let Err(ref e) = reg_out {
            if is_outdated_cli_error(e) {
                let msg = format_outdated_warp_cli_error();
                log("error", format!("[WARP] {msg}"));
                return Err(msg);
            }
        }
        let is_registered = reg_out
            .as_ref()
            .map(|o| !o.contains("Missing registration") && !o.contains("Registration Missing"))
            .unwrap_or(false);

        if !is_registered {
            if !cfg.warp_tos_accepted {
                log(
                    "warn",
                    loc(
                        "[WARP] Требуется подтверждение условий Cloudflare для первой регистрации",
                        "[WARP] Cloudflare Terms of Service acceptance is required for initial registration",
                    )
                    .to_string(),
                );
                return Err("WARP_TOS_REQUIRED".to_string());
            }
            log(
                "info",
                loc(
                    "[WARP] Выполняется первичная регистрация клиента…",
                    "[WARP] Performing initial client registration…",
                )
                .to_string(),
            );
            run_warp_cli(&cli, &["registration", "new"], true, WARP_CLI_TIMEOUT)
                .await
                .map_err(|e| {
                    log("error", format!("[WARP] registration new: {e}"));
                    if is_outdated_cli_error(&e) {
                        return format_outdated_warp_cli_error();
                    }
                    if is_english() {
                        format!("Failed to register Cloudflare WARP: {e}")
                    } else {
                        format!("Не удалось зарегистрировать Cloudflare WARP: {e}")
                    }
                })?;
        }

        self.update_snapshot(|s| {
            s.installed = true;
            s.cli_path = Some(cli.to_string_lossy().into_owned());
            s.registered = true;
            s.state = WarpConnectionState::Connecting;
            s.last_error = None;
        });

        let _ = run_warp_cli(&cli, &["disconnect"], true, WARP_CLI_TIMEOUT).await;

        if let Err(e) = run_warp_cli(&cli, &["mode", "warp"], true, WARP_CLI_TIMEOUT).await {
            log("warn", format!("[WARP] mode warp: {e}"));
        }
        self.apply_transport_settings(&cli, cfg, log).await;

        let (hosts_count, ips_count) = self.apply_exclude_rules(&cli, cfg, log).await?;
        tokio::time::sleep(Duration::from_millis(250)).await;

        let mut final_reason: Option<String> = None;
        let mut handshake_released = false;

        for attempt in 0..WARP_CONNECT_MAX_ATTEMPTS {
            if attempt == 0 {
                log(
                    "info",
                    loc(
                        "[WARP] Отправка команды warp-cli connect…",
                        "[WARP] Sending warp-cli connect…",
                    )
                    .to_string(),
                );
            } else {
                log(
                    "warn",
                    if is_english() {
                        format!(
                            "[WARP] Retrying connection (attempt {}/{})…",
                            attempt + 1,
                            WARP_CONNECT_MAX_ATTEMPTS
                        )
                    } else {
                        format!(
                            "[WARP] Повторная попытка подключения ({}/{})…",
                            attempt + 1,
                            WARP_CONNECT_MAX_ATTEMPTS
                        )
                    },
                );
            }

            run_warp_cli(&cli, &["connect"], true, WARP_CLI_TIMEOUT)
                .await
                .map_err(|e| {
                    log("error", format!("[WARP] connect: {e}"));
                    if is_outdated_cli_error(&e) {
                        return format_outdated_warp_cli_error();
                    }
                    if is_english() {
                        format!("Failed to start Cloudflare WARP: {e}")
                    } else {
                        format!("Не удалось запустить подключение Cloudflare WARP: {e}")
                    }
                })?;

            self.managed_active.store(true, Ordering::SeqCst);

            let mut last_logged_status = String::new();
            let mut last_reason: Option<String> = None;
            let mut disconnected_streak = 0usize;

            for step in 0..WARP_CONNECT_POLL_STEPS {
                tokio::time::sleep(WARP_CONNECT_POLL_INTERVAL).await;
                let raw = run_warp_cli(&cli, &["status"], true, WARP_CLI_TIMEOUT).await;
                match raw {
                    Ok(out) => {
                        let (st, _reg, reason) = parse_warp_status_output(&out);
                        let compact = out
                            .lines()
                            .map(str::trim)
                            .filter(|l| !l.is_empty())
                            .collect::<Vec<_>>()
                            .join(" | ");
                        if compact != last_logged_status {
                            log(
                                "info",
                                if is_english() {
                                    format!("[WARP] Status: {compact}")
                                } else {
                                    format!("[WARP] Статус: {compact}")
                                },
                            );
                            last_logged_status = compact;
                        }
                        if let Some(ref r) = reason {
                            if !is_non_error_reason(r) {
                                last_reason = Some(r.clone());
                            }
                        }

                        // Release OpenWay's WinDivert engine immediately once the outer TLS handshake
                        // finishes so WARP's internal DoH and connectivity checks never collide with DPI bypass.
                        if !handshake_released
                            && (st == WarpConnectionState::Connected
                                || reason
                                    .as_deref()
                                    .map(is_post_handshake_stage)
                                    .unwrap_or(false))
                        {
                            handshake_released = true;
                            on_tunnel_established();
                        }

                        if st == WarpConnectionState::Connected {
                            let snap = self.refresh_status().await;
                            log(
                                "success",
                                if is_english() {
                                    format!(
                                        "[WARP] Connected: colo={}, protocol={}, latency={} ms, exclusions={}",
                                        snap.colo.as_deref().unwrap_or("edge"),
                                        snap.protocol.as_deref().unwrap_or("MASQUE"),
                                        snap.latency_ms
                                            .map(|v| v.to_string())
                                            .unwrap_or_else(|| "–".to_string()),
                                        hosts_count + ips_count
                                    )
                                } else {
                                    format!(
                                        "[WARP] Подключено: узел={}, протокол={}, пинг={} мс, исключений={}",
                                        snap.colo.as_deref().unwrap_or("edge"),
                                        snap.protocol.as_deref().unwrap_or("MASQUE"),
                                        snap.latency_ms
                                            .map(|v| v.to_string())
                                            .unwrap_or_else(|| "–".to_string()),
                                        hosts_count + ips_count
                                    )
                                },
                            );
                            return Ok(self.update_snapshot(|s| {
                                *s = snap;
                                s.excluded_hosts_count = hosts_count;
                                s.excluded_ips_count = ips_count;
                            }));
                        }

                        if st == WarpConnectionState::Error {
                            break;
                        }

                        if st == WarpConnectionState::Disconnected {
                            disconnected_streak += 1;
                            let fast_happy_eyeballs_fail = step >= 2
                                && disconnected_streak >= 2
                                && reason
                                    .as_deref()
                                    .map(is_happy_eyeballs_failure_reason)
                                    .unwrap_or(false);
                            if fast_happy_eyeballs_fail || (step >= 8 && disconnected_streak >= 3) {
                                break;
                            }
                        } else {
                            disconnected_streak = 0;
                        }
                    }
                    Err(e) => {
                        log(
                            "warn",
                            if is_english() {
                                format!("[WARP] Failed to read status: {e}")
                            } else {
                                format!("[WARP] Ошибка чтения статуса: {e}")
                            },
                        );
                        last_reason = Some(e);
                        if step >= 5 {
                            break;
                        }
                    }
                }
            }

            let attempt_reason = last_reason.unwrap_or_else(|| "Connection timed out".to_string());
            let can_retry = !handshake_released
                && attempt + 1 < WARP_CONNECT_MAX_ATTEMPTS
                && is_retryable_warp_connect_reason(&attempt_reason);
            final_reason = Some(attempt_reason.clone());

            if can_retry {
                log(
                    "warn",
                    if is_english() {
                        format!(
                            "[WARP] Attempt {}/{} failed ({attempt_reason}) – reconnecting to try another edge node…",
                            attempt + 1,
                            WARP_CONNECT_MAX_ATTEMPTS
                        )
                    } else {
                        format!(
                            "[WARP] Попытка {}/{} не удалась ({attempt_reason}) – пробую переподключиться к другому узлу…",
                            attempt + 1,
                            WARP_CONNECT_MAX_ATTEMPTS
                        )
                    },
                );
                let _ = run_warp_cli(&cli, &["disconnect"], true, WARP_CLI_TIMEOUT).await;
                tokio::time::sleep(WARP_CONNECT_RETRY_DELAY).await;
                continue;
            }
            break;
        }

        let raw_reason = final_reason.unwrap_or_else(|| "Connection timed out".to_string());
        log(
            "error",
            if is_english() {
                format!(
                    "[WARP] Connection failed ({raw_reason}) – cancelling attempt (warp-cli disconnect)"
                )
            } else {
                format!(
                    "[WARP] Не удалось подключиться ({raw_reason}) – останавливаю попытку подключения (warp-cli disconnect)"
                )
            },
        );
        let _ = run_warp_cli(&cli, &["disconnect"], true, WARP_CLI_TIMEOUT).await;
        self.managed_active.store(false, Ordering::SeqCst);
        let _ = self.refresh_status().await;

        Err(format_friendly_warp_error(&raw_reason))
    }

    pub async fn disconnect(&self, log: WarpLogFn<'_>) -> Result<WarpSnapshot, String> {
        let _guard = self.op_lock.lock().await;
        self.busy.store(true, Ordering::SeqCst);
        let result = async {
            let Some(cli) = detect_warp_cli() else {
                self.managed_active.store(false, Ordering::SeqCst);
                return Ok(self.update_snapshot(|s| {
                    *s = WarpSnapshot::default();
                }));
            };
            log(
                "info",
                loc(
                    "[WARP] Отключение (warp-cli disconnect)…",
                    "[WARP] Disconnecting (warp-cli disconnect)…",
                )
                .to_string(),
            );
            if let Err(e) = run_warp_cli(&cli, &["disconnect"], true, WARP_CLI_TIMEOUT).await {
                if !is_daemon_stopped_error(&e) {
                    log("warn", format!("[WARP] disconnect: {e}"));
                }
            }
            self.managed_active.store(false, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            Ok(self.refresh_status().await)
        }
        .await;
        self.busy.store(false, Ordering::SeqCst);
        result
    }

    pub async fn apply_settings_live(
        &self,
        cfg: &AppConfig,
        log: WarpLogFn<'_>,
    ) -> Result<WarpSnapshot, String> {
        let _guard = self.op_lock.lock().await;
        let Some(cli) = detect_warp_cli() else {
            return Ok(self.cached_snapshot());
        };
        self.busy.store(true, Ordering::SeqCst);
        let res = async {
            self.apply_transport_settings(&cli, cfg, log).await;
            let (hosts_count, ips_count) = self.apply_exclude_rules(&cli, cfg, log).await?;
            let snap = self.refresh_status().await;
            Ok(self.update_snapshot(|s| {
                *s = snap;
                s.excluded_hosts_count = hosts_count;
                s.excluded_ips_count = ips_count;
            }))
        }
        .await;
        self.busy.store(false, Ordering::SeqCst);
        res
    }

    async fn apply_transport_settings(&self, cli: &Path, cfg: &AppConfig, log: WarpLogFn<'_>) {
        if cfg.warp_force_masque_h2 {
            log(
                "info",
                loc(
                    "[WARP] Применяю транспорт: MASQUE + h2-only (TCP)",
                    "[WARP] Applying transport: MASQUE + h2-only (TCP)",
                )
                .to_string(),
            );
            if let Err(e) = run_warp_cli(
                cli,
                &["tunnel", "protocol", "set", "MASQUE"],
                true,
                WARP_CLI_TIMEOUT,
            )
            .await
            {
                log("warn", format!("[WARP] protocol set MASQUE: {e}"));
            }
            if let Err(e) = run_warp_cli(
                cli,
                &["tunnel", "masque-options", "set", "h2-only"],
                true,
                WARP_CLI_TIMEOUT,
            )
            .await
            {
                log("warn", format!("[WARP] masque-options set h2-only: {e}"));
            }
        } else {
            log(
                "info",
                loc(
                    "[WARP] Применяю транспорт по умолчанию (MASQUE auto)",
                    "[WARP] Applying default transport (MASQUE auto)",
                )
                .to_string(),
            );
            let _ = run_warp_cli(
                cli,
                &["tunnel", "masque-options", "reset"],
                true,
                WARP_CLI_TIMEOUT,
            )
            .await;
        }
    }

    async fn apply_exclude_rules(
        &self,
        cli: &Path,
        cfg: &AppConfig,
        log: WarpLogFn<'_>,
    ) -> Result<(usize, usize), String> {
        let current_hosts_raw =
            run_warp_cli(cli, &["tunnel", "host", "list"], true, WARP_CLI_TIMEOUT)
                .await
                .ok();

        if current_hosts_raw
            .as_deref()
            .map(is_include_split_tunnel_output)
            .unwrap_or(false)
        {
            log(
                "warn",
                loc(
                    "[WARP] Клиент настроен в режиме Include Split Tunnel – исключения OpenWay пропущены, чтобы не перезаписать ваши правила",
                    "[WARP] Client uses Include Split Tunnel mode – skipping OpenWay exclusions to preserve existing rules",
                )
                .to_string(),
            );
            return Ok((0, 0));
        }

        let (hosts, ips) = collect_warp_exclude_rules(cfg);
        let desired_hosts: HashSet<String> = hosts.iter().cloned().collect();
        let current_hosts = current_hosts_raw.as_deref().map(parse_warp_excluded_hosts);

        let applied_hosts = if current_hosts.as_ref() == Some(&desired_hosts) {
            hosts.len()
        } else {
            let _ = run_warp_cli(cli, &["tunnel", "host", "reset"], true, WARP_CLI_TIMEOUT).await;
            let mut added = 0usize;
            let mut failed_hosts = 0usize;
            for host in &hosts {
                match run_warp_cli(cli, &["tunnel", "host", "add", host], true, WARP_CLI_TIMEOUT)
                    .await
                {
                    Ok(_) => added += 1,
                    Err(e) => {
                        failed_hosts += 1;
                        if failed_hosts <= 3 {
                            log(
                                "warn",
                                if is_english() {
                                    format!("[WARP] Skipped host '{host}': {e}")
                                } else {
                                    format!("[WARP] Не добавлен хост '{host}': {e}")
                                },
                            );
                        }
                    }
                }
            }
            added
        };

        let desired_ips: HashSet<String> = ips.iter().map(|s| s.to_ascii_lowercase()).collect();
        let current_ips_raw = run_warp_cli(cli, &["tunnel", "ip", "list"], true, WARP_CLI_TIMEOUT)
            .await
            .ok()
            .unwrap_or_default();
        let current_cli_ips = parse_warp_cli_excluded_ips(&current_ips_raw);

        let applied_ips = if !current_ips_raw.is_empty() && current_cli_ips == desired_ips {
            ips.len()
        } else {
            let _ = run_warp_cli(cli, &["tunnel", "ip", "reset"], true, WARP_CLI_TIMEOUT).await;
            let mut added = 0usize;
            for ip_entry in &ips {
                let sub = if ip_entry.contains('/') {
                    "add-range"
                } else {
                    "add"
                };
                match run_warp_cli(cli, &["tunnel", "ip", sub, ip_entry], true, WARP_CLI_TIMEOUT)
                    .await
                {
                    Ok(_) => added += 1,
                    Err(e) => {
                        log(
                            "warn",
                            if is_english() {
                                format!("[WARP] Skipped IP '{ip_entry}': {e}")
                            } else {
                                format!("[WARP] Не добавлен IP '{ip_entry}': {e}")
                            },
                        );
                    }
                }
            }
            added
        };

        log(
            "info",
            if is_english() {
                format!(
                    "[WARP] Routing: mode={:?}, ru_tlds={}, hosts={}, ips={}",
                    cfg.warp_routing_mode, cfg.warp_exclude_ru_tlds, applied_hosts, applied_ips
                )
            } else {
                format!(
                    "[WARP] Маршрутизация: режим={:?}, *.ru/*.su/*.рф={}, хостов={}, IP={}",
                    cfg.warp_routing_mode, cfg.warp_exclude_ru_tlds, applied_hosts, applied_ips
                )
            },
        );

        Ok((applied_hosts, applied_ips))
    }

    pub async fn install_client(
        &self,
        cfg: &AppConfig,
        log: WarpLogFn<'_>,
    ) -> Result<WarpSnapshot, String> {
        let _guard = self.op_lock.lock().await;
        if detect_warp_cli().is_some() {
            return Ok(self.refresh_status().await);
        }

        self.installing.store(true, Ordering::SeqCst);
        self.busy.store(true, Ordering::SeqCst);
        self.update_snapshot(|s| {
            s.state = WarpConnectionState::Installing;
            s.installing = true;
            s.uninstalling = false;
            s.busy = true;
            s.last_error = None;
        });

        log(
            "info",
            loc(
                "[WARP] Запуск тихой установки официального клиента Cloudflare WARP…",
                "[WARP] Starting silent installation of the official Cloudflare WARP client…",
            )
            .to_string(),
        );
        let install_res = run_warp_install_flow(log).await;

        self.installing.store(false, Ordering::SeqCst);
        self.busy.store(false, Ordering::SeqCst);

        match install_res {
            Ok(()) => {
                for _ in 0..10 {
                    if detect_warp_cli().is_some() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
                close_warp_gui_process().await;

                if let Some(cli) = detect_warp_cli() {
                    for _ in 0..8 {
                        if run_warp_cli(&cli, &["status"], true, WARP_CLI_TIMEOUT)
                            .await
                            .is_ok()
                        {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(450)).await;
                    }
                    if cfg.warp_tos_accepted {
                        let reg_out =
                            run_warp_cli(&cli, &["registration", "show"], true, WARP_CLI_TIMEOUT)
                                .await;
                        let is_reg = reg_out
                            .as_ref()
                            .map(|o| {
                                !o.contains("Missing registration")
                                    && !o.contains("Registration Missing")
                            })
                            .unwrap_or(false);
                        if !is_reg {
                            log(
                                "info",
                                loc(
                                    "[WARP] Предварительная регистрация клиента…",
                                    "[WARP] Pre-registering client…",
                                )
                                .to_string(),
                            );
                            let _ = run_warp_cli(
                                &cli,
                                &["registration", "new"],
                                true,
                                WARP_CLI_TIMEOUT,
                            )
                            .await;
                        }
                        let _ = run_warp_cli(&cli, &["mode", "warp"], true, WARP_CLI_TIMEOUT).await;
                        self.apply_transport_settings(&cli, cfg, log).await;
                    }
                    close_warp_gui_process().await;
                }

                let snap = self.refresh_status().await;
                if snap.installed {
                    log(
                        "success",
                        loc(
                            "[WARP] Клиент Cloudflare WARP успешно установлен",
                            "[WARP] Cloudflare WARP client installed successfully",
                        )
                        .to_string(),
                    );
                    Ok(snap)
                } else {
                    let msg = if is_english() {
                        "Installer finished, but warp-cli.exe was not found. Please check if UAC was approved.".to_string()
                    } else {
                        "Установщик завершился, но warp-cli.exe не найден. Проверьте, было ли подтверждено окно UAC.".to_string()
                    };
                    log("error", format!("[WARP] {msg}"));
                    self.update_snapshot(|s| s.last_error = Some(msg.clone()));
                    Err(msg)
                }
            }
            Err(err) => {
                let snap = self.refresh_status().await;
                if snap.installed {
                    close_warp_gui_process().await;
                    return Ok(snap);
                }
                log(
                    "error",
                    if is_english() {
                        format!("[WARP] Installation failed: {err}")
                    } else {
                        format!("[WARP] Ошибка установки: {err}")
                    },
                );
                self.update_snapshot(|s| {
                    s.state = WarpConnectionState::NotInstalled;
                    s.last_error = Some(err.clone());
                });
                Err(err)
            }
        }
    }

    pub async fn uninstall_client(&self, log: WarpLogFn<'_>) -> Result<WarpSnapshot, String> {
        let _guard = self.op_lock.lock().await;
        let Some(cli) = detect_warp_cli() else {
            self.managed_active.store(false, Ordering::SeqCst);
            return Ok(self.update_snapshot(|s| {
                *s = WarpSnapshot::default();
            }));
        };

        self.uninstalling.store(true, Ordering::SeqCst);
        self.busy.store(true, Ordering::SeqCst);
        self.update_snapshot(|s| {
            s.state = WarpConnectionState::Uninstalling;
            s.uninstalling = true;
            s.installing = false;
            s.busy = true;
            s.last_error = None;
        });

        log(
            "info",
            loc(
                "[WARP] Подготовка к удалению: отключаю активный туннель и закрываю окно клиента…",
                "[WARP] Preparing uninstall: disconnecting tunnel and closing client window…",
            )
            .to_string(),
        );
        let _ = run_warp_cli(&cli, &["disconnect"], true, WARP_CLI_TIMEOUT).await;
        self.managed_active.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(450)).await;
        close_warp_gui_process().await;

        let uninstall_res = run_warp_uninstall_flow(log).await;

        self.uninstalling.store(false, Ordering::SeqCst);
        self.busy.store(false, Ordering::SeqCst);

        match uninstall_res {
            Ok(()) => {
                for _ in 0..8 {
                    if detect_warp_cli().is_none() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(450)).await;
                }
                let snap = self.refresh_status().await;
                if !snap.installed {
                    log(
                        "success",
                        loc(
                            "[WARP] Клиент Cloudflare WARP успешно удалён",
                            "[WARP] Cloudflare WARP client uninstalled successfully",
                        )
                        .to_string(),
                    );
                    Ok(snap)
                } else {
                    let msg = if is_english() {
                        "Cloudflare WARP is still present (uninstall may have been cancelled)."
                            .to_string()
                    } else {
                        "Клиент Cloudflare WARP не был удалён (возможно, отмена UAC).".to_string()
                    };
                    log("warn", format!("[WARP] {msg}"));
                    self.update_snapshot(|s| s.last_error = Some(msg.clone()));
                    Err(msg)
                }
            }
            Err(err) => {
                let snap = self.refresh_status().await;
                if !snap.installed {
                    log(
                        "success",
                        loc(
                            "[WARP] Клиент Cloudflare WARP успешно удалён",
                            "[WARP] Cloudflare WARP client uninstalled successfully",
                        )
                        .to_string(),
                    );
                    return Ok(snap);
                }
                log(
                    "error",
                    if is_english() {
                        format!("[WARP] Uninstall failed: {err}")
                    } else {
                        format!("[WARP] Ошибка удаления: {err}")
                    },
                );
                self.update_snapshot(|s| {
                    s.last_error = Some(err.clone());
                });
                Err(err)
            }
        }
    }

    pub fn show_client(&self) -> Result<(), String> {
        let Some(cli) = detect_warp_cli() else {
            return Err(if is_english() {
                "Cloudflare WARP is not installed".to_string()
            } else {
                "Cloudflare WARP не установлен".to_string()
            });
        };

        if let Some(gui) = detect_warp_gui(&cli) {
            std::process::Command::new(&gui).spawn().map_err(|e| {
                if is_english() {
                    format!("Failed to open Cloudflare WARP: {e}")
                } else {
                    format!("Не удалось открыть Cloudflare WARP: {e}")
                }
            })?;
            return Ok(());
        }

        if let Some(dir) = cli.parent() {
            open::that(dir).map_err(|e| e.to_string())?;
            return Ok(());
        }

        Err(if is_english() {
            "Cloudflare WARP executable not found".to_string()
        } else {
            "Исполняемый файл Cloudflare WARP не найден".to_string()
        })
    }
}

fn warp_install_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Some(base) = std::env::var_os(env_key) {
            let p = PathBuf::from(base).join("Cloudflare").join("Cloudflare WARP");
            if !dirs.contains(&p) {
                dirs.push(p);
            }
        }
    }
    for fallback in [
        r"C:\Program Files\Cloudflare\Cloudflare WARP",
        r"C:\Program Files (x86)\Cloudflare\Cloudflare WARP",
    ] {
        let p = PathBuf::from(fallback);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

pub fn detect_warp_cli() -> Option<PathBuf> {
    for dir in warp_install_dirs() {
        let path = dir.join("warp-cli.exe");
        if path.is_file() {
            return Some(path);
        }
    }
    if let Some(path_env) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let full = dir.join("warp-cli.exe");
            if full.is_file() {
                return Some(full);
            }
        }
    }
    None
}

fn detect_warp_gui(cli: &Path) -> Option<PathBuf> {
    if let Some(dir) = cli.parent() {
        let sibling = dir.join("Cloudflare WARP.exe");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    for dir in warp_install_dirs() {
        let candidate = dir.join("Cloudflare WARP.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

async fn close_warp_gui_process() {
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.stdin(std::process::Stdio::null());
        cmd.args(["/F", "/IM", "Cloudflare WARP.exe"]);
        let _ = tokio::time::timeout(Duration::from_secs(5), cmd.output()).await;
    }
}

fn is_post_handshake_stage(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("initializing tunnel") || lower.contains("connectivity check")
}

fn is_happy_eyeballs_failure_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    lower.contains("happy eyeballs")
        || lower.contains("certificate")
        || lower.contains("allchecksfailed")
}

fn is_retryable_warp_connect_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    is_happy_eyeballs_failure_reason(reason)
        || lower.contains("establishing connection")
        || lower.contains("connection timed out")
        || lower.contains("timed out")
}

fn is_non_error_reason(reason: &str) -> bool {
    let lower = reason.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "" | "manual" | "user" | "disconnected" | "none")
        || lower.starts_with("manual ")
}

fn is_outdated_cli_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("unrecognized subcommand")
        || lower.contains("unexpected argument")
        || lower.contains("wasn't expected")
        || lower.contains("unknown subcommand")
}

fn format_outdated_warp_cli_error() -> String {
    if is_english() {
        "Installed Cloudflare WARP version is outdated. Update or reinstall Cloudflare WARP in Settings."
            .to_string()
    } else {
        "Установлена устаревшая версия Cloudflare WARP. Обновите или переустановите клиент в настройках."
            .to_string()
    }
}

fn format_friendly_warp_error(raw_reason: &str) -> String {
    let lower = raw_reason.to_ascii_lowercase();
    if is_outdated_cli_error(raw_reason) {
        return format_outdated_warp_cli_error();
    }
    if lower.contains("connectivity check") {
        return if is_english() {
            "Cloudflare WARP could not verify tunnel connectivity – please try again".to_string()
        } else {
            "Не удалось проверить связь через WARP – попробуйте подключить ещё раз".to_string()
        };
    }
    if lower.contains("happy eyeballs") || lower.contains("establishing connection") {
        return if is_english() {
            "Cloudflare WARP server did not respond in time – please try again".to_string()
        } else {
            "Сервер Cloudflare WARP не ответил вовремя – попробуйте ещё раз".to_string()
        };
    }
    if is_english() {
        format!("Cloudflare WARP failed to connect: {raw_reason}")
    } else {
        format!("Не удалось подключить Cloudflare WARP: {raw_reason}")
    }
}

fn is_include_split_tunnel_output(output: &str) -> bool {
    output.to_ascii_lowercase().contains("included hosts")
}

fn parse_warp_excluded_hosts(output: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        let lower = line.to_ascii_lowercase();
        if line.is_empty()
            || lower.starts_with("excluded hosts")
            || lower.starts_with("included hosts")
            || lower.starts_with("no excluded")
            || lower.starts_with("no hosts")
            || lower == "none"
            || lower == "(none)"
        {
            continue;
        }
        let host = line.split_whitespace().next().unwrap_or("").trim();
        if !host.is_empty() && host.contains('.') {
            set.insert(host.to_lowercase());
        }
    }
    set
}

fn parse_warp_cli_excluded_ips(output: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if !line.contains("(CLI exclude)") {
            continue;
        }
        let token = line.split_whitespace().next().unwrap_or("").trim();
        if !token.is_empty() {
            set.insert(token.to_ascii_lowercase());
        }
    }
    set
}

fn is_daemon_stopped_error(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("unable to connect to the cloudflarewarp daemon")
        || lower.contains("maybe the daemon is not running")
        || lower.contains("os error 2")
}

async fn ensure_warp_daemon_running(cli: &Path, log: WarpLogFn<'_>) -> Result<(), String> {
    match run_warp_cli(cli, &["status"], true, WARP_CLI_TIMEOUT).await {
        Ok(_) => return Ok(()),
        Err(e) if !is_daemon_stopped_error(&e) => return Ok(()),
        Err(_) => {}
    }

    log(
        "warn",
        loc(
            "[WARP] Служба CloudflareWARP остановлена – запускаю службу…",
            "[WARP] CloudflareWARP service is stopped – starting service…",
        )
        .to_string(),
    );

    let mut sc_cmd = Command::new("sc.exe");
    #[cfg(windows)]
    sc_cmd.creation_flags(CREATE_NO_WINDOW);
    sc_cmd.stdin(std::process::Stdio::null());
    sc_cmd.args(["start", "CloudflareWARP"]);
    let direct_ok = tokio::time::timeout(Duration::from_secs(10), sc_cmd.output())
        .await
        .ok()
        .and_then(|r| r.ok())
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !direct_ok {
        log(
            "info",
            loc(
                "[WARP] Запрашиваю права администратора (UAC) для запуска службы CloudflareWARP…",
                "[WARP] Requesting administrator permission (UAC) to start CloudflareWARP service…",
            )
            .to_string(),
        );
        let elevated_res = tokio::task::spawn_blocking(start_warp_service_elevated)
            .await
            .map_err(|e| e.to_string())?;
        if let Err(err) = elevated_res {
            log(
                "error",
                if is_english() {
                    format!("[WARP] Failed to start CloudflareWARP service: {err}")
                } else {
                    format!("[WARP] Не удалось запустить службу CloudflareWARP: {err}")
                },
            );
            return Err(err);
        }
    }

    for _ in 0..16 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        match run_warp_cli(cli, &["status"], true, WARP_CLI_TIMEOUT).await {
            Ok(_) => {
                log(
                    "success",
                    loc(
                        "[WARP] Служба CloudflareWARP запущена",
                        "[WARP] CloudflareWARP service started",
                    )
                    .to_string(),
                );
                return Ok(());
            }
            Err(e) if !is_daemon_stopped_error(&e) => {
                log(
                    "success",
                    loc(
                        "[WARP] Служба CloudflareWARP отвечает",
                        "[WARP] CloudflareWARP service responded",
                    )
                    .to_string(),
                );
                return Ok(());
            }
            Err(_) => {}
        }
    }

    let msg = if is_english() {
        "CloudflareWARP Windows service is stopped and did not respond. Start 'Cloudflare WARP' service and try again.".to_string()
    } else {
        "Служба Windows «CloudflareWARP» остановлена и не ответила на запуск. Запустите службу Cloudflare WARP и повторите.".to_string()
    };
    log("error", format!("[WARP] {msg}"));
    Err(msg)
}

#[cfg(windows)]
fn start_warp_service_elevated() -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb = crate::ecosystem::to_wide("runas");
    let file = crate::ecosystem::to_wide("sc.exe");
    let params = crate::ecosystem::to_wide("start CloudflareWARP");

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched.is_err() {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(if is_english() {
                "Service start cancelled by user (UAC declined)".to_string()
            } else {
                "Запуск службы CloudflareWARP отменён пользователем (UAC)".to_string()
            });
        }
        return Err(format!("ShellExecuteExW failed: {:?}", err));
    }

    if !sei.hProcess.is_invalid() {
        unsafe {
            WaitForSingleObject(sei.hProcess, 15_000);
            let mut code: u32 = 0;
            let _ = GetExitCodeProcess(sei.hProcess, &mut code);
            let _ = CloseHandle(sei.hProcess);
            if code == 1058 {
                return Err(if is_english() {
                    "CloudflareWARP service is disabled in Windows Services. Enable it (Startup type: Automatic) or reinstall the client.".to_string()
                } else {
                    "Служба CloudflareWARP отключена в Windows. Включите её в «Службах» (тип запуска: Автоматически) или переустановите клиент.".to_string()
                });
            }
            if code == 1060 {
                return Err(if is_english() {
                    "CloudflareWARP service is missing. Please reinstall Cloudflare WARP.".to_string()
                } else {
                    "Служба CloudflareWARP не найдена. Переустановите клиент Cloudflare WARP.".to_string()
                });
            }
            if code != 0 && code != 1056 {
                return Err(format!("sc start CloudflareWARP exit code {code}"));
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn start_warp_service_elevated() -> Result<(), String> {
    Ok(())
}

async fn run_warp_cli(
    cli: &Path,
    args: &[&str],
    accept_tos: bool,
    timeout: Duration,
) -> Result<String, String> {
    let mut cmd = Command::new(cli);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.stdin(std::process::Stdio::null());
    cmd.arg("--no-ansi").arg("--no-paginate");
    if accept_tos {
        cmd.arg("--accept-tos");
    }
    cmd.args(args);

    let output = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| {
            if is_english() {
                "Cloudflare WARP CLI timed out".to_string()
            } else {
                "Превышено время ожидания ответа Cloudflare WARP".to_string()
            }
        })?
        .map_err(|e| e.to_string())?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if output.status.success() {
        Ok(if stdout.is_empty() { stderr } else { stdout })
    } else {
        let combined = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit code {:?}", output.status.code())
        };
        Err(combined)
    }
}

#[cfg(windows)]
fn run_msiexec_elevated(params: &str, timeout_ms: u32) -> Result<u32, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_TIMEOUT};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let verb = crate::ecosystem::to_wide("runas");
    let file = crate::ecosystem::to_wide("msiexec.exe");
    let wide_params = crate::ecosystem::to_wide(params);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb.as_ptr()),
        lpFile: PCWSTR(file.as_ptr()),
        lpParameters: PCWSTR(wide_params.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched.is_err() {
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(if is_english() {
                "Operation cancelled by user (UAC declined)".to_string()
            } else {
                "Операция отменена пользователем (UAC)".to_string()
            });
        }
        return Err(format!("ShellExecuteExW(msiexec) failed: {:?}", err));
    }

    if sei.hProcess.is_invalid() {
        return Ok(0);
    }

    let wait_res = unsafe { WaitForSingleObject(sei.hProcess, timeout_ms) };
    let mut code: u32 = 0;
    unsafe {
        let _ = GetExitCodeProcess(sei.hProcess, &mut code);
        let _ = CloseHandle(sei.hProcess);
    }
    if wait_res == WAIT_TIMEOUT {
        return Err(if is_english() {
            "Cloudflare WARP installer timed out".to_string()
        } else {
            "Истекло время ожидания установщика Cloudflare WARP".to_string()
        });
    }
    Ok(code)
}

#[cfg(not(windows))]
fn run_msiexec_elevated(_params: &str, _timeout_ms: u32) -> Result<u32, String> {
    Ok(0)
}

fn is_msi_success(code: Option<i32>) -> bool {
    matches!(code, Some(0) | Some(3010))
}

async fn run_warp_install_flow(log: WarpLogFn<'_>) -> Result<(), String> {
    if crate::ecosystem::is_process_elevated() {
        log(
            "info",
            loc(
                "[WARP] Попытка тихой установки через winget (Cloudflare.Warp)…",
                "[WARP] Attempting silent install via winget (Cloudflare.Warp)…",
            )
            .to_string(),
        );
        let mut winget_cmd = Command::new("winget");
        #[cfg(windows)]
        winget_cmd.creation_flags(CREATE_NO_WINDOW);
        winget_cmd.stdin(std::process::Stdio::null());
        winget_cmd.args([
            "install",
            "--id",
            "Cloudflare.Warp",
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
            "--disable-interactivity",
            "--custom",
            "ONBOARDING=false /norestart",
        ]);

        if let Ok(Ok(out)) = tokio::time::timeout(WARP_INSTALL_TIMEOUT, winget_cmd.output()).await {
            if out.status.success() || detect_warp_cli().is_some() {
                return Ok(());
            }
            let err_snip = String::from_utf8_lossy(&out.stderr);
            if !err_snip.trim().is_empty() {
                log("warn", format!("[WARP] winget: {}", err_snip.trim()));
            }
        }
    }

    log(
        "info",
        loc(
            "[WARP] Скачивание официального MSI-установщика Cloudflare…",
            "[WARP] Downloading official Cloudflare MSI installer…",
        )
        .to_string(),
    );
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent(format!("FoidyOpenWay/{CURRENT_APP_VERSION}"))
        .build()
        .map_err(|e| e.to_string())?;

    let resp = client
        .get(WARP_MSI_DOWNLOAD_URL)
        .send()
        .await
        .map_err(|e| {
            if is_english() {
                format!("Failed to download Cloudflare WARP installer (if your ISP restricts Cloudflare, enable OpenWay bypass first and retry): {e}")
            } else {
                format!("Не удалось скачать установщик Cloudflare WARP (если провайдер ограничивает доступ к Cloudflare, сначала включите основной обход OpenWay и повторите): {e}")
            }
        })?;

    if !resp.status().is_success() {
        return Err(if is_english() {
            format!("Cloudflare download server returned HTTP {}", resp.status())
        } else {
            format!("Сервер Cloudflare вернул ошибку HTTP {}", resp.status())
        });
    }

    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() < 1_000_000 {
        return Err(if is_english() {
            "Downloaded Cloudflare WARP installer looks incomplete".to_string()
        } else {
            "Скачанный установщик Cloudflare WARP повреждён или неполон".to_string()
        });
    }

    let msi_path = std::env::temp_dir().join(format!(
        "Cloudflare_WARP_Setup_{}.msi",
        std::process::id()
    ));
    tokio::fs::write(&msi_path, &bytes)
        .await
        .map_err(|e| e.to_string())?;

    let msi_params = format!(
        "/i \"{}\" /passive /norestart ONBOARDING=false",
        msi_path.display()
    );
    let timeout_ms = WARP_INSTALL_TIMEOUT.as_millis() as u32;
    let msi_res = tokio::task::spawn_blocking(move || run_msiexec_elevated(&msi_params, timeout_ms))
        .await
        .map_err(|e| e.to_string())?;
    let _ = tokio::fs::remove_file(&msi_path).await;

    let code = msi_res?;
    if is_msi_success(Some(code as i32)) || detect_warp_cli().is_some() {
        Ok(())
    } else if code == 1602 {
        Err(if is_english() {
            "Cloudflare WARP installation was cancelled by user".to_string()
        } else {
            "Установка Cloudflare WARP отменена пользователем".to_string()
        })
    } else {
        Err(if is_english() {
            format!("Cloudflare WARP installation failed (code {code})")
        } else {
            format!("Установка Cloudflare WARP завершилась с ошибкой (код {code})")
        })
    }
}

async fn run_warp_uninstall_flow(log: WarpLogFn<'_>) -> Result<(), String> {
    #[cfg(windows)]
    {
        log(
            "info",
            loc(
                "[WARP] Поиск MSI-пакета Cloudflare WARP для удаления…",
                "[WARP] Looking up Cloudflare WARP MSI package for uninstall…",
            )
            .to_string(),
        );
        let mut ps_cmd = Command::new("powershell.exe");
        ps_cmd.creation_flags(CREATE_NO_WINDOW);
        ps_cmd.stdin(std::process::Stdio::null());
        ps_cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$paths = @('HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*', 'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*'); $k = Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match '^(Cloudflare WARP|Cloudflare One Client)(\\b|$)' } | Select-Object -First 1; if ($k) { $k.PSChildName }",
        ]);
        if let Ok(Ok(out)) = tokio::time::timeout(Duration::from_secs(15), ps_cmd.output()).await {
            let guid = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if guid.starts_with('{') && guid.ends_with('}') {
                log(
                    "info",
                    loc(
                        "[WARP] Запуск удаления через Windows Installer (UAC)…",
                        "[WARP] Launching Windows Installer uninstall (UAC)…",
                    )
                    .to_string(),
                );
                let params = format!("/x {guid} /passive /norestart");
                let timeout_ms = WARP_INSTALL_TIMEOUT.as_millis() as u32;
                let code = tokio::task::spawn_blocking(move || {
                    run_msiexec_elevated(&params, timeout_ms)
                })
                .await
                .map_err(|e| e.to_string())??;

                if is_msi_success(Some(code as i32)) || detect_warp_cli().is_none() {
                    return Ok(());
                }
                if code == 1602 {
                    return Err(if is_english() {
                        "Cloudflare WARP uninstall was cancelled by user".to_string()
                    } else {
                        "Удаление Cloudflare WARP отменено пользователем".to_string()
                    });
                }
                log("warn", format!("[WARP] msiexec /x exit code {code}"));
            }
        }
    }

    log(
        "info",
        loc(
            "[WARP] Удаление клиента через winget (Cloudflare.Warp)…",
            "[WARP] Uninstalling client via winget (Cloudflare.Warp)…",
        )
        .to_string(),
    );
    let mut winget_cmd = Command::new("winget");
    #[cfg(windows)]
    winget_cmd.creation_flags(CREATE_NO_WINDOW);
    winget_cmd.stdin(std::process::Stdio::null());
    winget_cmd.args([
        "uninstall",
        "--id",
        "Cloudflare.Warp",
        "--exact",
        "--silent",
        "--accept-source-agreements",
        "--disable-interactivity",
    ]);

    if let Ok(Ok(out)) = tokio::time::timeout(WARP_INSTALL_TIMEOUT, winget_cmd.output()).await {
        if out.status.success() || detect_warp_cli().is_none() {
            return Ok(());
        }
        let err_snip = String::from_utf8_lossy(&out.stderr);
        if !err_snip.trim().is_empty() {
            log("warn", format!("[WARP] winget uninstall: {}", err_snip.trim()));
        }
    }

    if detect_warp_cli().is_none() {
        Ok(())
    } else {
        Err(if is_english() {
            "Failed to uninstall Cloudflare WARP (cancelled or insufficient permissions)".to_string()
        } else {
            "Не удалось удалить Cloudflare WARP (отмена или недостаточно прав)".to_string()
        })
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct ParsedWarpStats {
    pub colo: Option<String>,
    pub protocol: Option<String>,
    pub latency_ms: Option<u32>,
    pub loss_pct: Option<f32>,
}

pub fn parse_warp_status_output(output: &str) -> (WarpConnectionState, bool, Option<String>) {
    let mut state = WarpConnectionState::Disconnected;
    let mut registered = true;
    let mut reason: Option<String> = None;

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Status update:") {
            let val = rest.trim().to_ascii_lowercase();
            state = if val.starts_with("connected") {
                WarpConnectionState::Connected
            } else if val.starts_with("connecting") {
                WarpConnectionState::Connecting
            } else if val.starts_with("disconnected") || val.starts_with("unable") {
                WarpConnectionState::Disconnected
            } else {
                WarpConnectionState::Error
            };
        } else if let Some(rest) = line.strip_prefix("Reason:") {
            let r = rest.trim();
            if r.contains("Registration Missing") || r.contains("Missing registration") {
                registered = false;
            }
            if !r.is_empty() {
                reason = Some(r.to_string());
            }
        } else if line.contains("Missing registration") || line.contains("Registration Missing") {
            registered = false;
        }
    }

    (state, registered, reason)
}

pub fn parse_warp_tunnel_stats(output: &str) -> ParsedWarpStats {
    let mut stats = ParsedWarpStats::default();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("Colo:") {
            let token = rest.split_whitespace().next().unwrap_or("").trim();
            if !token.is_empty() {
                stats.colo = Some(token.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Tunnel Protocol:") {
            let val = rest.trim();
            if !val.is_empty() {
                stats.protocol = Some(val.to_string());
            }
        } else if let Some(rest) = line.strip_prefix("Estimated latency:") {
            let digits: String = rest
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(ms) = digits.parse::<u32>() {
                stats.latency_ms = Some(ms);
            }
        } else if let Some(rest) = line.strip_prefix("Estimated loss:") {
            let num = rest.trim().trim_end_matches('%').trim();
            if let Ok(pct) = num.parse::<f32>() {
                stats.loss_pct = Some(pct);
            }
        }
    }
    stats
}

fn is_covered_by_ru_wildcards(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_lowercase();
    d == "ru"
        || d.ends_with(".ru")
        || d == "su"
        || d.ends_with(".su")
        || d == "xn--p1ai"
        || d.ends_with(".xn--p1ai")
        || d == "рф"
        || d.ends_with(".рф")
}

fn is_protected_warp_control_domain(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    d == "cloudflareclient.com"
        || d.ends_with(".cloudflareclient.com")
        || d == "cloudflare-dns.com"
        || d.ends_with(".cloudflare-dns.com")
}

fn normalize_warp_host(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_lowercase();
    if cleaned.is_empty() || cleaned.contains('/') || cleaned.contains(' ') || !cleaned.contains('.')
    {
        return None;
    }
    Some(cleaned)
}

pub fn collect_warp_exclude_rules(cfg: &AppConfig) -> (Vec<String>, Vec<String>) {
    if cfg.warp_routing_mode == WarpRoutingMode::AllTraffic {
        return (Vec::new(), Vec::new());
    }

    let mut hosts: Vec<String> = Vec::new();
    let mut seen_hosts: HashSet<String> = HashSet::new();

    if cfg.warp_exclude_ru_tlds {
        for &mask in RU_TLD_WILDCARDS {
            if seen_hosts.insert(mask.to_string()) {
                hosts.push(mask.to_string());
            }
        }
    }

    let mut extra_hosts = 0usize;
    let mut push_domain = |raw: &str| {
        if extra_hosts >= MAX_WARP_EXTRA_HOSTS {
            return;
        }
        let Some(dom) = normalize_warp_host(raw) else {
            return;
        };
        if is_protected_warp_control_domain(&dom) {
            return;
        }
        if cfg.warp_exclude_ru_tlds && is_covered_by_ru_wildcards(&dom) {
            return;
        }
        if seen_hosts.insert(dom.clone()) {
            hosts.push(dom);
            extra_hosts += 1;
        }
    };

    if cfg.user_exclude_enabled {
        let disabled_user_groups: HashSet<&str> = cfg
            .user_site_groups
            .iter()
            .filter(|g| !g.enabled && g.list_kind == SiteListKind::Exclude)
            .map(|g| g.id.as_str())
            .collect();
        for entry in &cfg.user_sites {
            if entry.enabled && entry.list_kind == SiteListKind::Exclude {
                if let Some(ref gid) = entry.group_id {
                    if disabled_user_groups.contains(gid.as_str()) {
                        continue;
                    }
                }
                push_domain(&entry.domain);
                for rel in &entry.related_domains {
                    push_domain(rel);
                }
            }
        }
    }

    for group in &cfg.site_groups {
        if group.enabled && group.list_kind == SiteListKind::Exclude {
            for d in &group.domains {
                push_domain(d);
            }
            for sub in &group.subgroups {
                if sub.enabled {
                    for d in &sub.domains {
                        push_domain(d);
                    }
                }
            }
        }
    }

    let mut ips: Vec<String> = Vec::new();
    let mut seen_ips: HashSet<String> = HashSet::new();
    const WARP_DEFAULT_LOCAL_CIDRS: &[&str] = &[
        "127.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ];
    let mut push_ip = |raw: &str| {
        if ips.len() >= MAX_WARP_EXTRA_IPS {
            return;
        }
        let s = raw.trim().to_string();
        if s.is_empty() || WARP_DEFAULT_LOCAL_CIDRS.contains(&s.as_str()) {
            return;
        }
        if seen_ips.insert(s.clone()) {
            ips.push(s);
        }
    };

    for rule in &cfg.ip_rules {
        if rule.enabled && rule.list_kind == SiteListKind::Exclude {
            push_ip(&rule.cidr);
        }
    }
    for group in &cfg.ip_groups {
        if group.enabled && group.list_kind == SiteListKind::Exclude {
            for sub in &group.subgroups {
                if sub.enabled {
                    push_ip(&sub.cidr);
                }
            }
        }
    }

    (hosts, ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{create_user_site_entry, IpRuleEntry};

    #[test]
    fn parse_status_connected_and_missing_registration() {
        let (st, reg, reason) = parse_warp_status_output("Status update: Connected\nNetwork: healthy");
        assert_eq!(st, WarpConnectionState::Connected);
        assert!(reg);
        assert!(reason.is_none());

        let (st2, reg2, reason2) = parse_warp_status_output(
            "Status update: Unable\nReason: Registration Missing due to: Daemon Startup",
        );
        assert_eq!(st2, WarpConnectionState::Disconnected);
        assert!(!reg2);
        assert!(reason2.unwrap().contains("Registration Missing"));
    }

    #[test]
    fn parse_tunnel_stats_extracts_fields() {
        let sample = "\
Status update: Connected
Tunnel Protocol: MASQUE (HTTPS via TCP)
Estimated latency: 20ms
Estimated loss: 0.11%
Colo: DME (903f61)
";
        let stats = parse_warp_tunnel_stats(sample);
        assert_eq!(stats.colo.as_deref(), Some("DME"));
        assert_eq!(stats.protocol.as_deref(), Some("MASQUE (HTTPS via TCP)"));
        assert_eq!(stats.latency_ms, Some(20));
        assert_eq!(stats.loss_pct, Some(0.11));
    }

    #[test]
    fn detects_daemon_stopped_error_strings() {
        assert!(is_daemon_stopped_error(
            "Unable to connect to the CloudflareWARP daemon: Не удается найти указанный файл. (os error 2)"
        ));
        assert!(is_daemon_stopped_error("Maybe the daemon is not running?"));
        assert!(!is_daemon_stopped_error("Registration Missing"));
        assert!(is_post_handshake_stage("Performing connectivity checks"));
        assert!(is_post_handshake_stage("Initializing tunnel interface"));
        assert!(!is_post_handshake_stage("Performing happy eyeballs to 162.159.198.2:443"));
        assert!(is_happy_eyeballs_failure_reason("Happy Eyeballs Failed"));
        assert!(is_retryable_warp_connect_reason("Happy Eyeballs Failed"));
        assert!(is_retryable_warp_connect_reason("Connection timed out"));
        assert!(!is_retryable_warp_connect_reason("Registration Missing"));

        let parsed = parse_warp_excluded_hosts(
            "Excluded hosts:\n  *.ru (CLI exclude)\n  vk.com (CLI exclude)\n",
        );
        assert!(parsed.contains("*.ru"));
        assert!(parsed.contains("vk.com"));
        assert_eq!(parsed.len(), 2);
        assert!(parse_warp_excluded_hosts("Excluded hosts:\n  No excluded hosts\n").is_empty());
        assert!(is_include_split_tunnel_output("Included hosts:\n  example.com\n"));
        assert!(!is_include_split_tunnel_output("Excluded hosts:\n  *.ru\n"));
        assert!(is_non_error_reason("Manual"));
        assert!(!is_non_error_reason("Performing connectivity checks"));
        assert!(is_outdated_cli_error("error: unrecognized subcommand 'registration'"));
        assert!(is_msi_success(Some(0)));
        assert!(is_msi_success(Some(3010)));
        assert!(!is_msi_success(Some(1602)));

        let cli_ips = parse_warp_cli_excluded_ips(
            "Excluded IPs:\n  10.0.0.0/8 (Default)\n  198.51.100.0/24 (CLI exclude)\n",
        );
        assert_eq!(cli_ips.len(), 1);
        assert!(cli_ips.contains("198.51.100.0/24"));
    }

    #[test]
    fn collect_excludes_respects_mode_and_ru_wildcards() {
        let mut cfg = AppConfig {
            warp_routing_mode: WarpRoutingMode::AllTraffic,
            ..Default::default()
        };
        let (h_all, ip_all) = collect_warp_exclude_rules(&cfg);
        assert!(h_all.is_empty());
        assert!(ip_all.is_empty());

        cfg.warp_routing_mode = WarpRoutingMode::OpenwayExcludes;
        cfg.warp_exclude_ru_tlds = true;
        cfg.user_sites.push(
            create_user_site_entry("sberbank.ru", None, SiteListKind::Exclude).unwrap(),
        );
        cfg.user_sites.push(
            create_user_site_entry("my-bank.example.com", None, SiteListKind::Exclude).unwrap(),
        );
        cfg.ip_rules.push(IpRuleEntry {
            id: "ip-1".to_string(),
            cidr: "198.51.100.0/24".to_string(),
            label: String::new(),
            enabled: true,
            list_kind: SiteListKind::Exclude,
        });

        let (hosts, ips) = collect_warp_exclude_rules(&cfg);
        assert!(hosts.contains(&"*.ru".to_string()));
        assert!(hosts.contains(&"*.su".to_string()));
        assert!(hosts.contains(&"*.xn--p1ai".to_string()));
        assert!(!hosts.contains(&"*.рф".to_string()));
        assert!(!hosts.contains(&"sberbank.ru".to_string()));
        assert!(hosts.contains(&"my-bank.example.com".to_string()));
        assert_eq!(ips, vec!["198.51.100.0/24".to_string()]);

        cfg.warp_exclude_ru_tlds = false;
        let (hosts_no_ru, _) = collect_warp_exclude_rules(&cfg);
        assert!(!hosts_no_ru.contains(&"*.ru".to_string()));
        assert!(hosts_no_ru.contains(&"sberbank.ru".to_string()));
        assert!(hosts_no_ru.contains(&"gosuslugi.ru".to_string()));
    }
}
