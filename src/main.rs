#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod benchmark;
mod config;
mod diagnostics;
mod driver;
mod ecosystem;
mod engine;
mod hosts;
mod service;
mod sources;
mod tg_proxy;
mod updater;
mod warp;

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::window::Color;
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry};
use tokio::sync::Mutex;
use uuid::Uuid;

use benchmark::{
    cancel_service_tune, extract_service_results_from_probes, is_strategy_test_busy,
    probe_services_with_warp, run_strategy_benchmark, test_single_strategy, tune_service_strategy,
    BenchmarkSummary, ServiceProbeResult, ServiceTuneResult, SingleStrategyTestResult,
};
use config::{
    apply_hub_sync, build_profile_backup, create_user_site_entry, find_adblock_domain_coverage,
    find_domain_coverage, is_valid_route_override_key, load_config, parse_bulk_exact_domains,
    parse_bulk_site_inputs, parse_exact_domain, parse_profile_backup_json, parse_site_input,
    sanitize_user_settings, save_config, AdBlockCoverageInfo, AdBlockSource, AdBlockUserRule,
    AppConfig, CloseAction, ExternalSource, IpRuleEntry, ProbeTarget, ProfileSummary,
    ServiceRouteOverride, SiteListKind, SitePreviewResponse, SourceKind, StartInTrayMode,
    UserSiteEntry,
};
use diagnostics::{
    detect_active_vpn, disable_user_wininet_proxy, has_user_wininet_proxy, inspect_hosts_file,
    inspect_windows_up_vpn_adapters, run_diagnostics, strip_managed_warp_from_vpn_status,
    DiagnosticsReport, HostsResetResult, HostsStatus, VpnStatus,
};
use driver::{check_driver_status, DriverStatus};
use ecosystem::{
    is_english, is_foidy_hub_installed, loc, read_hub_sync_fast, set_current_language,
    HubSyncFastPayload,
};
use updater::{
    apply_update_and_relaunch, check_app_update, download_update_file, AppUpdateInfo,
    CURRENT_APP_VERSION,
};
use engine::matcher::is_valid_cidr_string;
use engine::{EngineSnapshot, LogEntry, RecentDomainEntry};
use hosts::{
    apply_hosts_from_staged_file, build_hosts_editor_state, build_hosts_file_content,
    fetch_hosts_source, validate_and_sanitize_custom_entry, HostsApplyPayload, HostsApplyResult,
    HostsEditorState, HostsSourceFetchResult,
};
use service::{EngineBridge, ServiceStatusInfo};
use sources::{
    delete_adblock_source_cache, delete_external_source_cache, load_external_source_cache_arc,
    reconcile_source_against_config, save_external_source_cache, sync_adblock_source,
    sync_external_source,
};
use tg_proxy::{TgProxyManager, TgProxySnapshot};
use warp::{WarpConnectionState, WarpManager, WarpSnapshot};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DriverInstallEvent {
    installing: bool,
    installed: bool,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VpnAutoPauseEvent {
    paused: bool,
    vpns: Vec<String>,
}

struct TrayHandles {
    status_item: MenuItem<Wry>,
    open_item: MenuItem<Wry>,
    toggle_bypass_item: MenuItem<Wry>,
    game_filter_item: CheckMenuItem<Wry>,
    tg_proxy_item: CheckMenuItem<Wry>,
    warp_item: CheckMenuItem<Wry>,
    quit_item: MenuItem<Wry>,
    tray_icon: TrayIcon<Wry>,
    icon_base: Option<tauri::image::Image<'static>>,
    icon_active: Option<tauri::image::Image<'static>>,
    icon_paused: Option<tauri::image::Image<'static>>,
    last_icon_state: u8,
}

const TRAY_ICON_SIZE: u32 = 32;

fn downsample_rgba_to(rgba: &[u8], width: u32, height: u32, target: u32) -> (Vec<u8>, u32, u32) {
    if width <= target
        || height <= target
        || target == 0
        || rgba.len() < (width as usize) * (height as usize) * 4
    {
        return (rgba.to_vec(), width, height);
    }
    let out_w = target;
    let out_h = target;
    let mut out = vec![0u8; (out_w as usize) * (out_h as usize) * 4];
    for y in 0..out_h {
        let sy0 = ((y as u64) * (height as u64) / (out_h as u64)) as u32;
        let sy1 = ((((y + 1) as u64) * (height as u64) / (out_h as u64)) as u32)
            .max(sy0 + 1)
            .min(height);
        for x in 0..out_w {
            let sx0 = ((x as u64) * (width as u64) / (out_w as u64)) as u32;
            let sx1 = ((((x + 1) as u64) * (width as u64) / (out_w as u64)) as u32)
                .max(sx0 + 1)
                .min(width);
            let mut r_sum: u64 = 0;
            let mut g_sum: u64 = 0;
            let mut b_sum: u64 = 0;
            let mut a_sum: u64 = 0;
            let mut count: u64 = 0;
            for sy in sy0..sy1 {
                let row_off = (sy as usize) * (width as usize);
                for sx in sx0..sx1 {
                    let i = (row_off + (sx as usize)) * 4;
                    let a = rgba[i + 3] as u64;
                    r_sum += (rgba[i] as u64) * a;
                    g_sum += (rgba[i + 1] as u64) * a;
                    b_sum += (rgba[i + 2] as u64) * a;
                    a_sum += a;
                    count += 1;
                }
            }
            let dst = ((y as usize) * (out_w as usize) + (x as usize)) * 4;
            if a_sum > 0 && count > 0 {
                out[dst] = ((r_sum + a_sum / 2) / a_sum).min(255) as u8;
                out[dst + 1] = ((g_sum + a_sum / 2) / a_sum).min(255) as u8;
                out[dst + 2] = ((b_sum + a_sum / 2) / a_sum).min(255) as u8;
                out[dst + 3] = ((a_sum + count / 2) / count).min(255) as u8;
            }
        }
    }
    (out, out_w, out_h)
}

fn render_tray_icon_with_dot(
    rgba: &[u8],
    width: u32,
    height: u32,
    dot_rgb: [u8; 3],
) -> Vec<u8> {
    let mut out = rgba.to_vec();
    if width < 8 || height < 8 || out.len() < (width as usize) * (height as usize) * 4 {
        return out;
    }
    let w = width as f32;
    let h = height as f32;
    let size = w.min(h);
    let cx = w - size * 0.24;
    let cy = h - size * 0.24;
    let inner_r = (size * 0.185).max(2.5);
    let ring_r = (size * 0.245).max(inner_r + 1.2);
    let ring_rgb: [f32; 3] = [17.0, 19.0, 24.0];

    let min_x = (cx - ring_r - 1.5).floor().max(0.0) as u32;
    let max_x = (cx + ring_r + 1.5).ceil().min(w - 1.0) as u32;
    let min_y = (cy - ring_r - 1.5).floor().max(0.0) as u32;
    let max_y = (cy + ring_r + 1.5).ceil().min(h - 1.0) as u32;

    for y in min_y..=max_y {
        for x in min_x..=max_x {
            let dx = x as f32 + 0.5 - cx;
            let dy = y as f32 + 0.5 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let ring_cov = (ring_r + 0.5 - dist).clamp(0.0, 1.0);
            if ring_cov <= 0.0 {
                continue;
            }
            let dot_cov = (inner_r + 0.5 - dist).clamp(0.0, 1.0);
            let src_r = ring_rgb[0] * (1.0 - dot_cov) + dot_rgb[0] as f32 * dot_cov;
            let src_g = ring_rgb[1] * (1.0 - dot_cov) + dot_rgb[1] as f32 * dot_cov;
            let src_b = ring_rgb[2] * (1.0 - dot_cov) + dot_rgb[2] as f32 * dot_cov;

            let idx = ((y as usize) * (width as usize) + (x as usize)) * 4;
            let dst_a = out[idx + 3] as f32 / 255.0;
            let out_a = ring_cov + dst_a * (1.0 - ring_cov);
            if out_a > 0.0 {
                let blend = |src: f32, dst: u8| -> u8 {
                    let v = (src * ring_cov + dst as f32 * dst_a * (1.0 - ring_cov)) / out_a;
                    v.round().clamp(0.0, 255.0) as u8
                };
                out[idx] = blend(src_r, out[idx]);
                out[idx + 1] = blend(src_g, out[idx + 1]);
                out[idx + 2] = blend(src_b, out[idx + 2]);
                out[idx + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    out
}

#[cfg(windows)]
fn register_windows_network_change_notify(notify: Arc<tokio::sync::Notify>) -> bool {
    use std::ffi::c_void;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::IpHelper::{
        NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    };
    use windows::Win32::Networking::WinSock::AF_UNSPEC;

    unsafe extern "system" fn on_ip_interface_change(
        ctx: *const c_void,
        _row: *const MIB_IPINTERFACE_ROW,
        _nt: MIB_NOTIFICATION_TYPE,
    ) {
        if !ctx.is_null() {
            let n = &*(ctx as *const tokio::sync::Notify);
            n.notify_one();
        }
    }

    let raw_ctx = Arc::into_raw(notify) as *const c_void;
    let mut handle = HANDLE::default();
    let res = unsafe {
        NotifyIpInterfaceChange(
            AF_UNSPEC,
            Some(on_ip_interface_change),
            Some(raw_ctx),
            false,
            &mut handle,
        )
    };
    if res.is_err() {
        unsafe {
            let _ = Arc::from_raw(raw_ctx as *const tokio::sync::Notify);
        }
        false
    } else {
        true
    }
}

#[cfg(not(windows))]
fn register_windows_network_change_notify(_notify: Arc<tokio::sync::Notify>) -> bool {
    false
}

#[derive(Debug, Clone, Copy)]
struct SavedWindowBounds {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    maximized: bool,
}

struct AppState {
    config: Mutex<AppConfig>,
    engine: Arc<EngineBridge>,
    tg_proxy: Arc<TgProxyManager>,
    warp: Arc<WarpManager>,
    warp_toggle_lock: Mutex<()>,
    driver_installing: Arc<AtomicBool>,
    vpn_auto_paused: AtomicBool,
    bypass_paused_by_warp: AtomicBool,
    pending_warp_action: std::sync::Mutex<Option<String>>,
    adblock_configured_rules: AtomicUsize,
    tray: std::sync::Mutex<Option<TrayHandles>>,
    saved_window_bounds: std::sync::Mutex<Option<SavedWindowBounds>>,
    last_active_tab: std::sync::Mutex<String>,
    ui_theme_dark: AtomicBool,
    ui_theme_hc: AtomicBool,
    ui_theme_oled: AtomicBool,
    close_to_tray: AtomicBool,
    last_update_info: std::sync::Mutex<Option<AppUpdateInfo>>,
    pending_import_profile_path: std::sync::Mutex<Option<std::path::PathBuf>>,
}

fn sync_window_atomics_from_config(state: &AppState, cfg: &AppConfig) {
    state
        .ui_theme_dark
        .store(cfg.theme_mode != "light", Ordering::SeqCst);
    state.ui_theme_hc.store(cfg.high_contrast, Ordering::SeqCst);
    state
        .ui_theme_oled
        .store(cfg.theme == "oled", Ordering::SeqCst);
    state.close_to_tray.store(
        cfg.close_action == CloseAction::MinimizeToTray,
        Ordering::SeqCst,
    );
}

fn refresh_adblock_configured_rules(state: &AppState, cfg: &AppConfig) {
    let count = engine::matcher::AdBlockMatcher::count_configured_rules(cfg);
    state
        .adblock_configured_rules
        .store(count, Ordering::Relaxed);
}

struct TrayLabels {
    status: &'static str,
    open: &'static str,
    toggle_bypass: &'static str,
    game_filter: &'static str,
    tg_proxy: &'static str,
    warp: &'static str,
    quit: &'static str,
    tooltip: &'static str,
}

fn tray_labels(running: bool, is_en: bool) -> TrayLabels {
    if is_en {
        TrayLabels {
            status: if running {
                "Status: Bypass Active"
            } else {
                "Status: Bypass Off"
            },
            open: "Open Foidy OpenWay",
            toggle_bypass: if running {
                "Disable Bypass"
            } else {
                "Enable Bypass"
            },
            game_filter: "Game Filter",
            tg_proxy: "Telegram Desktop Proxy",
            warp: "Cloudflare WARP",
            quit: "Quit",
            tooltip: if running {
                "Foidy OpenWay – Bypass Active"
            } else {
                "Foidy OpenWay – Bypass Off"
            },
        }
    } else {
        TrayLabels {
            status: if running {
                "Статус: Обход включён"
            } else {
                "Статус: Обход выключен"
            },
            open: "Открыть Foidy OpenWay",
            toggle_bypass: if running {
                "Выключить обход"
            } else {
                "Включить обход"
            },
            game_filter: "Игровой фильтр",
            tg_proxy: "Прокси для Telegram Desktop",
            warp: "Cloudflare WARP",
            quit: "Выход",
            tooltip: if running {
                "Foidy OpenWay – Обход включён"
            } else {
                "Foidy OpenWay – Обход выключен"
            },
        }
    }
}

fn sync_tray_ui(state: &AppState, cfg: &AppConfig) {
    let running = state.engine.is_running();
    let warp_connected = state.warp.is_connected_cached();
    let vpn_paused = !running && state.vpn_auto_paused.load(Ordering::Relaxed);
    let en = cfg.language == "en";
    let labels = tray_labels(running, en);
    let tooltip = if warp_connected && !running {
        "Foidy OpenWay – Cloudflare WARP"
    } else if vpn_paused {
        if en {
            "Foidy OpenWay – Paused (VPN)"
        } else {
            "Foidy OpenWay – Пауза (VPN)"
        }
    } else {
        labels.tooltip
    };
    let status_text = if warp_connected && !running {
        if en {
            "Status: Cloudflare WARP Active"
        } else {
            "Статус: Cloudflare WARP активен"
        }
    } else if vpn_paused {
        if en {
            "Status: Paused (VPN)"
        } else {
            "Статус: Пауза (VPN)"
        }
    } else {
        labels.status
    };
    let desired_icon_state: u8 = if !cfg.show_tray_status_icon {
        0
    } else if running || warp_connected {
        1
    } else if vpn_paused {
        2
    } else {
        0
    };
    if let Ok(mut guard) = state.tray.lock() {
        if let Some(ref mut handles) = *guard {
            let _ = handles.status_item.set_text(status_text);
            let _ = handles.open_item.set_text(labels.open);
            let _ = handles.toggle_bypass_item.set_text(labels.toggle_bypass);
            let _ = handles.toggle_bypass_item.set_enabled(!warp_connected);
            let _ = handles.game_filter_item.set_text(labels.game_filter);
            let _ = handles.tg_proxy_item.set_text(labels.tg_proxy);
            let _ = handles.warp_item.set_text(labels.warp);
            let _ = handles.quit_item.set_text(labels.quit);
            let _ = handles.game_filter_item.set_checked(cfg.game_filter_enabled);
            let _ = handles.tg_proxy_item.set_checked(cfg.tg_proxy_enabled);
            let _ = handles.warp_item.set_checked(warp_connected);
            let _ = handles.tray_icon.set_tooltip(Some(tooltip));
            if handles.last_icon_state != desired_icon_state {
                if desired_icon_state == 1 && handles.icon_active.is_none() {
                    if let Some(ref base) = handles.icon_base {
                        let w = base.width();
                        let h = base.height();
                        handles.icon_active = Some(tauri::image::Image::new_owned(
                            render_tray_icon_with_dot(base.rgba(), w, h, [34, 197, 94]),
                            w,
                            h,
                        ));
                    }
                } else if desired_icon_state == 2 && handles.icon_paused.is_none() {
                    if let Some(ref base) = handles.icon_base {
                        let w = base.width();
                        let h = base.height();
                        handles.icon_paused = Some(tauri::image::Image::new_owned(
                            render_tray_icon_with_dot(base.rgba(), w, h, [245, 158, 11]),
                            w,
                            h,
                        ));
                    }
                }
                let target_icon = match desired_icon_state {
                    1 => handles.icon_active.as_ref().or(handles.icon_base.as_ref()),
                    2 => handles.icon_paused.as_ref().or(handles.icon_base.as_ref()),
                    _ => handles.icon_base.as_ref(),
                };
                if let Some(icon) = target_icon {
                    let _ = handles.tray_icon.set_icon(Some(icon.clone()));
                }
                handles.last_icon_state = desired_icon_state;
            }
        }
    }
}

static JUST_UPDATED: AtomicBool = AtomicBool::new(false);
static START_HIDDEN_IN_TRAY: AtomicBool = AtomicBool::new(false);
static ALLOW_APP_EXIT: AtomicBool = AtomicBool::new(false);
static APP_UPDATE_INSTALLING: AtomicBool = AtomicBool::new(false);
static MAIN_WINDOW_CREATING: AtomicBool = AtomicBool::new(false);
static WEBVIEW_UNLOAD_GEN: AtomicU64 = AtomicU64::new(0);

const TRAY_WEBVIEW_UNLOAD_DELAY_SECS: u64 = 20;
const TRAY_WEBVIEW_UNLOAD_RETRY_SECS: u64 = 15;

#[cfg(windows)]
fn configure_webview2_environment() {
    if std::env::var_os("WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS").is_none() {
        std::env::set_var(
            "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
            concat!(
                "--disable-webgl ",
                "--disable-webgl2 ",
                "--renderer-process-limit=1 ",
                "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,",
                "Translate,OptimizationHints,MediaRouter,InterestFeedContentSuggestions,",
                "AutofillServerCommunication,HeavyAdIntervention ",
                "--disable-background-networking ",
                "--disable-component-update ",
                "--disable-extensions ",
                "--disable-sync ",
                "--disable-default-apps ",
                "--disable-spell-checking ",
                "--disable-speech-api ",
                "--no-pings ",
                "--disable-breakpad ",
                "--disk-cache-size=1048576 ",
                "--media-cache-size=1048576 ",
                "--js-flags=\"--max-old-space-size=32 --optimize-for-size\""
            ),
        );
    }
}

#[cfg(not(windows))]
fn configure_webview2_environment() {}

#[cfg(windows)]
static SINGLE_INSTANCE_MUTEX: std::sync::Mutex<Option<isize>> = std::sync::Mutex::new(None);

#[cfg(windows)]
fn acquire_named_app_mutex() {
    use windows::core::PCWSTR;
    use windows::Win32::System::Threading::CreateMutexW;

    let name = crate::ecosystem::to_wide("FoidyOpenWay_Rust_SingleInstance");
    unsafe {
        if let Ok(handle) = CreateMutexW(None, false, PCWSTR(name.as_ptr())) {
            if !handle.is_invalid() {
                if let Ok(mut guard) = SINGLE_INSTANCE_MUTEX.lock() {
                    *guard = Some(handle.0 as isize);
                }
            }
        }
    }
}

#[cfg(windows)]
fn release_named_app_mutex() {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    if let Ok(mut guard) = SINGLE_INSTANCE_MUTEX.lock() {
        if let Some(raw) = guard.take() {
            unsafe {
                let _ = CloseHandle(HANDLE(raw as *mut std::ffi::c_void));
            }
        }
    }
}

#[cfg(not(windows))]
fn acquire_named_app_mutex() {}

#[cfg(not(windows))]
fn release_named_app_mutex() {}

#[cfg(windows)]
fn is_windows_11() -> bool {
    #[repr(C)]
    struct OsVersionInfoExW {
        dw_os_version_info_size: u32,
        dw_major_version: u32,
        dw_minor_version: u32,
        dw_build_number: u32,
        dw_platform_id: u32,
        sz_csd_version: [u16; 128],
        w_service_pack_major: u16,
        w_service_pack_minor: u16,
        w_suite_mask: u16,
        w_product_type: u8,
        w_reserved: u8,
    }

    extern "system" {
        fn RtlGetVersion(info: *mut OsVersionInfoExW) -> u32;
    }

    unsafe {
        let mut info = std::mem::zeroed::<OsVersionInfoExW>();
        info.dw_os_version_info_size = std::mem::size_of::<OsVersionInfoExW>() as u32;
        if RtlGetVersion(&mut info) == 0 {
            return info.dw_build_number >= 22000;
        }
    }
    false
}

#[cfg(not(windows))]
fn is_windows_11() -> bool {
    false
}

#[cfg(windows)]
fn apply_window_effects(window: &tauri::WebviewWindow, is_dark: bool, high_contrast: bool) {
    if let Ok(hwnd_raw) = window.hwnd() {
        use windows::Win32::Foundation::HWND;
        use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWINDOWATTRIBUTE};

        let hwnd = HWND(hwnd_raw.0 as _);
        let dark: i32 = if is_dark { 1 } else { 0 };

        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWINDOWATTRIBUTE(20),
                &dark as *const _ as _,
                std::mem::size_of::<i32>() as u32,
            );
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWINDOWATTRIBUTE(19),
                &dark as *const _ as _,
                std::mem::size_of::<i32>() as u32,
            );
        }

        if is_windows_11() {
            let round: u32 = 2;
            unsafe {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWINDOWATTRIBUTE(33),
                    &round as *const _ as _,
                    std::mem::size_of::<u32>() as u32,
                );
            }

            let border_color: u32 = if is_dark && high_contrast {
                0x00A0_A0A0
            } else if is_dark {
                0x0033_3333
            } else {
                0x00D0_D0D0
            };
            unsafe {
                let _ = DwmSetWindowAttribute(
                    hwnd,
                    DWMWINDOWATTRIBUTE(34),
                    &border_color as *const _ as _,
                    std::mem::size_of::<u32>() as u32,
                );
            }
        }
    }
}

#[cfg(not(windows))]
fn apply_window_effects(_window: &tauri::WebviewWindow, _is_dark: bool, _high_contrast: bool) {}

#[cfg(windows)]
fn apply_native_window_icon(window: &tauri::WebviewWindow) {
    if let Ok(hwnd_raw) = window.hwnd() {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, WPARAM};
        use windows::Win32::System::LibraryLoader::GetModuleHandleW;
        use windows::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, LoadImageW, SendMessageW, ICON_BIG, ICON_SMALL, IMAGE_ICON,
            LR_SHARED, SM_CXICON, SM_CXSMICON, SM_CYICON, SM_CYSMICON, WM_SETICON,
        };

        const APP_ICON_RESOURCE_ID: u16 = 32512;
        let hwnd = HWND(hwnd_raw.0 as _);
        let res_id = PCWSTR(APP_ICON_RESOURCE_ID as usize as *const u16);

        unsafe {
            let Ok(module) = GetModuleHandleW(None) else {
                return;
            };
            let hinst: HINSTANCE = module.into();

            let sm_w = match GetSystemMetrics(SM_CXSMICON) {
                n if n > 0 => n,
                _ => 16,
            };
            let sm_h = match GetSystemMetrics(SM_CYSMICON) {
                n if n > 0 => n,
                _ => 16,
            };
            let big_w = match GetSystemMetrics(SM_CXICON) {
                n if n > 0 => n,
                _ => 32,
            };
            let big_h = match GetSystemMetrics(SM_CYICON) {
                n if n > 0 => n,
                _ => 32,
            };

            if let Ok(hicon_sm) = LoadImageW(hinst, res_id, IMAGE_ICON, sm_w, sm_h, LR_SHARED) {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    WPARAM(ICON_SMALL as usize),
                    LPARAM(hicon_sm.0 as isize),
                );
            }
            if let Ok(hicon_big) = LoadImageW(hinst, res_id, IMAGE_ICON, big_w, big_h, LR_SHARED) {
                let _ = SendMessageW(
                    hwnd,
                    WM_SETICON,
                    WPARAM(ICON_BIG as usize),
                    LPARAM(hicon_big.0 as isize),
                );
            }
        }
    }
}

#[cfg(not(windows))]
fn apply_native_window_icon(_window: &tauri::WebviewWindow) {}

#[cfg(windows)]
fn harden_webview(window: &tauri::WebviewWindow, is_dark: bool, is_oled: bool) {
    let _ = window.with_webview(move |wv| {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2Controller2, ICoreWebView2Settings3, ICoreWebView2Settings6,
            ICoreWebView2_19, COREWEBVIEW2_COLOR,
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
        };
        use windows_core::Interface;

        unsafe {
            let controller = wv.controller();
            if let Ok(c2) = controller.cast::<ICoreWebView2Controller2>() {
                let color = if is_dark && is_oled {
                    COREWEBVIEW2_COLOR {
                        A: 255,
                        R: 0,
                        G: 0,
                        B: 0,
                    }
                } else if is_dark {
                    COREWEBVIEW2_COLOR {
                        A: 255,
                        R: 25,
                        G: 25,
                        B: 25,
                    }
                } else {
                    COREWEBVIEW2_COLOR {
                        A: 255,
                        R: 255,
                        G: 255,
                        B: 255,
                    }
                };
                let _ = c2.SetDefaultBackgroundColor(color);
            }

            if let Ok(core) = controller.CoreWebView2() {
                if let Ok(core19) = core.cast::<ICoreWebView2_19>() {
                    let _ = core19
                        .SetMemoryUsageTargetLevel(COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW);
                }
                if let Ok(settings) = core.Settings() {
                    let _ = settings.SetAreDefaultContextMenusEnabled(false);
                    let _ = settings.SetIsStatusBarEnabled(false);
                    #[cfg(not(debug_assertions))]
                    let _ = settings.SetAreDevToolsEnabled(false);
                    let _ = settings.SetIsZoomControlEnabled(false);
                    if let Ok(s3) = settings.cast::<ICoreWebView2Settings3>() {
                        let _ = s3.SetAreBrowserAcceleratorKeysEnabled(false);
                    }
                    if let Ok(s6) = settings.cast::<ICoreWebView2Settings6>() {
                        let _ = s6.SetIsSwipeNavigationEnabled(false);
                    }
                }
            }
        }
    });
}

#[cfg(not(windows))]
fn harden_webview(_window: &tauri::WebviewWindow, _is_dark: bool, _is_oled: bool) {}

#[cfg(windows)]
fn suspend_webview(window: &tauri::WebviewWindow) {
    let _ = window.with_webview(|wv| {
        use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_3;
        use webview2_com::TrySuspendCompletedHandler;
        use windows_core::Interface;

        unsafe {
            if let Ok(core) = wv.controller().CoreWebView2() {
                if let Ok(core3) = core.cast::<ICoreWebView2_3>() {
                    let handler = TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
                    let _ = core3.TrySuspend(&handler);
                }
            }
        }
    });
}

#[cfg(not(windows))]
fn suspend_webview(_window: &tauri::WebviewWindow) {}

#[cfg(windows)]
fn resume_webview(window: &tauri::WebviewWindow) {
    let _ = window.with_webview(|wv| {
        use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_3;
        use windows_core::Interface;

        unsafe {
            if let Ok(core) = wv.controller().CoreWebView2() {
                if let Ok(core3) = core.cast::<ICoreWebView2_3>() {
                    let _ = core3.Resume();
                }
            }
        }
    });
}

#[cfg(not(windows))]
fn resume_webview(_window: &tauri::WebviewWindow) {}

fn capture_main_window_bounds(app: &AppHandle, window: &tauri::WebviewWindow) {
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    let is_minimized = window.is_minimized().unwrap_or(false);
    if is_minimized {
        return;
    }
    let maximized = window.is_maximized().unwrap_or(false);
    let scale = window.scale_factor().unwrap_or(1.0).max(0.5);
    if let Ok(mut guard) = st.saved_window_bounds.lock() {
        if maximized {
            if let Some(prev) = guard.as_mut() {
                prev.maximized = true;
            } else {
                *guard = Some(SavedWindowBounds {
                    x: 0.0,
                    y: 0.0,
                    width: 990.0,
                    height: 740.0,
                    maximized: true,
                });
            }
            return;
        }
        if let (Ok(pos), Ok(size)) = (window.outer_position(), window.inner_size()) {
            let lx = (pos.x as f64) / scale;
            let ly = (pos.y as f64) / scale;
            let lw = (size.width as f64) / scale;
            let lh = (size.height as f64) / scale;
            if lw >= 860.0 && lh >= 590.0 && lx > -10_000.0 && ly > -10_000.0 {
                *guard = Some(SavedWindowBounds {
                    x: lx,
                    y: ly,
                    width: lw,
                    height: lh,
                    maximized: false,
                });
            }
        }
    };
}

fn is_ui_background_task_busy(app: &AppHandle) -> bool {
    if benchmark::is_strategy_test_busy() || APP_UPDATE_INSTALLING.load(Ordering::SeqCst) {
        return true;
    }
    if let Some(st) = app.try_state::<AppState>() {
        if st.driver_installing.load(Ordering::SeqCst) {
            return true;
        }
    }
    false
}

fn schedule_webview_unload(app: &AppHandle) {
    let gen = WEBVIEW_UNLOAD_GEN.fetch_add(1, Ordering::SeqCst) + 1;
    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(
            TRAY_WEBVIEW_UNLOAD_DELAY_SECS,
        ))
        .await;
        loop {
            if WEBVIEW_UNLOAD_GEN.load(Ordering::SeqCst) != gen
                || ALLOW_APP_EXIT.load(Ordering::SeqCst)
            {
                return;
            }
            let Some(w) = app_handle.get_webview_window("main") else {
                return;
            };
            if w.is_visible().unwrap_or(false) {
                return;
            }
            if is_ui_background_task_busy(&app_handle) {
                tokio::time::sleep(std::time::Duration::from_secs(
                    TRAY_WEBVIEW_UNLOAD_RETRY_SECS,
                ))
                .await;
                continue;
            }
            capture_main_window_bounds(&app_handle, &w);
            let _ = w.destroy();
            return;
        }
    });
}

fn hide_main_window_to_tray(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        capture_main_window_bounds(app, &w);
        let _ = w.hide();
        suspend_webview(&w);
        schedule_webview_unload(app);
    }
}

fn create_main_window(app: &AppHandle) {
    if app.get_webview_window("main").is_some() {
        return;
    }
    if MAIN_WINDOW_CREATING
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return;
    }

    struct CreatingGuard;
    impl Drop for CreatingGuard {
        fn drop(&mut self) {
            MAIN_WINDOW_CREATING.store(false, Ordering::SeqCst);
        }
    }
    let _guard = CreatingGuard;

    let (is_dark, is_hc, is_oled, saved_bounds) = app
        .try_state::<AppState>()
        .map(|st| {
            (
                st.ui_theme_dark.load(Ordering::SeqCst),
                st.ui_theme_hc.load(Ordering::SeqCst),
                st.ui_theme_oled.load(Ordering::SeqCst),
                st.saved_window_bounds.lock().ok().and_then(|g| *g),
            )
        })
        .unwrap_or((true, false, false, None));

    let bg = if is_dark && is_oled {
        Color(0, 0, 0, 255)
    } else if is_dark {
        Color(25, 25, 25, 255)
    } else {
        Color(255, 255, 255, 255)
    };

    let mut builder = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Foidy OpenWay")
        .min_inner_size(870.0, 600.0)
        .resizable(true)
        .maximizable(true)
        .decorations(false)
        .transparent(false)
        .shadow(true)
        .visible(false)
        .background_color(bg)
        .on_navigation(|url| {
            let scheme = url.scheme();
            let host = url.host_str().unwrap_or("");
            scheme == "tauri"
                || (matches!(scheme, "http" | "https") && host.eq_ignore_ascii_case("tauri.localhost"))
        });

    if let Some(b) = saved_bounds {
        let w = b.width.max(870.0);
        let h = b.height.max(600.0);
        builder = builder.inner_size(w, h);
        if b.maximized && b.x == 0.0 && b.y == 0.0 {
            builder = builder.center();
        } else {
            builder = builder.position(b.x, b.y);
        }
    } else {
        builder = builder.inner_size(990.0, 740.0).center();
    }

    if let Ok(window) = builder.build() {
        apply_window_effects(&window, is_dark, is_hc);
        apply_native_window_icon(&window);
        harden_webview(&window, is_dark, is_oled);

        let app_handle_close = app.clone();
        window.on_window_event(move |event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let minimize_to_tray = app_handle_close
                    .try_state::<AppState>()
                    .map(|s| s.close_to_tray.load(Ordering::SeqCst))
                    .unwrap_or(true);

                if minimize_to_tray {
                    api.prevent_close();
                    hide_main_window_to_tray(&app_handle_close);
                } else {
                    ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
                    if let Some(st) = app_handle_close.try_state::<AppState>() {
                        let _ = st.engine.stop();
                        st.tg_proxy.stop();
                    }
                }
            }
        });
    }
}

fn show_or_create_main_window(app: &AppHandle) {
    WEBVIEW_UNLOAD_GEN.fetch_add(1, Ordering::SeqCst);
    START_HIDDEN_IN_TRAY.store(false, Ordering::SeqCst);
    if let Some(w) = app.get_webview_window("main") {
        resume_webview(&w);
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    } else {
        let app_handle = app.clone();
        let _ = app.run_on_main_thread(move || {
            create_main_window(&app_handle);
        });
    }
}

#[tauri::command]
fn get_app_version_cmd() -> String {
    CURRENT_APP_VERSION.to_string()
}

#[tauri::command]
fn was_just_updated_cmd() -> bool {
    JUST_UPDATED.swap(false, Ordering::SeqCst)
}

#[tauri::command]
fn get_hub_installed_cmd() -> bool {
    is_foidy_hub_installed()
}

#[tauri::command]
async fn set_autostart_cmd(state: State<'_, AppState>, enabled: bool) -> Result<bool, String> {
    let actual = tokio::task::spawn_blocking(move || -> Result<bool, String> {
        autostart::set_autostart_enabled(enabled)?;
        Ok(autostart::is_autostart_enabled())
    })
    .await
    .map_err(|e| e.to_string())??;
    let mut cfg = state.config.lock().await;
    cfg.autostart = actual;
    save_config(&cfg)?;
    Ok(actual)
}

#[tauri::command]
async fn check_app_update_cmd(state: State<'_, AppState>) -> Result<AppUpdateInfo, String> {
    let info = check_app_update().await?;
    if let Ok(mut guard) = state.last_update_info.lock() {
        *guard = Some(info.clone());
    }
    Ok(info)
}

#[tauri::command]
async fn install_app_update_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    download_url: String,
    is_installer: bool,
) -> Result<(), String> {
    let cached = state
        .last_update_info
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let Some(verified_info) = cached else {
        return Err(loc(
            "Сначала выполните проверку обновлений",
            "Please check for updates first",
        )
        .to_string());
    };
    let Some(verified_url) = verified_info.download_url else {
        return Err(loc(
            "Доступная ссылка для загрузки обновления не найдена",
            "No verified update download URL is available",
        )
        .to_string());
    };
    if !download_url.is_empty() && download_url.trim() != verified_url.trim() {
        return Err(loc(
            "Ссылка обновления не совпадает с проверенным релизом",
            "Update URL does not match the verified release",
        )
        .to_string());
    }
    let _ = is_installer;
    let verified_is_installer = verified_info.is_installer;

    APP_UPDATE_INSTALLING.store(true, Ordering::SeqCst);
    struct UpdateGuard;
    impl Drop for UpdateGuard {
        fn drop(&mut self) {
            APP_UPDATE_INSTALLING.store(false, Ordering::SeqCst);
        }
    }
    let _update_guard = UpdateGuard;

    let app_for_progress = app.clone();
    let downloaded_path = download_update_file(&verified_url, verified_is_installer, move |ev| {
        let _ = app_for_progress.emit("app-update-progress", ev);
    })
    .await?;

    let _ = state.engine.stop();
    state.tg_proxy.stop();
    release_named_app_mutex();

    if let Err(err) = apply_update_and_relaunch(&downloaded_path, verified_is_installer) {
        acquire_named_app_mutex();
        return Err(err);
    }

    ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(160)).await;
    app.exit(0);
    Ok(())
}

#[tauri::command]
fn window_show(app: AppHandle, window: tauri::WebviewWindow, _start_minimized: bool) {
    if !START_HIDDEN_IN_TRAY.load(Ordering::SeqCst) || JUST_UPDATED.load(Ordering::SeqCst) {
        let should_max = app
            .try_state::<AppState>()
            .and_then(|st| st.saved_window_bounds.lock().ok().and_then(|g| g.map(|b| b.maximized)))
            .unwrap_or(false);
        if should_max {
            let _ = window.maximize();
        }
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[tauri::command]
fn get_last_active_tab_cmd(state: State<'_, AppState>) -> String {
    state
        .last_active_tab
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| "home".to_string())
}

#[tauri::command]
fn set_last_active_tab_cmd(state: State<'_, AppState>, tab: String) {
    if matches!(
        tab.as_str(),
        "home" | "strategies" | "lists" | "adblock" | "hosts" | "sources" | "diagnostics"
    ) {
        if let Ok(mut g) = state.last_active_tab.lock() {
            *g = tab;
        }
    }
}

#[tauri::command]
fn update_window_theme(
    state: State<'_, AppState>,
    window: tauri::WebviewWindow,
    is_dark: bool,
    high_contrast: Option<bool>,
    theme: Option<String>,
) {
    let hc = high_contrast.unwrap_or(false);
    state.ui_theme_dark.store(is_dark, Ordering::SeqCst);
    state.ui_theme_hc.store(hc, Ordering::SeqCst);
    let is_oled = match theme.as_deref() {
        Some(t) => {
            let oled = t == "oled";
            state.ui_theme_oled.store(oled, Ordering::SeqCst);
            oled
        }
        None => state.ui_theme_oled.load(Ordering::SeqCst),
    };
    apply_window_effects(&window, is_dark, hc);
    harden_webview(&window, is_dark, is_oled);
}

#[tauri::command]
fn is_win11_cmd() -> bool {
    is_windows_11()
}

#[tauri::command]
fn open_external_url(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(loc("Некорректная ссылка", "Invalid URL").to_string());
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return Err(loc(
            "Разрешены только корректные HTTP/HTTPS ссылки",
            "Only valid HTTP/HTTPS links are allowed",
        )
        .to_string());
    };
    if matches!(parsed.scheme(), "https" | "http") && parsed.host_str().is_some() {
        open::that(parsed.as_str()).map_err(|e| {
            if is_english() {
                format!("Failed to open link: {e}")
            } else {
                format!("Не удалось открыть ссылку: {e}")
            }
        })
    } else {
        Err(loc(
            "Разрешены только HTTP/HTTPS ссылки",
            "Only HTTP/HTTPS links are allowed",
        )
        .to_string())
    }
}

#[tauri::command]
async fn get_hub_sync(state: State<'_, AppState>) -> Result<HubSyncFastPayload, String> {
    let payload = read_hub_sync_fast();
    let mut cfg = state.config.lock().await;
    if cfg.sync_with_hub && payload.hub_installed {
        let mut lang_changed = false;
        if let Some(ref t) = payload.theme {
            cfg.theme = t.clone();
        }
        if let Some(ref m) = payload.theme_mode {
            cfg.theme_mode = m.clone();
        }
        if let Some(hc) = payload.high_contrast {
            cfg.high_contrast = hc;
        }
        if let Some(rm) = payload.reduce_motion {
            cfg.reduce_motion = rm;
        }
        if let Some(ref l) = payload.language {
            if cfg.language != *l {
                cfg.language = l.clone();
                set_current_language(&cfg.language);
                lang_changed = true;
            }
        }
        if lang_changed {
            sync_tray_ui(&state, &cfg);
        }
    }
    Ok(payload)
}

#[tauri::command]
async fn get_config(state: State<'_, AppState>) -> Result<AppConfig, String> {
    let actual_autostart = tokio::task::spawn_blocking(autostart::is_autostart_enabled)
        .await
        .unwrap_or(false);
    let mut cfg = state.config.lock().await;
    let prev_lang = cfg.language.clone();
    cfg.autostart = actual_autostart;
    apply_hub_sync(&mut cfg);
    if cfg.language != prev_lang {
        sync_tray_ui(&state, &cfg);
    }
    Ok(cfg.clone())
}

fn adblock_rules_config_changed(old: &AppConfig, new: &AppConfig) -> bool {
    old.user_include_enabled != new.user_include_enabled
        || old.user_sites != new.user_sites
        || old.user_site_groups != new.user_site_groups
        || old.adblock_groups != new.adblock_groups
        || old.adblock_sources != new.adblock_sources
        || old.adblock_user_rules != new.adblock_user_rules
}

fn engine_runtime_config_changed(old: &AppConfig, new: &AppConfig) -> bool {
    old.active_strategy_id != new.active_strategy_id
        || old.filter_mode != new.filter_mode
        || old.game_filter_enabled != new.game_filter_enabled
        || (new.game_filter_enabled && old.game_filter_ports != new.game_filter_ports)
        || old.auto_hostlist_enabled != new.auto_hostlist_enabled
        || old.youtube_ws_enabled != new.youtube_ws_enabled
        || old.doh_enabled != new.doh_enabled
        || old.doh_provider != new.doh_provider
        || old.user_include_enabled != new.user_include_enabled
        || old.user_exclude_enabled != new.user_exclude_enabled
        || old.quic_mode != new.quic_mode
        || old.adblock_enabled != new.adblock_enabled
        || old.hosts_managed_enabled != new.hosts_managed_enabled
        || old.strategies != new.strategies
        || old.site_groups != new.site_groups
        || old.user_site_groups != new.user_site_groups
        || old.user_sites != new.user_sites
        || old.ip_rules != new.ip_rules
        || old.ip_groups != new.ip_groups
        || old.sources != new.sources
        || old.adblock_groups != new.adblock_groups
        || old.adblock_user_rules != new.adblock_user_rules
        || old.adblock_sources != new.adblock_sources
}

#[tauri::command]
async fn save_config_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    mut new_config: AppConfig,
) -> Result<AppConfig, String> {
    let mut guard = state.config.lock().await;
    // Preserve backend/device-owned fields so stale UI snapshots cannot clobber them
    new_config.first_run_tuned = guard.first_run_tuned;
    new_config.autostart = guard.autostart;
    new_config.warp_tos_accepted = guard.warp_tos_accepted;
    sanitize_user_settings(&mut new_config);
    apply_hub_sync(&mut new_config);
    save_config(&new_config)?;
    for old_src in &guard.sources {
        if !new_config.sources.iter().any(|s| s.id == old_src.id) {
            delete_external_source_cache(&old_src.id);
        }
    }
    for old_ab in &guard.adblock_sources {
        if !new_config.adblock_sources.iter().any(|s| s.id == old_ab.id) {
            delete_adblock_source_cache(&old_ab.id);
        }
    }
    let warp_connected = state.warp.is_connected_cached();
    let warp_rules_changed = warp_connected
        && (guard.warp_routing_mode != new_config.warp_routing_mode
            || guard.warp_exclude_ru_tlds != new_config.warp_exclude_ru_tlds
            || guard.warp_force_masque_h2 != new_config.warp_force_masque_h2
            || warp::collect_warp_exclude_rules(&guard)
                != warp::collect_warp_exclude_rules(&new_config));
    let adblock_changed = adblock_rules_config_changed(&guard, &new_config);
    let engine_changed = engine_runtime_config_changed(&guard, &new_config);
    let doh_changed = guard.doh_enabled != new_config.doh_enabled
        || guard.doh_provider != new_config.doh_provider;
    let tg_proxy_changed = guard.tg_proxy_enabled != new_config.tg_proxy_enabled
        || guard.tg_proxy_port != new_config.tg_proxy_port;
    let auto_pause_disabled = guard.auto_pause_on_vpn && !new_config.auto_pause_on_vpn;
    *guard = new_config.clone();
    sync_window_atomics_from_config(&state, &guard);
    if auto_pause_disabled {
        state.vpn_auto_paused.store(false, Ordering::SeqCst);
    }
    if doh_changed {
        benchmark::clear_youtube_ggc_cache();
    }
    if adblock_changed {
        refresh_adblock_configured_rules(&state, &guard);
    }

    if engine_changed && state.engine.is_running() {
        if guard.needs_mandatory_retune() {
            let _ = state.engine.stop();
        } else {
            // hot_reload_config compares compute_filter_signature and reopens handles only when needed
            state.engine.hot_reload_config(&guard);
        }
    }
    if tg_proxy_changed {
        if guard.tg_proxy_enabled {
            match state.tg_proxy.start(guard.tg_proxy_port).await {
                Ok(s) => state.engine.push_log(
                    "success",
                    if is_english() {
                        format!("Local Telegram Desktop proxy started on 127.0.0.1:{}", s.port)
                    } else {
                        format!(
                            "Локальный прокси для Telegram Desktop запущен на 127.0.0.1:{}",
                            s.port
                        )
                    },
                ),
                Err(err) => state.engine.push_log("warn", err),
            }
        } else {
            state.tg_proxy.stop();
            state.engine.push_log(
                "info",
                loc(
                    "Локальный прокси для Telegram Desktop остановлен",
                    "Local Telegram Desktop proxy stopped",
                ),
            );
        }
    }
    if warp_rules_changed {
        let warp_mgr = Arc::clone(&state.warp);
        let engine_ref = Arc::clone(&state.engine);
        let cfg_clone = guard.clone();
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let log_cb = move |lvl: &str, msg: String| engine_ref.push_log(lvl, msg);
            if let Ok(snap) = warp_mgr.apply_settings_live(&cfg_clone, &log_cb).await {
                let _ = app_clone.emit("warp-status-changed", &snap);
            }
        });
    }
    sync_tray_ui(&state, &guard);
    Ok(guard.clone())
}

#[tauri::command]
async fn reset_config_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<AppConfig, String> {
    let defaults = AppConfig::default();
    let mut guard = state.config.lock().await;
    let prev_tg_port = guard.tg_proxy_port;
    let prev_warp_mode = guard.warp_routing_mode;
    let prev_warp_ru = guard.warp_exclude_ru_tlds;
    let prev_warp_h2 = guard.warp_force_masque_h2;

    let mut next = guard.clone();
    next.theme = defaults.theme;
    next.theme_mode = defaults.theme_mode;
    next.high_contrast = defaults.high_contrast;
    next.reduce_motion = defaults.reduce_motion;
    next.sync_with_hub = defaults.sync_with_hub;
    next.auto_update = defaults.auto_update;
    next.auto_start_bypass = defaults.auto_start_bypass;
    next.auto_pause_on_vpn = defaults.auto_pause_on_vpn;
    next.show_tray_status_icon = defaults.show_tray_status_icon;
    next.auto_sync_sources = defaults.auto_sync_sources;
    next.start_minimized = defaults.start_minimized;
    next.start_in_tray_mode = defaults.start_in_tray_mode;
    next.close_action = defaults.close_action;
    next.quic_mode = defaults.quic_mode;
    next.doh_enabled = defaults.doh_enabled;
    next.doh_provider = defaults.doh_provider;
    next.auto_hostlist_enabled = defaults.auto_hostlist_enabled;
    next.youtube_ws_enabled = defaults.youtube_ws_enabled;
    next.game_filter_ports = defaults.game_filter_ports;
    next.tg_proxy_port = defaults.tg_proxy_port;
    next.warp_routing_mode = defaults.warp_routing_mode;
    next.warp_exclude_ru_tlds = defaults.warp_exclude_ru_tlds;
    next.warp_force_masque_h2 = defaults.warp_force_masque_h2;
    next.filter_mode = defaults.filter_mode;

    sanitize_user_settings(&mut next);
    apply_hub_sync(&mut next);
    save_config(&next)?;

    let engine_changed = engine_runtime_config_changed(&guard, &next);
    *guard = next;
    sync_window_atomics_from_config(&state, &guard);
    state.vpn_auto_paused.store(false, Ordering::SeqCst);
    benchmark::clear_youtube_ggc_cache();

    if engine_changed && state.engine.is_running() {
        state.engine.hot_reload_config(&guard);
    }
    if guard.tg_proxy_enabled && prev_tg_port != guard.tg_proxy_port {
        match state.tg_proxy.start(guard.tg_proxy_port).await {
            Ok(s) => state.engine.push_log(
                "success",
                if is_english() {
                    format!("Local Telegram Desktop proxy restarted on 127.0.0.1:{}", s.port)
                } else {
                    format!(
                        "Локальный прокси для Telegram Desktop перезапущен на 127.0.0.1:{}",
                        s.port
                    )
                },
            ),
            Err(err) => state.engine.push_log("warn", err),
        }
    }
    let warp_changed = prev_warp_mode != guard.warp_routing_mode
        || prev_warp_ru != guard.warp_exclude_ru_tlds
        || prev_warp_h2 != guard.warp_force_masque_h2;
    if warp_changed && state.warp.is_connected_cached() {
        let warp_mgr = Arc::clone(&state.warp);
        let engine_ref = Arc::clone(&state.engine);
        let cfg_clone = guard.clone();
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let log_cb = move |lvl: &str, msg: String| engine_ref.push_log(lvl, msg);
            if let Ok(snap) = warp_mgr.apply_settings_live(&cfg_clone, &log_cb).await {
                let _ = app_clone.emit("warp-status-changed", &snap);
            }
        });
    }
    sync_tray_ui(&state, &guard);
    refresh_adblock_configured_rules(&state, &guard);
    Ok(guard.clone())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ExportProfileResult {
    path: String,
    filename: String,
    summary: ProfileSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileInspectResult {
    path: String,
    filename: String,
    app_version: Option<String>,
    exported_at: Option<String>,
    summary: ProfileSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ImportProfileResult {
    config: AppConfig,
    summary: ProfileSummary,
}

#[cfg(windows)]
fn show_profile_file_dialog(
    save_mode: bool,
    owner_hwnd: Option<isize>,
    title: &str,
    default_filename: Option<&str>,
    filter_name: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
    use windows::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoTaskMemFree, CoUninitialize, CLSCTX_INPROC_SERVER,
        COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
    use windows::Win32::UI::Shell::{
        FileOpenDialog, FileSaveDialog, IFileDialog, IFileOpenDialog, IFileSaveDialog,
        FOS_FILEMUSTEXIST, FOS_FORCEFILESYSTEM, FOS_NOCHANGEDIR, FOS_OVERWRITEPROMPT,
        FOS_PATHMUSTEXIST, SIGDN_FILESYSPATH,
    };

    unsafe {
        let init_hr = CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        let should_uninit = init_hr.is_ok();

        let result: Result<Option<std::path::PathBuf>, String> = (|| {
            let dialog: IFileDialog = if save_mode {
                let d: IFileSaveDialog =
                    CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)
                        .map_err(|e| e.to_string())?;
                d.into()
            } else {
                let d: IFileOpenDialog =
                    CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER)
                        .map_err(|e| e.to_string())?;
                d.into()
            };

            let title_w = ecosystem::to_wide(title);
            let _ = dialog.SetTitle(PCWSTR(title_w.as_ptr()));

            let filter_name_w = ecosystem::to_wide(filter_name);
            let filter_spec_w = ecosystem::to_wide("*.json");
            let spec = [COMDLG_FILTERSPEC {
                pszName: PCWSTR(filter_name_w.as_ptr()),
                pszSpec: PCWSTR(filter_spec_w.as_ptr()),
            }];
            let _ = dialog.SetFileTypes(&spec);
            let _ = dialog.SetFileTypeIndex(1);

            let def_ext_w = ecosystem::to_wide("json");
            let _ = dialog.SetDefaultExtension(PCWSTR(def_ext_w.as_ptr()));

            if let Some(name) = default_filename {
                let name_w = ecosystem::to_wide(name);
                let _ = dialog.SetFileName(PCWSTR(name_w.as_ptr()));
            }

            if let Ok(mut opts) = dialog.GetOptions() {
                opts |= FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR;
                if save_mode {
                    opts |= FOS_OVERWRITEPROMPT;
                } else {
                    opts |= FOS_FILEMUSTEXIST;
                }
                let _ = dialog.SetOptions(opts);
            }

            let hwnd = owner_hwnd
                .map(|raw| HWND(raw as *mut core::ffi::c_void))
                .unwrap_or_default();

            match dialog.Show(hwnd) {
                Ok(()) => {}
                Err(err) if err.code() == ERROR_CANCELLED.to_hresult() => return Ok(None),
                Err(err) => return Err(err.to_string()),
            }

            let item = dialog.GetResult().map_err(|e| e.to_string())?;
            let path_ptr: PWSTR = item
                .GetDisplayName(SIGDN_FILESYSPATH)
                .map_err(|e| e.to_string())?;
            let path_str = path_ptr.to_string().map_err(|e| e.to_string());
            CoTaskMemFree(Some(path_ptr.0 as *const core::ffi::c_void));
            Ok(Some(std::path::PathBuf::from(path_str?)))
        })();

        if should_uninit {
            CoUninitialize();
        }

        result
    }
}

#[cfg(not(windows))]
fn show_profile_file_dialog(
    _save_mode: bool,
    _owner_hwnd: Option<isize>,
    _title: &str,
    _default_filename: Option<&str>,
    _filter_name: &str,
) -> Result<Option<std::path::PathBuf>, String> {
    Err("File dialog is supported on Windows only".to_string())
}

#[tauri::command]
async fn export_profile_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<Option<ExportProfileResult>, String> {
    let cfg = state.config.lock().await.clone();
    let backup = build_profile_backup(&cfg);
    let summary = config::summarize_profile(&cfg);
    let stamp = chrono::Local::now().format("%Y-%m-%d");
    let default_name = format!("FoidyOpenWay-profile-{stamp}.json");
    let title = loc("Экспорт профиля Foidy OpenWay", "Export Foidy OpenWay Profile").to_string();
    let filter_name = loc("Профиль Foidy OpenWay (*.json)", "Foidy OpenWay Profile (*.json)").to_string();

    #[cfg(windows)]
    let owner_hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let owner_hwnd: Option<isize> = {
        let _ = &window;
        None
    };

    let chosen = tokio::task::spawn_blocking(move || {
        show_profile_file_dialog(true, owner_hwnd, &title, Some(&default_name), &filter_name)
    })
    .await
    .map_err(|e| e.to_string())??;

    let Some(path) = chosen else {
        return Ok(None);
    };

    let serialized = serde_json::to_string_pretty(&backup).map_err(|e| {
        if is_english() {
            format!("Failed to serialize profile: {e}")
        } else {
            format!("Не удалось подготовить файл профиля: {e}")
        }
    })?;

    std::fs::write(&path, serialized.as_bytes()).map_err(|e| {
        if is_english() {
            format!("Failed to write profile file: {e}")
        } else {
            format!("Не удалось сохранить файл профиля: {e}")
        }
    })?;

    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("profile.json")
        .to_string();

    Ok(Some(ExportProfileResult {
        path: path.to_string_lossy().to_string(),
        filename,
        summary,
    }))
}

#[tauri::command]
async fn pick_import_profile_cmd(
    window: tauri::WebviewWindow,
    state: State<'_, AppState>,
) -> Result<Option<ProfileInspectResult>, String> {
    let title = loc("Импорт профиля Foidy OpenWay", "Import Foidy OpenWay Profile").to_string();
    let filter_name = loc("Профиль Foidy OpenWay (*.json)", "Foidy OpenWay Profile (*.json)").to_string();

    #[cfg(windows)]
    let owner_hwnd = window.hwnd().ok().map(|h| h.0 as isize);
    #[cfg(not(windows))]
    let owner_hwnd: Option<isize> = {
        let _ = &window;
        None
    };

    let chosen = tokio::task::spawn_blocking(move || {
        show_profile_file_dialog(false, owner_hwnd, &title, None, &filter_name)
    })
    .await
    .map_err(|e| e.to_string())??;

    let Some(path) = chosen else {
        return Ok(None);
    };

    let meta = std::fs::metadata(&path).map_err(|e| {
        if is_english() {
            format!("Failed to read file: {e}")
        } else {
            format!("Не удалось открыть файл: {e}")
        }
    })?;
    if meta.len() > 20 * 1024 * 1024 {
        return Err(loc(
            "Файл профиля слишком большой (более 20 МБ)",
            "Profile file is too large (over 20 MB)",
        )
        .to_string());
    }

    let raw = std::fs::read_to_string(&path).map_err(|e| {
        if is_english() {
            format!("Failed to read profile file: {e}")
        } else {
            format!("Не удалось прочитать файл профиля: {e}")
        }
    })?;

    let parsed = parse_profile_backup_json(&raw)?;
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("profile.json")
        .to_string();

    if let Ok(mut pending) = state.pending_import_profile_path.lock() {
        *pending = Some(path.clone());
    }

    Ok(Some(ProfileInspectResult {
        path: path.to_string_lossy().to_string(),
        filename,
        app_version: parsed.app_version,
        exported_at: parsed.exported_at,
        summary: parsed.summary,
    }))
}

#[tauri::command]
async fn apply_import_profile_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
) -> Result<ImportProfileResult, String> {
    let approved_path = state
        .pending_import_profile_path
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    let Some(file_path) = approved_path else {
        return Err(loc(
            "Сначала выберите файл профиля через диалог импорта",
            "Please select a profile file via the import dialog first",
        )
        .to_string());
    };
    if !path.is_empty() && std::path::Path::new(&path) != file_path.as_path() {
        return Err(loc(
            "Путь файла профиля не совпадает с выбранным в диалоге",
            "Profile file path does not match the selected file",
        )
        .to_string());
    }
    let meta = std::fs::metadata(&file_path).map_err(|e| {
        if is_english() {
            format!("Failed to read file: {e}")
        } else {
            format!("Не удалось открыть файл: {e}")
        }
    })?;
    if meta.len() > 20 * 1024 * 1024 {
        return Err(loc(
            "Файл профиля слишком большой (более 20 МБ)",
            "Profile file is too large (over 20 MB)",
        )
        .to_string());
    }
    let raw = std::fs::read_to_string(&file_path).map_err(|e| {
        if is_english() {
            format!("Failed to read profile file: {e}")
        } else {
            format!("Не удалось прочитать файл профиля: {e}")
        }
    })?;

    let parsed = parse_profile_backup_json(&raw)?;
    let mut imported = parsed.config;
    let summary = parsed.summary;

    sanitize_user_settings(&mut imported);
    apply_hub_sync(&mut imported);

    let mut guard = state.config.lock().await;
    // Keep device-local autostart and Cloudflare ToS consent rather than altering them from an external profile
    imported.autostart = guard.autostart;
    imported.warp_tos_accepted = guard.warp_tos_accepted;
    save_config(&imported)?;

    let warp_rules_changed = guard.warp_routing_mode != imported.warp_routing_mode
        || guard.warp_exclude_ru_tlds != imported.warp_exclude_ru_tlds
        || guard.warp_force_masque_h2 != imported.warp_force_masque_h2
        || warp::collect_warp_exclude_rules(&guard)
            != warp::collect_warp_exclude_rules(&imported);

    for old_src in &guard.sources {
        if !imported.sources.iter().any(|s| s.id == old_src.id) {
            delete_external_source_cache(&old_src.id);
        }
    }
    for old_ab in &guard.adblock_sources {
        if !imported.adblock_sources.iter().any(|s| s.id == old_ab.id) {
            delete_adblock_source_cache(&old_ab.id);
        }
    }

    *guard = imported.clone();
    sync_window_atomics_from_config(&state, &guard);
    state.vpn_auto_paused.store(false, Ordering::SeqCst);
    benchmark::clear_youtube_ggc_cache();
    refresh_adblock_configured_rules(&state, &guard);

    if state.engine.is_running() {
        if guard.needs_mandatory_retune() {
            let _ = state.engine.stop();
        } else {
            let _ = state.engine.start(&guard, None);
        }
    }
    if guard.tg_proxy_enabled {
        match state.tg_proxy.start(guard.tg_proxy_port).await {
            Ok(s) => state.engine.push_log(
                "success",
                if is_english() {
                    format!("Local Telegram Desktop proxy started on 127.0.0.1:{}", s.port)
                } else {
                    format!(
                        "Локальный прокси для Telegram Desktop запущен на 127.0.0.1:{}",
                        s.port
                    )
                },
            ),
            Err(err) => state.engine.push_log("warn", err),
        }
    } else {
        state.tg_proxy.stop();
    }
    if warp_rules_changed && state.warp.is_connected_cached() {
        let warp_mgr = Arc::clone(&state.warp);
        let engine_ref = Arc::clone(&state.engine);
        let cfg_clone = guard.clone();
        let app_clone = app.clone();
        tauri::async_runtime::spawn(async move {
            let log_cb = move |lvl: &str, msg: String| engine_ref.push_log(lvl, msg);
            if let Ok(snap) = warp_mgr.apply_settings_live(&cfg_clone, &log_cb).await {
                let _ = app_clone.emit("warp-status-changed", &snap);
            }
        });
    }
    sync_tray_ui(&state, &guard);

    Ok(ImportProfileResult {
        config: guard.clone(),
        summary,
    })
}

#[tauri::command]
fn get_tg_proxy_snapshot_cmd(state: State<'_, AppState>) -> TgProxySnapshot {
    state.tg_proxy.snapshot()
}

#[tauri::command]
async fn open_tg_proxy_link_cmd(state: State<'_, AppState>) -> Result<(), String> {
    let snap = state.tg_proxy.snapshot();
    let port = if snap.running && snap.port >= 1024 {
        snap.port
    } else {
        let cfg_port = state.config.lock().await.tg_proxy_port;
        if cfg_port >= 1024 { cfg_port } else { 1080 }
    };
    let uri = format!("tg://socks?server=127.0.0.1&port={port}");
    open::that(&uri).map_err(|e| {
        if is_english() {
            format!("Failed to open Telegram Desktop: {e}")
        } else {
            format!("Не удалось открыть Telegram Desktop: {e}")
        }
    })
}

fn resume_bypass_if_warp_disconnected_externally(
    app: &AppHandle,
    state: &AppState,
    cfg: &AppConfig,
) {
    if state.warp.is_busy() || state.warp.is_active_or_connecting() {
        return;
    }
    if state.bypass_paused_by_warp.swap(false, Ordering::SeqCst)
        && !state.engine.is_running()
        && !cfg.needs_mandatory_retune()
        && check_driver_status().installed
    {
        benchmark::clear_youtube_ggc_cache();
        let _ = state.engine.start(cfg, None);
        state.engine.push_log(
            "success",
            loc(
                "Cloudflare WARP отключён – основной обход возобновлён",
                "Cloudflare WARP disconnected – DPI bypass resumed",
            )
            .to_string(),
        );
        sync_tray_ui(state, cfg);
        let _ = app.emit("tray-state-changed", ());
    }
}

fn dispatch_warp_action_to_window(app: &AppHandle, state: &AppState, action: &str) {
    if app.get_webview_window("main").is_some() {
        show_or_create_main_window(app);
        let _ = app.emit("warp-action-required", action);
    } else {
        if let Ok(mut pending) = state.pending_warp_action.lock() {
            *pending = Some(action.to_string());
        }
        show_or_create_main_window(app);
    }
}

async fn perform_warp_toggle(
    app: &AppHandle,
    state: &AppState,
    enable: bool,
) -> Result<WarpSnapshot, String> {
    let _toggle_guard = state.warp_toggle_lock.lock().await;
    let cfg = state.config.lock().await.clone();
    let engine_ref = Arc::clone(&state.engine);
    let log_cb = move |lvl: &str, msg: String| engine_ref.push_log(lvl, msg);

    if enable {
        if warp::detect_warp_cli().is_none() {
            return Err(loc(
                "Cloudflare WARP не установлен",
                "Cloudflare WARP is not installed",
            )
            .to_string());
        }
        if state.warp.needs_tos_acceptance(cfg.warp_tos_accepted).await {
            return Err("WARP_TOS_REQUIRED".to_string());
        }

        let was_bypass_running = state.engine.is_running();
        let mut temp_started_for_handshake = false;

        // Keep OpenWay DPI bypass active DURING WARP's TLS handshake to consumer-masque.cloudflareclient.com;
        // on ISPs that filter Cloudflare MASQUE SNI, stopping bypass beforehand causes Happy Eyeballs to stall.
        if !was_bypass_running
            && !cfg.needs_mandatory_retune()
            && check_driver_status().installed
        {
            let eng_svc = Arc::clone(&state.engine);
            let _ = tokio::task::spawn_blocking(move || eng_svc.ensure_service_connected(false))
                .await;
            state.engine.push_log(
                "info",
                loc(
                    "[WARP] Временно запускаю DPI-обход для прохождения TLS-рукопожатия Cloudflare WARP…",
                    "[WARP] Temporarily enabling DPI bypass for Cloudflare WARP TLS handshake…",
                )
                .to_string(),
            );
            let mut temp_cfg = cfg.clone();
            temp_cfg.user_include_enabled = true;
            temp_cfg.user_sites.push(UserSiteEntry {
                id: "warp-handshake-cf".to_string(),
                label: "Cloudflare WARP".to_string(),
                domain: "cloudflareclient.com".to_string(),
                original_url: None,
                related_domains: vec!["engage.cloudflareclient.com".to_string()],
                enabled: true,
                list_kind: SiteListKind::Include,
                group_id: None,
                tags: Vec::new(),
                note: String::new(),
            });
            if state.engine.start(&temp_cfg, None).is_ok() {
                temp_started_for_handshake = true;
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            }
        } else if was_bypass_running {
            state.engine.push_log(
                "info",
                loc(
                    "[WARP] Основной обход оставлен активным на время подключения WARP…",
                    "[WARP] Keeping DPI bypass active during WARP handshake…",
                )
                .to_string(),
            );
        }

        let released_early = Arc::new(AtomicBool::new(false));
        let on_tunnel_established = {
            let eng_stop = Arc::clone(&state.engine);
            let released_flag = Arc::clone(&released_early);
            move || {
                if !released_flag.swap(true, Ordering::SeqCst) && eng_stop.is_running() {
                    let _ = eng_stop.stop();
                    eng_stop.push_log(
                        "info",
                        loc(
                            "[WARP] Рукопожатие пройдено – DPI-обход освобождён для проверки соединения WARP",
                            "[WARP] Handshake complete – DPI bypass stopped for WARP connectivity check",
                        )
                        .to_string(),
                    );
                }
            }
        };

        let _ = app.emit("warp-status-changed", &state.warp.cached_snapshot());
        match state.warp.connect(&cfg, &log_cb, &on_tunnel_established).await {
            Ok(snap) => {
                benchmark::clear_youtube_ggc_cache();
                if temp_started_for_handshake {
                    if state.engine.is_running() {
                        let _ = state.engine.stop();
                    }
                    state.bypass_paused_by_warp.store(false, Ordering::SeqCst);
                } else if was_bypass_running {
                    if state.engine.is_running() {
                        let _ = state.engine.stop();
                    }
                    state.bypass_paused_by_warp.store(true, Ordering::SeqCst);
                    state.vpn_auto_paused.store(false, Ordering::SeqCst);
                    state.engine.push_log(
                        "info",
                        loc(
                            "[WARP] Туннель установлен – основной DPI-обход приостановлен до отключения WARP",
                            "[WARP] Tunnel established – DPI bypass paused until WARP disconnects",
                        )
                        .to_string(),
                    );
                }
                sync_tray_ui(state, &cfg);
                let _ = app.emit("warp-status-changed", &snap);
                let _ = app.emit("tray-state-changed", ());
                Ok(snap)
            }
            Err(err) => {
                if temp_started_for_handshake && state.engine.is_running() {
                    let _ = state.engine.stop();
                } else if was_bypass_running
                    && released_early.load(Ordering::SeqCst)
                    && !state.engine.is_running()
                    && !cfg.needs_mandatory_retune()
                    && check_driver_status().installed
                {
                    let _ = state.engine.start(&cfg, None);
                    state.engine.push_log(
                        "info",
                        loc(
                            "[WARP] Основной обход OpenWay восстановлен после неудачного подключения WARP",
                            "[WARP] OpenWay DPI bypass restored after failed WARP connection",
                        )
                        .to_string(),
                    );
                }
                sync_tray_ui(state, &cfg);
                let _ = app.emit("warp-status-changed", &state.warp.cached_snapshot());
                let _ = app.emit("tray-state-changed", ());
                Err(err)
            }
        }
    } else {
        let snap = state.warp.disconnect(&log_cb).await?;
        benchmark::clear_youtube_ggc_cache();
        if state.bypass_paused_by_warp.swap(false, Ordering::SeqCst)
            && !state.engine.is_running()
            && !cfg.needs_mandatory_retune()
            && check_driver_status().installed
        {
            let _ = state.engine.start(&cfg, None);
            state.engine.push_log(
                "success",
                loc(
                    "Cloudflare WARP отключён – основной обход возобновлён",
                    "Cloudflare WARP disconnected – DPI bypass resumed",
                )
                .to_string(),
            );
        } else {
            state.engine.push_log(
                "info",
                loc("Cloudflare WARP отключён", "Cloudflare WARP disconnected").to_string(),
            );
        }
        sync_tray_ui(state, &cfg);
        let _ = app.emit("warp-status-changed", &snap);
        let _ = app.emit("tray-state-changed", ());
        Ok(snap)
    }
}

#[tauri::command]
async fn get_warp_snapshot_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    refresh: Option<bool>,
) -> Result<WarpSnapshot, String> {
    if refresh.unwrap_or(false) {
        let snap = state.warp.refresh_status().await;
        let cfg = state.config.lock().await.clone();
        resume_bypass_if_warp_disconnected_externally(&app, &state, &cfg);
        sync_tray_ui(&state, &cfg);
        Ok(snap)
    } else {
        Ok(state.warp.cached_snapshot())
    }
}

#[tauri::command]
fn take_pending_warp_action_cmd(state: State<'_, AppState>) -> Option<String> {
    state.pending_warp_action.lock().ok().and_then(|mut g| g.take())
}

#[tauri::command]
async fn toggle_warp_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    enable: bool,
) -> Result<WarpSnapshot, String> {
    perform_warp_toggle(&app, &state, enable).await
}

#[tauri::command]
async fn accept_warp_tos_cmd(state: State<'_, AppState>) -> Result<AppConfig, String> {
    let mut cfg = state.config.lock().await;
    cfg.warp_tos_accepted = true;
    save_config(&cfg)?;
    Ok(cfg.clone())
}

#[tauri::command]
async fn install_warp_client_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<WarpSnapshot, String> {
    let _ = app.emit("warp-status-changed", &state.warp.cached_snapshot());
    let cfg = state.config.lock().await.clone();
    let engine_ref = Arc::clone(&state.engine);
    let log_cb = move |lvl: &str, msg: String| engine_ref.push_log(lvl, msg);
    let res = state.warp.install_client(&cfg, &log_cb).await;
    let snap = state.warp.cached_snapshot();
    sync_tray_ui(&state, &cfg);
    let _ = app.emit("warp-status-changed", &snap);
    let _ = app.emit("tray-state-changed", ());
    res
}

#[tauri::command]
async fn uninstall_warp_client_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<WarpSnapshot, String> {
    let _ = app.emit("warp-status-changed", &state.warp.cached_snapshot());
    let engine_ref = Arc::clone(&state.engine);
    let log_cb = move |lvl: &str, msg: String| engine_ref.push_log(lvl, msg);
    let res = state.warp.uninstall_client(&log_cb).await;
    let snap = state.warp.cached_snapshot();
    let cfg = state.config.lock().await.clone();
    if !snap.installed
        && state.bypass_paused_by_warp.swap(false, Ordering::SeqCst)
        && !state.engine.is_running()
        && !cfg.needs_mandatory_retune()
        && check_driver_status().installed
    {
        let _ = state.engine.start(&cfg, None);
        state.engine.push_log(
            "success",
            loc(
                "[WARP] Клиент удалён – основной обход OpenWay возобновлён",
                "[WARP] Client uninstalled – OpenWay DPI bypass resumed",
            )
            .to_string(),
        );
    }
    sync_tray_ui(&state, &cfg);
    let _ = app.emit("warp-status-changed", &snap);
    let _ = app.emit("tray-state-changed", ());
    res
}

#[tauri::command]
fn show_warp_client_cmd(state: State<'_, AppState>) -> Result<(), String> {
    state.warp.show_client()
}

#[tauri::command]
fn get_adblock_rule_count_cmd(state: State<'_, AppState>) -> usize {
    state.adblock_configured_rules.load(Ordering::Relaxed)
}

#[tauri::command]
async fn get_engine_snapshot(state: State<'_, AppState>) -> Result<EngineSnapshot, String> {
    let eng = Arc::clone(&state.engine);
    tokio::task::spawn_blocking(move || eng.snapshot())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn start_bypass(app: AppHandle, state: State<'_, AppState>) -> Result<EngineSnapshot, String> {
    if state.warp.is_active_or_connecting() {
        return Err(loc(
            "Сначала отключите Cloudflare WARP, чтобы включить основной обход",
            "Disconnect Cloudflare WARP first to enable DPI bypass",
        )
        .to_string());
    }
    let eng = Arc::clone(&state.engine);
    let svc = tokio::task::spawn_blocking(move || eng.ensure_service_connected(true))
        .await
        .map_err(|e| e.to_string())??;
    let _ = app.emit("service-status-changed", &svc);

    if !svc.connected && !svc.fallback_elevated {
        return Err(loc(
            "Служба Foidy OpenWay не запущена. Подтвердите одноразовую установку службы, чтобы включить обход.",
            "Foidy OpenWay service is not running. Approve the one-time service setup to enable bypass.",
        )
        .to_string());
    }

    if !check_driver_status().installed {
        return Err(loc(
            "Сетевой драйвер ещё устанавливается",
            "Network driver is still installing",
        )
        .to_string());
    }
    let cfg = state.config.lock().await.clone();
    if cfg.needs_mandatory_retune() {
        return Err(loc(
            "Обновлены технологии обхода – сначала выполните автоподбор стратегии под вашего провайдера",
            "Bypass technologies were updated – please run ISP auto-tuning first",
        )
        .to_string());
    }
    state.vpn_auto_paused.store(false, Ordering::SeqCst);
    state.bypass_paused_by_warp.store(false, Ordering::SeqCst);
    let res = state.engine.start(&cfg, None);
    sync_tray_ui(&state, &cfg);
    res
}

#[tauri::command]
async fn stop_bypass(state: State<'_, AppState>) -> Result<EngineSnapshot, String> {
    state.vpn_auto_paused.store(false, Ordering::SeqCst);
    state.bypass_paused_by_warp.store(false, Ordering::SeqCst);
    let snap = state.engine.stop();
    let cfg = state.config.lock().await.clone();
    sync_tray_ui(&state, &cfg);
    Ok(snap)
}

#[tauri::command]
async fn get_engine_logs(state: State<'_, AppState>) -> Result<Vec<LogEntry>, String> {
    let eng = Arc::clone(&state.engine);
    tokio::task::spawn_blocking(move || eng.get_logs())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_engine_logs(state: State<'_, AppState>) {
    state.engine.clear_logs();
}

#[tauri::command]
async fn get_recent_domains(state: State<'_, AppState>) -> Result<Vec<RecentDomainEntry>, String> {
    let eng = Arc::clone(&state.engine);
    tokio::task::spawn_blocking(move || eng.get_recent_domains())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_recent_domains(state: State<'_, AppState>) {
    state.engine.clear_recent_domains();
}

fn build_network_diagnostic_report(
    cfg: &AppConfig,
    engine: &EngineBridge,
    warp: &WarpManager,
    tg_proxy: &TgProxyManager,
) -> String {
    let snap = engine.snapshot();
    let recent = engine.get_recent_domains();
    let logs = engine.get_logs();
    let filter_summary = engine.get_filter_summary();
    let warp_snap = warp.cached_snapshot();
    let tg_snap = tg_proxy.snapshot();
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");

    let mut out = String::with_capacity(8192);
    out.push_str("=== Foidy OpenWay Network Diagnostic Report ===\n");
    out.push_str(&format!("Generated: {now} | App: v{}\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!(
        "Engine: {} | Uptime: {}s | Inspected: {} | Desynced: {} | AdBlock: {}\n",
        if snap.running { "RUNNING" } else { "STOPPED" },
        snap.uptime_secs,
        snap.packets_inspected,
        snap.packets_desynced,
        snap.adblock_blocked,
    ));
    out.push_str(&format!(
        "WARP: {:?} (installed={}, routing={:?}, exclude_ru={}, force_h2={}) | TG Proxy: {} (127.0.0.1:{})\n",
        warp_snap.state,
        warp_snap.installed,
        cfg.warp_routing_mode,
        cfg.warp_exclude_ru_tlds,
        cfg.warp_force_masque_h2,
        if tg_snap.running { "RUNNING" } else { "STOPPED" },
        if tg_snap.running && tg_snap.port >= 1024 {
            tg_snap.port
        } else {
            cfg.tg_proxy_port
        },
    ));

    if let Some(strat) = cfg.strategies.iter().find(|s| s.id == cfg.active_strategy_id) {
        out.push_str(&format!(
            "Strategy: {} ({}) | method={:?} splits={:?} fooling={:?} repeats={} fake_sni={} dupsid={} syndata={} udp_cutoff={}\n",
            strat.name,
            strat.id,
            strat.tcp_method,
            strat.split_positions,
            strat.fooling,
            strat.fake_repeats,
            strat.fake_sni,
            strat.dupsid,
            strat.syndata_enabled,
            strat.udp_cutoff,
        ));
        if !strat.route_overrides.is_empty() {
            let ovs: Vec<String> = strat
                .route_overrides
                .iter()
                .map(|ov| format!("{}={} ({})", ov.service_key, ov.strategy_id, ov.strategy_name))
                .collect();
            out.push_str(&format!("Route Overrides: {}\n", ovs.join(", ")));
        }
    }

    if !filter_summary.is_empty() {
        out.push_str(&format!("WinDivert Filters: {filter_summary}\n"));
    }
    out.push_str(&format!(
        "Settings: filter_mode={:?} quic_mode={:?} game_filter={} ({}) doh={} ({}) adblock={} hosts_managed={} auto_hostlist={} youtube_ws={}\n",
        cfg.filter_mode,
        cfg.quic_mode,
        cfg.game_filter_enabled,
        cfg.game_filter_ports,
        cfg.doh_enabled,
        cfg.doh_provider,
        cfg.adblock_enabled,
        cfg.hosts_managed_enabled,
        cfg.auto_hostlist_enabled,
        cfg.youtube_ws_enabled,
    ));
    let svc = engine.service_status();
    let ignore_managed_warp = warp.is_managed_active() || warp.is_active_or_connecting();
    let diag = run_diagnostics(snap.running, cfg.doh_enabled, &svc, ignore_managed_warp);
    if let Some(dns_check) = diag.checks.iter().find(|c| c.id == "dns") {
        out.push_str(&format!("System DNS ({}): {}\n", dns_check.status, dns_check.detail));
    }

    let enabled_groups: Vec<String> = cfg
        .site_groups
        .iter()
        .filter(|g| g.enabled)
        .map(|g| {
            if g.subgroups.is_empty() {
                format!("{}({})", g.id, g.domains.len())
            } else {
                let subs: Vec<String> = g
                    .subgroups
                    .iter()
                    .filter(|s| s.enabled)
                    .map(|s| format!("{}({}d/{}ip)", s.id, s.domains.len(), s.cidrs.len()))
                    .collect();
                format!("{}[{}]", g.id, subs.join(", "))
            }
        })
        .collect();
    out.push_str(&format!("Active Groups: {}\n", enabled_groups.join(" | ")));

    out.push_str(&format!("\n--- Network Activity ({} entries, newest first) ---\n", recent.len()));
    if recent.is_empty() {
        out.push_str("(no entries captured)\n");
    } else {
        out.push_str("TIME     | PROTO     | ACTION     | HITS | DOMAIN -> IP:PORT (DETAIL)\n");
        for item in &recent {
            let endpoint = if !item.dst_ip.is_empty() && item.dst_port > 0 {
                format!("{}:{}", item.dst_ip, item.dst_port)
            } else if !item.dst_ip.is_empty() {
                item.dst_ip.clone()
            } else {
                "-".to_string()
            };
            let action = if item.action.is_empty() {
                if item.desynced { "bypass" } else { "direct" }
            } else {
                item.action.as_str()
            };
            let detail_part = if item.detail.is_empty() {
                String::new()
            } else {
                format!(" ({})", item.detail)
            };
            out.push_str(&format!(
                "{} | {:<9} | {:<10} | {:>4} | {} -> {}{}\n",
                item.last_seen,
                item.protocol,
                action,
                item.hits,
                item.domain,
                endpoint,
                detail_part,
            ));
        }
    }

    out.push_str(&format!("\n--- Engine Event Log ({} entries) ---\n", logs.len()));
    if logs.is_empty() {
        out.push_str("(empty)\n");
    } else {
        for entry in &logs {
            out.push_str(&format!(
                "[{}] [{}] {}\n",
                entry.time,
                entry.level.to_ascii_uppercase(),
                entry.message,
            ));
        }
    }

    crate::diagnostics::redact_sensitive_text(&out)
}

#[tauri::command]
async fn export_network_report_cmd(state: State<'_, AppState>) -> Result<String, String> {
    let cfg = state.config.lock().await.clone();
    let eng = Arc::clone(&state.engine);
    let warp = Arc::clone(&state.warp);
    let tg = Arc::clone(&state.tg_proxy);
    tokio::task::spawn_blocking(move || build_network_diagnostic_report(&cfg, &eng, &warp, &tg))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_network_report_cmd(state: State<'_, AppState>) -> Result<String, String> {
    let cfg = state.config.lock().await.clone();
    let eng = Arc::clone(&state.engine);
    let warp = Arc::clone(&state.warp);
    let tg = Arc::clone(&state.tg_proxy);
    let report = tokio::task::spawn_blocking(move || {
        build_network_diagnostic_report(&cfg, &eng, &warp, &tg)
    })
    .await
    .map_err(|e| e.to_string())?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");
    let filename = format!("FoidyOpenWay-network-{stamp}.txt");

    let target_dir = dirs::desktop_dir()
        .or_else(dirs::document_dir)
        .unwrap_or_else(crate::ecosystem::get_app_data_dir);
    let _ = std::fs::create_dir_all(&target_dir);
    let full_path = target_dir.join(&filename);

    std::fs::write(&full_path, report.as_bytes()).map_err(|e| {
        if is_english() {
            format!("Failed to save diagnostic report: {e}")
        } else {
            format!("Не удалось сохранить журнал: {e}")
        }
    })?;

    Ok(full_path.to_string_lossy().to_string())
}

#[tauri::command]
async fn get_driver_status(state: State<'_, AppState>) -> Result<DriverStatus, String> {
    let eng = Arc::clone(&state.engine);
    tokio::task::spawn_blocking(move || eng.check_driver_with_service_state())
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn ensure_service_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<ServiceStatusInfo, String> {
    let eng = Arc::clone(&state.engine);
    let svc = tokio::task::spawn_blocking(move || eng.ensure_service_connected(true))
        .await
        .map_err(|e| e.to_string())??;
    let _ = app.emit("service-status-changed", &svc);

    if (svc.connected || svc.fallback_elevated)
        && !check_driver_status().installed
        && !state.driver_installing.swap(true, Ordering::SeqCst)
    {
        let app_h = app.clone();
        let eng_ref = Arc::clone(&state.engine);
        let flag = Arc::clone(&state.driver_installing);
        tauri::async_runtime::spawn(async move {
            let _ = app_h.emit(
                "driver-install-state",
                DriverInstallEvent {
                    installing: true,
                    installed: false,
                    error: None,
                },
            );
            let res = eng_ref.install_driver().await;
            flag.store(false, Ordering::SeqCst);
            match res {
                Ok(st) => {
                    let _ = app_h.emit(
                        "driver-install-state",
                        DriverInstallEvent {
                            installing: false,
                            installed: st.installed,
                            error: None,
                        },
                    );
                }
                Err(err) => {
                    let _ = app_h.emit(
                        "driver-install-state",
                        DriverInstallEvent {
                            installing: false,
                            installed: false,
                            error: Some(err),
                        },
                    );
                }
            }
        });
    }
    Ok(svc)
}

#[tauri::command]
fn is_driver_installing(state: State<'_, AppState>) -> bool {
    state.driver_installing.load(Ordering::SeqCst)
}

#[tauri::command]
async fn install_driver_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<DriverStatus, String> {
    if state.driver_installing.swap(true, Ordering::SeqCst) {
        return Ok(state.engine.check_driver_with_service_state());
    }
    let _ = app.emit(
        "driver-install-state",
        DriverInstallEvent {
            installing: true,
            installed: false,
            error: None,
        },
    );
    state.engine.push_log(
        "info",
        loc(
            "Загрузка сетевого драйвера...",
            "Downloading network driver...",
        ),
    );
    let res = state.engine.install_driver().await;
    state.driver_installing.store(false, Ordering::SeqCst);

    match res {
        Ok(status) => {
            state.engine.push_log(
                "success",
                loc(
                    "Сетевой драйвер успешно установлен",
                    "Network driver installed successfully",
                ),
            );
            let _ = app.emit(
                "driver-install-state",
                DriverInstallEvent {
                    installing: false,
                    installed: status.installed,
                    error: None,
                },
            );
            Ok(status)
        }
        Err(err) => {
            state.engine.push_log("error", &err);
            let _ = app.emit(
                "driver-install-state",
                DriverInstallEvent {
                    installing: false,
                    installed: false,
                    error: Some(err.clone()),
                },
            );
            Err(err)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BulkPreviewResult {
    valid_count: usize,
    invalid_count: usize,
    already_in_list_count: usize,
    covered_by_groups_count: usize,
    sample_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BulkAddResult {
    added: usize,
    skipped_existing: usize,
    invalid: usize,
}

#[cfg(windows)]
fn read_windows_clipboard_text() -> Option<String> {
    use std::ffi::c_void;

    const CF_UNICODETEXT: u32 = 13;
    const MAX_CLIPBOARD_U16: usize = 4096;

    extern "system" {
        fn OpenClipboard(hwnd: isize) -> i32;
        fn CloseClipboard() -> i32;
        fn GetClipboardData(format: u32) -> *mut c_void;
        fn GlobalLock(hmem: *mut c_void) -> *const u16;
        fn GlobalUnlock(hmem: *mut c_void) -> i32;
    }

    unsafe {
        let mut opened = false;
        for _ in 0..4 {
            if OpenClipboard(0) != 0 {
                opened = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        if !opened {
            return None;
        }
        let result = (|| {
            let handle = GetClipboardData(CF_UNICODETEXT);
            if handle.is_null() {
                return None;
            }
            let ptr = GlobalLock(handle);
            if ptr.is_null() {
                return None;
            }
            let mut len = 0usize;
            while len < MAX_CLIPBOARD_U16 && *ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            let text = String::from_utf16_lossy(slice);
            let _ = GlobalUnlock(handle);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        })();
        let _ = CloseClipboard();
        result
    }
}

#[cfg(not(windows))]
fn read_windows_clipboard_text() -> Option<String> {
    None
}

#[tauri::command]
fn read_clipboard_text_cmd() -> Option<String> {
    read_windows_clipboard_text()
}

#[tauri::command]
async fn preview_site_input(
    state: State<'_, AppState>,
    raw_input: String,
    list_kind: Option<SiteListKind>,
) -> Result<SitePreviewResponse, String> {
    let info = parse_site_input(&raw_input)?;
    let kind = list_kind.unwrap_or(SiteListKind::Include);
    let cfg = state.config.lock().await;
    let coverage = find_domain_coverage(&cfg, &info.domain, kind);
    Ok(SitePreviewResponse {
        domain: info.domain,
        label: info.label,
        original_url: info.original_url,
        related_domains: info.related_domains,
        coverage,
    })
}

#[tauri::command]
async fn preview_bulk_sites_cmd(
    state: State<'_, AppState>,
    raw_input: String,
    list_kind: SiteListKind,
) -> Result<BulkPreviewResult, String> {
    let (items, invalid_count) = parse_bulk_site_inputs(&raw_input);
    let cfg = state.config.lock().await;
    let mut already_in_list_count = 0usize;
    let mut covered_by_groups_count = 0usize;
    for item in &items {
        let cov = find_domain_coverage(&cfg, &item.domain, list_kind);
        if cov.already_in_user_sites {
            already_in_list_count += 1;
        } else if cov.covered_by_group.is_some() && cov.covered_group_enabled {
            covered_by_groups_count += 1;
        }
    }
    let sample_domains = items.iter().take(4).map(|i| i.domain.clone()).collect();
    Ok(BulkPreviewResult {
        valid_count: items.len(),
        invalid_count,
        already_in_list_count,
        covered_by_groups_count,
        sample_domains,
    })
}

fn resolve_valid_user_group_id(
    cfg: &AppConfig,
    group_id: Option<&str>,
    list_kind: SiteListKind,
) -> Option<String> {
    let gid = group_id.map(str::trim).filter(|s| !s.is_empty())?;
    cfg.user_site_groups
        .iter()
        .find(|g| g.id == gid && g.list_kind == list_kind)
        .map(|g| g.id.clone())
}

fn insert_bulk_parsed_sites(
    cfg: &mut AppConfig,
    items: Vec<config::ParsedSiteInfo>,
    list_kind: SiteListKind,
    group_id: Option<&str>,
) -> (usize, usize) {
    let mut added = 0usize;
    let mut skipped_existing = 0usize;
    let valid_group_id = resolve_valid_user_group_id(cfg, group_id, list_kind);

    for info in items.into_iter().rev() {
        if let Some(existing) = cfg
            .user_sites
            .iter_mut()
            .find(|s| s.domain == info.domain && s.list_kind == list_kind)
        {
            if !existing.enabled {
                existing.enabled = true;
            }
            if valid_group_id.is_some() {
                existing.group_id = valid_group_id.clone();
            }
            skipped_existing += 1;
            continue;
        }
        cfg.user_sites.insert(
            0,
            UserSiteEntry {
                id: format!("site-{}", Uuid::new_v4().simple()),
                label: info.label,
                domain: info.domain,
                original_url: info.original_url,
                related_domains: info.related_domains,
                enabled: true,
                list_kind,
                group_id: valid_group_id.clone(),
                tags: Vec::new(),
                note: String::new(),
            },
        );
        added += 1;
    }

    (added, skipped_existing)
}

#[tauri::command]
async fn add_user_sites_bulk_cmd(
    state: State<'_, AppState>,
    raw_input: String,
    list_kind: SiteListKind,
    group_id: Option<String>,
) -> Result<BulkAddResult, String> {
    let (items, invalid) = parse_bulk_site_inputs(&raw_input);
    if items.is_empty() {
        return Err(loc(
            "Не найдено корректных доменов или ссылок",
            "No valid domains or URLs found",
        )
        .to_string());
    }
    let mut cfg = state.config.lock().await;
    let (added, skipped_existing) =
        insert_bulk_parsed_sites(&mut cfg, items, list_kind, group_id.as_deref());
    save_config(&cfg)?;
    refresh_adblock_configured_rules(&state, &cfg);
    state.engine.hot_reload_config(&cfg);
    Ok(BulkAddResult {
        added,
        skipped_existing,
        invalid,
    })
}

#[tauri::command]
async fn add_user_site(
    state: State<'_, AppState>,
    raw_input: String,
    custom_label: Option<String>,
    list_kind: SiteListKind,
    group_id: Option<String>,
) -> Result<UserSiteEntry, String> {
    let mut entry = create_user_site_entry(&raw_input, custom_label.as_deref(), list_kind)?;
    let mut cfg = state.config.lock().await;
    let valid_group_id = resolve_valid_user_group_id(&cfg, group_id.as_deref(), list_kind);
    entry.group_id = valid_group_id.clone();

    if let Some(existing) = cfg
        .user_sites
        .iter_mut()
        .find(|s| s.domain == entry.domain && s.list_kind == entry.list_kind)
    {
        existing.enabled = true;
        if let Some(lbl) = custom_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            existing.label = lbl.to_string();
        }
        if valid_group_id.is_some() {
            existing.group_id = valid_group_id;
        }
        let cloned = existing.clone();
        save_config(&cfg)?;
        refresh_adblock_configured_rules(&state, &cfg);
        state.engine.hot_reload_config(&cfg);
        return Ok(cloned);
    }

    cfg.user_sites.insert(0, entry.clone());
    save_config(&cfg)?;
    refresh_adblock_configured_rules(&state, &cfg);
    state.engine.hot_reload_config(&cfg);
    Ok(entry)
}

#[tauri::command]
async fn add_ip_rule(
    state: State<'_, AppState>,
    cidr: String,
    label: String,
    list_kind: SiteListKind,
) -> Result<IpRuleEntry, String> {
    let clean = cidr.trim().to_string();
    if !is_valid_cidr_string(&clean) {
        return Err(if is_english() {
            format!("Invalid IP or CIDR: {clean}")
        } else {
            format!("Некорректный IP или CIDR: {clean}")
        });
    }
    let entry = IpRuleEntry {
        id: format!("ip-{}", Uuid::new_v4().simple()),
        cidr: clean.clone(),
        label: if label.trim().is_empty() {
            clean
        } else {
            label.trim().to_string()
        },
        enabled: true,
        list_kind,
    };
    let mut cfg = state.config.lock().await;
    if let Some(existing) = cfg
        .ip_rules
        .iter_mut()
        .find(|r| r.cidr.eq_ignore_ascii_case(&entry.cidr) && r.list_kind == entry.list_kind)
    {
        existing.enabled = true;
        if !label.trim().is_empty() {
            existing.label = label.trim().to_string();
        }
        let cloned = existing.clone();
        save_config(&cfg)?;
        state.engine.hot_reload_config(&cfg);
        return Ok(cloned);
    }
    cfg.ip_rules.insert(0, entry.clone());
    save_config(&cfg)?;
    state.engine.hot_reload_config(&cfg);
    Ok(entry)
}

#[tauri::command]
fn get_external_source_preview_cmd(source_id: String, limit: Option<usize>) -> Vec<String> {
    let cap = limit.unwrap_or(80).clamp(1, 500);
    let cached = load_external_source_cache_arc(&source_id);
    cached
        .domains
        .iter()
        .chain(cached.cidrs.iter())
        .take(cap)
        .cloned()
        .collect()
}

#[tauri::command]
async fn add_and_sync_source(
    state: State<'_, AppState>,
    name: String,
    url: String,
    list_kind: Option<SiteListKind>,
    kind: Option<SourceKind>,
) -> Result<ExternalSource, String> {
    let clean_url = url.trim().to_string();
    if clean_url.is_empty() {
        return Err(loc(
            "Укажите URL или локальный путь к файлу источника",
            "Enter a source URL or local file path",
        )
        .to_string());
    }
    let user_provided_name = !name.trim().is_empty();
    let clean_name = if user_provided_name {
        name.trim().to_string()
    } else {
        clean_url
            .trim_matches('"')
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(loc("Источник", "Source"))
            .to_string()
    };

    let target_list_kind = list_kind.unwrap_or(match kind {
        Some(SourceKind::DomainExclude | SourceKind::IpExclude | SourceKind::MixedExclude) => {
            SiteListKind::Exclude
        }
        _ => SiteListKind::Include,
    });
    let initial_kind = kind.unwrap_or(match target_list_kind {
        SiteListKind::Include => SourceKind::DomainInclude,
        SiteListKind::Exclude => SourceKind::DomainExclude,
    });

    let mut src = ExternalSource {
        id: format!("src-{}", Uuid::new_v4().simple()),
        name: clean_name,
        url: clean_url,
        kind: initial_kind,
        list_kind: Some(target_list_kind),
        detected_format: None,
        enabled: true,
        last_updated: None,
        item_count: 0,
        last_error: None,
        cached_domains: Vec::new(),
        cached_cidrs: Vec::new(),
        domain_count: 0,
        cidr_count: 0,
        skipped_existing: 0,
    };

    if let Err(err) = sync_external_source(&mut src, !user_provided_name).await {
        src.last_error = Some(err.clone());
        return Err(err);
    }

    let mut cfg = state.config.lock().await;
    reconcile_source_against_config(&mut src, &cfg);
    if src.item_count == 0 {
        return Err(if is_english() {
            format!(
                "All entries from this source ({}) are already covered by built-in groups or your lists",
                src.skipped_existing
            )
        } else {
            format!(
                "Все записи из этого источника ({}) уже покрыты встроенными группами или вашими списками",
                src.skipped_existing
            )
        });
    }
    save_external_source_cache(&src.id, &src.cached_domains, &src.cached_cidrs);
    src.cached_domains.clear();
    src.cached_cidrs.clear();
    cfg.sources.insert(0, src.clone());
    save_config(&cfg)?;
    state.engine.hot_reload_config(&cfg);
    Ok(src)
}

#[tauri::command]
async fn refresh_source_cmd(
    state: State<'_, AppState>,
    source_id: String,
) -> Result<ExternalSource, String> {
    let mut src = {
        let cfg = state.config.lock().await;
        cfg.sources
            .iter()
            .find(|s| s.id == source_id)
            .cloned()
            .ok_or_else(|| loc("Источник не найден", "Source not found").to_string())?
    };

    let sync_res = sync_external_source(&mut src, false).await;
    if let Err(ref e) = sync_res {
        src.last_error = Some(e.clone());
    }

    let mut cfg = state.config.lock().await;
    if sync_res.is_ok() {
        reconcile_source_against_config(&mut src, &cfg);
        save_external_source_cache(&src.id, &src.cached_domains, &src.cached_cidrs);
        src.cached_domains.clear();
        src.cached_cidrs.clear();
    }
    if let Some(slot) = cfg.sources.iter_mut().find(|s| s.id == source_id) {
        *slot = src.clone();
    }
    save_config(&cfg)?;
    state.engine.hot_reload_config(&cfg);

    sync_res?;
    Ok(src)
}

#[tauri::command]
async fn probe_services_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<ServiceProbeResult>, String> {
    if is_strategy_test_busy() {
        return Ok(Vec::new());
    }
    let targets: Vec<ProbeTarget> = {
        let cfg = state.config.lock().await;
        cfg.probe_targets.clone()
    };
    let warp_active = state.warp.is_connected_cached();
    Ok(probe_services_with_warp(&targets, warp_active).await)
}

#[tauri::command]
async fn probe_single_service_cmd(
    state: State<'_, AppState>,
    target_id: String,
) -> Result<Option<ServiceProbeResult>, String> {
    if is_strategy_test_busy() {
        return Ok(None);
    }
    let target: Option<ProbeTarget> = {
        let cfg = state.config.lock().await;
        cfg.probe_targets
            .iter()
            .find(|t| t.id == target_id)
            .cloned()
    };
    let Some(mut pt) = target else {
        return Ok(None);
    };
    pt.enabled = true;
    let warp_active = state.warp.is_connected_cached();
    let mut results = probe_services_with_warp(&[pt], warp_active).await;
    Ok(results.pop())
}

#[tauri::command]
async fn run_benchmark_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<BenchmarkSummary, String> {
    if state.warp.is_active_or_connecting() {
        return Err(loc(
            "Сначала отключите Cloudflare WARP, чтобы запустить автоподбор",
            "Disconnect Cloudflare WARP first to run auto-tuning",
        )
        .to_string());
    }
    if !check_driver_status().installed {
        return Err(loc(
            "Сетевой драйвер ещё не установлен",
            "Network driver is not installed yet",
        )
        .to_string());
    }
    let mut cfg_copy = state.config.lock().await.clone();
    cfg_copy.onboarding_completed = true;
    let summary = run_strategy_benchmark(&app, Arc::clone(&state.engine), &mut cfg_copy).await?;
    let mut cfg = state.config.lock().await;
    cfg.onboarding_completed = true;
    cfg.first_run_tuned = cfg_copy.first_run_tuned;
    cfg.benchmark_targets_snapshot = cfg_copy.benchmark_targets_snapshot;
    cfg.strategies = cfg_copy.strategies;
    cfg.active_strategy_id = cfg_copy.active_strategy_id;
    save_config(&cfg)?;
    sync_tray_ui(&state, &cfg);
    Ok(summary)
}

#[tauri::command]
async fn test_single_strategy_cmd(
    state: State<'_, AppState>,
    strategy_id: String,
) -> Result<SingleStrategyTestResult, String> {
    if state.warp.is_active_or_connecting() {
        return Err(loc(
            "Сначала отключите Cloudflare WARP, чтобы проверить стратегию",
            "Disconnect Cloudflare WARP first to test a strategy",
        )
        .to_string());
    }
    if !check_driver_status().installed {
        return Err(loc(
            "Сетевой драйвер ещё не установлен",
            "Network driver is not installed yet",
        )
        .to_string());
    }
    let cfg_snapshot = state.config.lock().await.clone();
    let result = test_single_strategy(Arc::clone(&state.engine), &cfg_snapshot, &strategy_id).await?;
    {
        let mut cfg = state.config.lock().await;
        let svc_results = extract_service_results_from_probes(&result.probes);
        let mut next_cfg = cfg.clone();
        if let Some(strat) = next_cfg.strategies.iter_mut().find(|s| s.id == result.strategy_id) {
            strat.last_score = Some(result.score);
            strat.last_latency_ms = result.avg_latency_ms;
            strat.service_results.extend(svc_results);
            save_config(&next_cfg)?;
            *cfg = next_cfg;
        }
    }
    Ok(result)
}

#[tauri::command]
async fn tune_service_strategy_cmd(
    app: AppHandle,
    state: State<'_, AppState>,
    service_key: String,
) -> Result<ServiceTuneResult, String> {
    let clean_key = service_key.trim().to_ascii_lowercase();
    if !is_valid_route_override_key(&clean_key) {
        return Err(loc(
            "Неподдерживаемый сервис для подбора маршрута",
            "Unsupported service for route tuning",
        )
        .to_string());
    }
    if state.warp.is_active_or_connecting() {
        return Err(loc(
            "Сначала отключите Cloudflare WARP, чтобы подобрать маршрут",
            "Disconnect Cloudflare WARP first to tune a service route",
        )
        .to_string());
    }
    if !check_driver_status().installed {
        return Err(loc(
            "Сетевой драйвер ещё не установлен",
            "Network driver is not installed yet",
        )
        .to_string());
    }

    let cfg_snapshot = state.config.lock().await.clone();
    let (mut result, was_running) = tune_service_strategy(
        &app,
        Arc::clone(&state.engine),
        &cfg_snapshot,
        &clean_key,
    )
    .await?;

    if result.applied {
        let mut cfg = state.config.lock().await;
        if cfg.active_strategy_id != result.active_strategy_id {
            result.applied = false;
            if !result.tested_results.is_empty() {
                let mut next_cfg = cfg.clone();
                for (strat_id, check) in &result.tested_results {
                    if let Some(s) = next_cfg.strategies.iter_mut().find(|s| s.id == *strat_id) {
                        s.service_results.insert(clean_key.clone(), check.clone());
                    }
                }
                if save_config(&next_cfg).is_ok() {
                    *cfg = next_cfg;
                }
            }
            if was_running && state.engine.is_running() {
                state.engine.hot_reload_config(&cfg);
            } else if !was_running {
                let _ = state.engine.stop();
            }
            return Ok(result);
        }

        if let (Some(ov_id), Some(ov_name)) = (
            result.override_strategy_id.clone(),
            result.override_strategy_name.clone(),
        ) {
            let mut next_cfg = cfg.clone();
            for (strat_id, check) in &result.tested_results {
                if let Some(s) = next_cfg.strategies.iter_mut().find(|s| s.id == *strat_id) {
                    s.service_results.insert(clean_key.clone(), check.clone());
                }
            }
            if let Some(active) = next_cfg
                .strategies
                .iter_mut()
                .find(|s| s.id == result.active_strategy_id)
            {
                active
                    .route_overrides
                    .retain(|ov| ov.service_key != clean_key);
                active.route_overrides.push(ServiceRouteOverride {
                    service_key: clean_key.clone(),
                    strategy_id: ov_id,
                    strategy_name: ov_name.clone(),
                });
            }
            if let Err(err) = save_config(&next_cfg) {
                if was_running && state.engine.is_running() {
                    state.engine.hot_reload_config(&cfg);
                } else if !was_running {
                    let _ = state.engine.stop();
                }
                return Err(err);
            }
            *cfg = next_cfg;
            if was_running {
                if state.engine.is_running() {
                    state.engine.hot_reload_config(&cfg);
                } else {
                    let _ = state.engine.start(&cfg, None);
                }
            } else {
                let _ = state.engine.stop();
            }
            let svc_label = match clean_key.as_str() {
                "youtube" => "YouTube",
                "discord" => "Discord",
                "cloudflare" => "Cloudflare",
                "spotify" => "Spotify",
                other => other,
            };
            state.engine.push_log(
                "success",
                if is_english() {
                    format!(
                        "Dedicated route for {svc_label}: \"{ov_name}\"{}",
                        result
                            .latency_ms
                            .map(|ms| format!(" ({ms} ms)"))
                            .unwrap_or_default()
                    )
                } else {
                    format!(
                        "Отдельный маршрут для {svc_label}: «{ov_name}»{}",
                        result
                            .latency_ms
                            .map(|ms| format!(" ({ms} мс)"))
                            .unwrap_or_default()
                    )
                },
            );
            sync_tray_ui(&state, &cfg);
        }
    } else if !result.tested_results.is_empty() {
        let mut cfg = state.config.lock().await;
        let mut next_cfg = cfg.clone();
        for (strat_id, check) in &result.tested_results {
            if let Some(s) = next_cfg.strategies.iter_mut().find(|s| s.id == *strat_id) {
                s.service_results.insert(clean_key.clone(), check.clone());
            }
        }
        if save_config(&next_cfg).is_ok() {
            *cfg = next_cfg;
        }
    }

    Ok(result)
}

#[tauri::command]
fn cancel_service_tune_cmd() {
    cancel_service_tune();
}

#[tauri::command]
async fn set_service_route_override_cmd(
    state: State<'_, AppState>,
    strategy_id: Option<String>,
    service_key: String,
    override_strategy_id: Option<String>,
) -> Result<AppConfig, String> {
    let clean_key = service_key.trim().to_ascii_lowercase();
    if !is_valid_route_override_key(&clean_key) {
        return Err(loc(
            "Неподдерживаемый сервис для отдельного маршрута",
            "Unsupported service for route override",
        )
        .to_string());
    }

    let mut guard = state.config.lock().await;
    let target_id = strategy_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| guard.active_strategy_id.clone());

    let resolved_override = match override_strategy_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(ov_id) => {
            if ov_id == target_id {
                return Err(loc(
                    "Нельзя назначить стратегию самой себе",
                    "Cannot assign a strategy as its own override",
                )
                .to_string());
            }
            let Some(ov_strat) = guard
                .strategies
                .iter()
                .find(|s| s.builtin && s.id == ov_id)
            else {
                return Err(loc(
                    "Выбранная стратегия для маршрута не найдена",
                    "Selected override strategy was not found",
                )
                .to_string());
            };
            Some((ov_strat.id.clone(), ov_strat.name.clone()))
        }
        None => None,
    };

    let mut next_cfg = guard.clone();
    let Some(target) = next_cfg.strategies.iter_mut().find(|s| s.id == target_id) else {
        return Err(loc("Стратегия не найдена", "Strategy not found").to_string());
    };

    target
        .route_overrides
        .retain(|ov| ov.service_key != clean_key);
    if let Some((ov_id, ov_name)) = resolved_override {
        target.route_overrides.push(ServiceRouteOverride {
            service_key: clean_key,
            strategy_id: ov_id,
            strategy_name: ov_name,
        });
    }

    save_config(&next_cfg)?;
    *guard = next_cfg;
    if state.engine.is_running() && guard.active_strategy_id == target_id {
        state.engine.hot_reload_config(&guard);
    }
    Ok(guard.clone())
}

#[tauri::command]
async fn get_hosts_status_cmd() -> Result<HostsStatus, String> {
    tokio::task::spawn_blocking(inspect_hosts_file)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn reset_hosts_to_default_cmd(
    state: State<'_, AppState>,
) -> Result<HostsResetResult, String> {
    let eng = Arc::clone(&state.engine);
    let res = tokio::task::spawn_blocking(move || eng.reset_hosts())
        .await
        .map_err(|e| e.to_string())??;
    {
        let mut cfg = state.config.lock().await;
        if cfg.hosts_managed_enabled {
            cfg.hosts_managed_enabled = false;
            let _ = save_config(&cfg);
            if state.engine.is_running() {
                state.engine.hot_reload_config(&cfg);
            }
        }
    }
    state.engine.push_log(
        "success",
        if is_english() {
            format!(
                "hosts file reset to default. Backup saved to: {}",
                res.backup_path
            )
        } else {
            format!(
                "Файл hosts сброшен на стандартный. Резервная копия сохранена: {}",
                res.backup_path
            )
        },
    );
    Ok(res)
}

#[tauri::command]
async fn get_hosts_editor_state_cmd(state: State<'_, AppState>) -> Result<HostsEditorState, String> {
    let cfg = state.config.lock().await.clone();
    tokio::task::spawn_blocking(move || build_hosts_editor_state(&cfg))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn fetch_hosts_source_cmd(
    name: String,
    url: String,
    existing_source_id: Option<String>,
    state: State<'_, AppState>,
) -> Result<HostsSourceFetchResult, String> {
    let existing = if let Some(ref sid) = existing_source_id {
        let cfg = state.config.lock().await;
        cfg.hosts_sources.iter().find(|s| s.id == *sid).cloned()
    } else {
        None
    };
    fetch_hosts_source(
        if name.trim().is_empty() {
            None
        } else {
            Some(name.as_str())
        },
        &url,
        existing.as_ref(),
    )
    .await
}

#[tauri::command]
async fn validate_hosts_custom_entry_cmd(
    ip: String,
    domain: String,
    comment: String,
) -> Result<(String, String, String), String> {
    validate_and_sanitize_custom_entry(&ip, &domain, &comment)
}

#[tauri::command]
async fn preview_hosts_file_cmd(payload: HostsApplyPayload) -> Result<String, String> {
    let (content, _) = build_hosts_file_content(
        payload.hosts_managed_enabled,
        &payload.sources,
        &payload.custom_entries,
        &payload.system_entries,
    );
    Ok(content)
}

#[tauri::command]
async fn apply_hosts_changes_cmd(
    payload: HostsApplyPayload,
    state: State<'_, AppState>,
) -> Result<HostsApplyResult, String> {
    let (content, active_entries) = build_hosts_file_content(
        payload.hosts_managed_enabled,
        &payload.sources,
        &payload.custom_entries,
        &payload.system_entries,
    );

    let eng = Arc::clone(&state.engine);
    let content_for_write = content.clone();
    let (_, applied_via) = tokio::task::spawn_blocking(move || {
        eng.write_hosts_content(&content_for_write)
    })
    .await
    .map_err(|e| e.to_string())??;

    let mut cfg = state.config.lock().await;
    cfg.hosts_managed_enabled = payload.hosts_managed_enabled;
    cfg.hosts_sources = payload.sources;
    cfg.hosts_custom_entries = payload.custom_entries;
    save_config(&cfg)?;
    if state.engine.is_running() {
        state.engine.hot_reload_config(&cfg);
    }
    let cfg_clone = cfg.clone();
    drop(cfg);

    let editor = tokio::task::spawn_blocking(move || build_hosts_editor_state(&cfg_clone))
        .await
        .map_err(|e| e.to_string())?;

    state.engine.push_log(
        "success",
        if is_english() {
            format!("hosts file updated ({active_entries} active OpenWay entries)")
        } else {
            format!("Файл hosts обновлён (активных записей OpenWay: {active_entries})")
        },
    );

    Ok(HostsApplyResult {
        config: state.config.lock().await.clone(),
        editor,
        active_entries,
        applied_via,
    })
}

#[tauri::command]
async fn get_vpn_status_cmd(state: State<'_, AppState>) -> Result<VpnStatus, String> {
    let ignore_managed_warp =
        state.warp.is_managed_active() || state.warp.is_active_or_connecting();
    let mut vpn = tokio::task::spawn_blocking(detect_active_vpn)
        .await
        .map_err(|e| e.to_string())?;
    if ignore_managed_warp {
        strip_managed_warp_from_vpn_status(&mut vpn);
    }
    Ok(vpn)
}

#[tauri::command]
async fn stop_conflicting_dpi_tools_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let eng = Arc::clone(&state.engine);
    let stopped = tokio::task::spawn_blocking(move || eng.stop_conflicting_dpi_tools())
        .await
        .map_err(|e| e.to_string())??;
    if !stopped.is_empty() {
        state.engine.push_log(
            "info",
            if is_english() {
                format!("Stopped conflicting tools: {}", stopped.join(", "))
            } else {
                format!("Остановлены конфликтующие утилиты: {}", stopped.join(", "))
            },
        );
    }
    Ok(stopped)
}

#[tauri::command]
async fn stop_vpn_conflict_cmd(
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let user_proxy_active = tokio::task::spawn_blocking(has_user_wininet_proxy)
        .await
        .map_err(|e| e.to_string())?;
    let eng = Arc::clone(&state.engine);
    let mut stopped = tokio::task::spawn_blocking(move || {
        eng.stop_conflicting_vpn_tools(user_proxy_active)
    })
    .await
    .map_err(|e| e.to_string())??;

    // Disable per-user WinINET proxy AFTER stopping VPN processes so an exiting client
    // does not leave or re-enable ProxyEnable = 1.
    let still_has_user_proxy = user_proxy_active
        || tokio::task::spawn_blocking(has_user_wininet_proxy)
            .await
            .unwrap_or(false);
    if still_has_user_proxy {
        if let Some(proxy_label) = tokio::task::spawn_blocking(disable_user_wininet_proxy)
            .await
            .map_err(|e| e.to_string())??
        {
            if !stopped.iter().any(|s| s.eq_ignore_ascii_case(&proxy_label)) {
                stopped.push(proxy_label);
            }
        }
    }

    if !stopped.is_empty() {
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;
        state.engine.push_log(
            "info",
            if is_english() {
                format!("Stopped conflicting VPN / proxy: {}", stopped.join(", "))
            } else {
                format!("Остановлены конфликтующие VPN / прокси: {}", stopped.join(", "))
            },
        );
    }
    Ok(stopped)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdBlockPreviewResponse {
    domain: String,
    coverage: AdBlockCoverageInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdBlockBulkAddResult {
    config: AppConfig,
    added: usize,
    skipped_existing: usize,
    invalid: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdBlockSourceSyncResult {
    config: AppConfig,
    source: AdBlockSource,
    added_count: usize,
    skipped_existing: usize,
}

#[tauri::command]
async fn preview_adblock_domain_cmd(
    raw_input: String,
    allow: bool,
    state: State<'_, AppState>,
) -> Result<AdBlockPreviewResponse, String> {
    let domain = parse_exact_domain(&raw_input)?;
    let cfg = state.config.lock().await;
    let coverage = find_adblock_domain_coverage(&cfg, &domain, allow);
    Ok(AdBlockPreviewResponse { domain, coverage })
}

#[tauri::command]
async fn add_adblock_user_rules_cmd(
    raw_input: String,
    allow: bool,
    state: State<'_, AppState>,
) -> Result<AdBlockBulkAddResult, String> {
    let (items, invalid) = parse_bulk_exact_domains(&raw_input);
    if items.is_empty() {
        return Err(loc(
            "Введите корректный домен (например, ads.example.com)",
            "Enter a valid domain (e.g. ads.example.com)",
        )
        .to_string());
    }

    let mut cfg = state.config.lock().await;
    let mut added = 0usize;
    let mut skipped_existing = 0usize;
    let mut rejected_protected = 0usize;

    for domain in items {
        if !allow && engine::matcher::is_protected_update_domain(&domain) {
            rejected_protected += 1;
            continue;
        }
        let cov = find_adblock_domain_coverage(&cfg, &domain, allow);
        if cov.already_in_user_rules
            || (!allow && (cov.covered_by_group.is_some() || cov.covered_by_source.is_some()))
        {
            skipped_existing += 1;
            continue;
        }
        cfg.adblock_user_rules.insert(
            0,
            AdBlockUserRule {
                id: format!("ab-rule-{}", Uuid::new_v4().simple()),
                domain,
                enabled: true,
                allow,
            },
        );
        added += 1;
    }

    if added == 0 && skipped_existing == 0 && rejected_protected > 0 {
        return Err(loc(
            "Домены обновлений Foidy OpenWay защищены и не могут быть заблокированы",
            "Foidy OpenWay update domains are protected and cannot be blocked",
        )
        .to_string());
    }

    if added > 0 {
        save_config(&cfg)?;
        refresh_adblock_configured_rules(&state, &cfg);
        if state.engine.is_running() {
            state.engine.hot_reload_config(&cfg);
        }
    }

    Ok(AdBlockBulkAddResult {
        config: cfg.clone(),
        added,
        skipped_existing,
        invalid,
    })
}

#[tauri::command]
async fn add_and_sync_adblock_source_cmd(
    name: String,
    url: String,
    state: State<'_, AppState>,
) -> Result<AdBlockSourceSyncResult, String> {
    let clean_url = url.trim().to_string();
    if clean_url.is_empty() {
        return Err(loc(
            "Укажите ссылку на список антирекламы",
            "Enter a filter list URL or file path",
        )
        .to_string());
    }

    let cfg_snapshot = state.config.lock().await.clone();
    if cfg_snapshot
        .adblock_sources
        .iter()
        .any(|s| s.url.eq_ignore_ascii_case(&clean_url))
    {
        return Err(loc(
            "Этот источник антирекламы уже подключён",
            "This filter list is already connected",
        )
        .to_string());
    }

    let clean_name = if name.trim().is_empty() {
        clean_url
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(loc("Внешняя база", "External Filter List"))
            .to_string()
    } else {
        name.trim().to_string()
    };

    let mut src = AdBlockSource {
        id: format!("ab-src-{}", Uuid::new_v4().simple()),
        name: clean_name,
        url: clean_url,
        enabled: true,
        last_updated: None,
        item_count: 0,
        last_error: None,
        cached_domains: Vec::new(),
        skipped_existing: 0,
    };

    let added_count = sync_adblock_source(&mut src, &cfg_snapshot).await?;
    let skipped_existing = src.skipped_existing;

    let mut cfg = state.config.lock().await;
    cfg.adblock_sources.push(src.clone());
    save_config(&cfg)?;
    refresh_adblock_configured_rules(&state, &cfg);
    if state.engine.is_running() {
        state.engine.hot_reload_config(&cfg);
    }

    Ok(AdBlockSourceSyncResult {
        config: cfg.clone(),
        source: src,
        added_count,
        skipped_existing,
    })
}

#[tauri::command]
async fn refresh_adblock_source_cmd(
    source_id: String,
    state: State<'_, AppState>,
) -> Result<AdBlockSourceSyncResult, String> {
    let cfg_snapshot = state.config.lock().await.clone();
    let mut src = cfg_snapshot
        .adblock_sources
        .iter()
        .find(|s| s.id == source_id)
        .cloned()
        .ok_or_else(|| {
            loc(
                "Источник антирекламы не найден",
                "Filter list not found",
            )
            .to_string()
        })?;

    let added_count = sync_adblock_source(&mut src, &cfg_snapshot).await?;
    let skipped_existing = src.skipped_existing;

    let mut cfg = state.config.lock().await;
    if let Some(target) = cfg.adblock_sources.iter_mut().find(|s| s.id == source_id) {
        *target = src.clone();
    }
    save_config(&cfg)?;
    refresh_adblock_configured_rules(&state, &cfg);
    if state.engine.is_running() {
        state.engine.hot_reload_config(&cfg);
    }

    Ok(AdBlockSourceSyncResult {
        config: cfg.clone(),
        source: src,
        added_count,
        skipped_existing,
    })
}

#[tauri::command]
async fn remove_adblock_source_cmd(
    source_id: String,
    state: State<'_, AppState>,
) -> Result<AppConfig, String> {
    delete_adblock_source_cache(&source_id);
    let mut cfg = state.config.lock().await;
    cfg.adblock_sources.retain(|s| s.id != source_id);
    save_config(&cfg)?;
    refresh_adblock_configured_rules(&state, &cfg);
    if state.engine.is_running() {
        state.engine.hot_reload_config(&cfg);
    }
    Ok(cfg.clone())
}

#[tauri::command]
async fn run_diagnostics_cmd(state: State<'_, AppState>) -> Result<DiagnosticsReport, String> {
    let eng = Arc::clone(&state.engine);
    let doh_enabled = state.config.lock().await.doh_enabled;
    let ignore_managed_warp =
        state.warp.is_managed_active() || state.warp.is_active_or_connecting();
    tokio::task::spawn_blocking(move || {
        let svc = eng.service_status();
        let running = eng.is_running();
        run_diagnostics(running, doh_enabled, &svc, ignore_managed_warp)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn emergency_reset_cmd(state: State<'_, AppState>) -> Result<String, String> {
    let eng = Arc::clone(&state.engine);
    let msg = tokio::task::spawn_blocking(move || eng.emergency_reset_driver())
        .await
        .map_err(|e| e.to_string())??;
    state.vpn_auto_paused.store(false, Ordering::SeqCst);
    state.bypass_paused_by_warp.store(false, Ordering::SeqCst);
    benchmark::clear_youtube_ggc_cache();
    let cfg = state.config.lock().await.clone();
    sync_tray_ui(&state, &cfg);
    Ok(msg)
}

#[cfg(windows)]
fn wait_for_parent_pid_exit_if_requested() {
    let pid_opt = std::env::args().find_map(|arg| {
        arg.strip_prefix("--wait-pid=")
            .and_then(|s| s.parse::<u32>().ok())
    });
    let Some(pid) = pid_opt else {
        return;
    };
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };
    unsafe {
        if let Ok(handle) = OpenProcess(PROCESS_SYNCHRONIZE, false, pid) {
            let _ = WaitForSingleObject(handle, 5_000);
            let _ = CloseHandle(handle);
        }
    }
}

#[cfg(not(windows))]
fn wait_for_parent_pid_exit_if_requested() {}

#[cfg(windows)]
mod win_shutdown {
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Arc, OnceLock};

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, PostQuitMessage, RegisterClassW, WINDOW_EX_STYLE,
        WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
    };

    use crate::service::EngineBridge;
    use crate::tg_proxy::TgProxyManager;

    struct CleanupTargets {
        engine: Arc<EngineBridge>,
        tg_proxy: Arc<TgProxyManager>,
    }

    static TARGETS: OnceLock<CleanupTargets> = OnceLock::new();
    static SINK_HWND: AtomicIsize = AtomicIsize::new(0);

    unsafe extern "system" fn shutdown_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if msg == WM_QUERYENDSESSION || msg == WM_ENDSESSION {
            if let Some(t) = TARGETS.get() {
                let _ = t.engine.stop();
                t.tg_proxy.stop();
            }
            if msg == WM_QUERYENDSESSION {
                return LRESULT(1);
            }
            if wparam.0 != 0 {
                crate::ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
                crate::release_named_app_mutex();
                PostQuitMessage(0);
                return LRESULT(0);
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    pub fn install_standalone_hook(engine: Arc<EngineBridge>, tg_proxy: Arc<TgProxyManager>) {
        let _ = TARGETS.set(CleanupTargets { engine, tg_proxy });
        if SINK_HWND.load(Ordering::Acquire) != 0 {
            return;
        }
        let class_name = crate::ecosystem::to_wide("FoidyOpenWayShutdownSink");
        unsafe {
            let hinst: HINSTANCE = GetModuleHandleW(None)
                .map(|m| HINSTANCE(m.0))
                .unwrap_or(HINSTANCE(std::ptr::null_mut()));
            let wc = WNDCLASSW {
                lpfnWndProc: Some(shutdown_wndproc),
                hInstance: hinst,
                lpszClassName: PCWSTR(class_name.as_ptr()),
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);
            if let Ok(hwnd) = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                PCWSTR(class_name.as_ptr()),
                PCWSTR(class_name.as_ptr()),
                WS_OVERLAPPED,
                0,
                0,
                0,
                0,
                HWND::default(),
                None,
                hinst,
                None,
            ) {
                if !hwnd.0.is_null() {
                    SINK_HWND.store(hwnd.0 as isize, Ordering::Release);
                }
            }
        }
    }
}

fn main() {
    if std::env::args().any(|a| a == "--service") {
        if let Err(e) = service::run_windows_service() {
            eprintln!("Foidy OpenWay service error: {e}");
            std::process::exit(1);
        }
        return;
    }
    if std::env::args().any(|a| a == "--install-service") {
        match service::install_and_start_service() {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("Foidy OpenWay service install error: {e}");
                std::process::exit(1);
            }
        }
    }
    if std::env::args().any(|a| a == "--uninstall-service") {
        let _ = service::uninstall_service();
        std::process::exit(0);
    }
    {
        let mut args = std::env::args();
        while let Some(arg) = args.next() {
            if arg == "--apply-hosts" {
                if let Some(path_arg) = args.next() {
                    let path = std::path::PathBuf::from(path_arg);
                    match apply_hosts_from_staged_file(&path) {
                        Ok(()) => std::process::exit(0),
                        Err(e) => {
                            eprintln!("Foidy OpenWay hosts apply error: {e}");
                            std::process::exit(1);
                        }
                    }
                }
                std::process::exit(1);
            }
        }
    }

    wait_for_parent_pid_exit_if_requested();
    configure_webview2_environment();

    let launched_updated_arg = std::env::args().any(|a| a == "--updated");
    if launched_updated_arg {
        JUST_UPDATED.store(true, Ordering::SeqCst);
    }

    let launched_autostart_arg = std::env::args().any(|a| a == "--autostart");
    let launched_minimized_arg = std::env::args().any(|a| a == "--minimized");
    let initial_cfg = load_config();
    let minimize_to_tray_enabled = initial_cfg.close_action == CloseAction::MinimizeToTray;
    let should_start_in_tray = match initial_cfg.resolved_start_in_tray_mode() {
        StartInTrayMode::Always => true,
        StartInTrayMode::Autostart => launched_autostart_arg || launched_minimized_arg,
        StartInTrayMode::Never => launched_minimized_arg,
    };
    let start_in_tray = !launched_updated_arg
        && !initial_cfg.needs_mandatory_retune()
        && minimize_to_tray_enabled
        && should_start_in_tray;
    START_HIDDEN_IN_TRAY.store(start_in_tray, Ordering::SeqCst);

    let engine = Arc::new(EngineBridge::new());
    let initial_svc = engine
        .ensure_service_connected(false)
        .unwrap_or_else(|_| engine.service_status());
    let service_ready_init = initial_svc.connected || initial_svc.fallback_elevated;

    let tg_proxy = Arc::new(TgProxyManager::new());
    let warp_mgr = Arc::new(WarpManager::new());
    let driver_installing = Arc::new(AtomicBool::new(false));
    let driver_already_installed = check_driver_status().installed;

    let mut initial_vpn_auto_paused = false;
    let mut initial_bypass_paused_by_warp = false;
    if service_ready_init
        && initial_cfg.auto_start_bypass
        && !initial_cfg.needs_mandatory_retune()
        && driver_already_installed
    {
        let boot_adapters = inspect_windows_up_vpn_adapters();
        let warp_active_at_boot = warp::detect_warp_cli().is_some()
            && boot_adapters
                .iter()
                .any(|(_, label)| *label == "Cloudflare WARP");
        if warp_active_at_boot {
            initial_bypass_paused_by_warp = true;
            engine.push_log(
                "info",
                loc(
                    "[WARP] Туннель уже активен при запуске – основной DPI-обход приостановлен до отключения WARP",
                    "[WARP] Tunnel already active at launch – DPI bypass paused until WARP disconnects",
                ),
            );
        } else {
            let boot_vpn = if initial_cfg.auto_pause_on_vpn {
                let mut v = detect_active_vpn();
                if warp::detect_warp_cli().is_some() {
                    strip_managed_warp_from_vpn_status(&mut v);
                }
                if v.active { Some(v) } else { None }
            } else {
                None
            };
            if let Some(vpn) = boot_vpn {
                initial_vpn_auto_paused = true;
                engine.push_log(
                    "info",
                    if is_english() {
                        format!(
                            "Bypass paused automatically at launch while VPN is active ({})",
                            vpn.detected_vpns.join(", ")
                        )
                    } else {
                        format!(
                            "Обход автоматически приостановлен при запуске на время работы VPN ({})",
                            vpn.detected_vpns.join(", ")
                        )
                    },
                );
            } else if let Err(err) = engine.start(&initial_cfg, None) {
                engine.push_log(
                    "warn",
                    if is_english() {
                        format!("Auto-start bypass failed: {err}")
                    } else {
                        format!("Автозапуск обхода не выполнен: {err}")
                    },
                );
            }
        }
    }

    let initial_ab_rules = engine::matcher::AdBlockMatcher::count_configured_rules(&initial_cfg);
    let init_dark = initial_cfg.theme_mode != "light";
    let init_hc = initial_cfg.high_contrast;
    let init_oled = initial_cfg.theme == "oled";
    let app_state = AppState {
        config: Mutex::new(initial_cfg.clone()),
        engine: Arc::clone(&engine),
        tg_proxy: Arc::clone(&tg_proxy),
        warp: Arc::clone(&warp_mgr),
        warp_toggle_lock: Mutex::new(()),
        driver_installing: Arc::clone(&driver_installing),
        vpn_auto_paused: AtomicBool::new(initial_vpn_auto_paused),
        bypass_paused_by_warp: AtomicBool::new(initial_bypass_paused_by_warp),
        pending_warp_action: std::sync::Mutex::new(None),
        adblock_configured_rules: AtomicUsize::new(initial_ab_rules),
        tray: std::sync::Mutex::new(None),
        saved_window_bounds: std::sync::Mutex::new(None),
        last_active_tab: std::sync::Mutex::new("home".to_string()),
        ui_theme_dark: AtomicBool::new(init_dark),
        ui_theme_hc: AtomicBool::new(init_hc),
        ui_theme_oled: AtomicBool::new(init_oled),
        close_to_tray: AtomicBool::new(minimize_to_tray_enabled),
        last_update_info: std::sync::Mutex::new(None),
        pending_import_profile_path: std::sync::Mutex::new(None),
    };

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_or_create_main_window(app);
        }))
        .manage(app_state)
        .setup(move |app| {
            acquire_named_app_mutex();
            std::thread::spawn(autostart::refresh_autostart_path_if_enabled);

            #[cfg(windows)]
            win_shutdown::install_standalone_hook(Arc::clone(&engine), Arc::clone(&tg_proxy));

            if !start_in_tray {
                create_main_window(app.handle());
            }

            {
                let app_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    if let Some(st) = app_handle.try_state::<AppState>() {
                        let snap = st.warp.refresh_status().await;
                        let cfg = st.config.lock().await.clone();
                        sync_tray_ui(&st, &cfg);
                        let _ = app_handle.emit("warp-status-changed", &snap);
                    }
                });
            }

            if initial_cfg.tg_proxy_enabled {
                let tg_ref = Arc::clone(&tg_proxy);
                let engine_log = Arc::clone(&engine);
                let tg_port = initial_cfg.tg_proxy_port;
                tauri::async_runtime::spawn(async move {
                    match tg_ref.start(tg_port).await {
                        Ok(s) => engine_log.push_log(
                            "success",
                            if is_english() {
                                format!(
                                    "Local Telegram Desktop proxy started on 127.0.0.1:{}",
                                    s.port
                                )
                            } else {
                                format!(
                                    "Локальный прокси для Telegram Desktop запущен на 127.0.0.1:{}",
                                    s.port
                                )
                            },
                        ),
                        Err(e) => engine_log.push_log("warn", e),
                    }
                });
            }

            {
                let app_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let net_notify = Arc::new(tokio::sync::Notify::new());
                    let registered = register_windows_network_change_notify(Arc::clone(&net_notify));
                    let mut prev_vpn_adapters = tokio::task::spawn_blocking(inspect_windows_up_vpn_adapters)
                        .await
                        .unwrap_or_default();
                    let mut prev_proxy_active = tokio::task::spawn_blocking(has_user_wininet_proxy)
                        .await
                        .unwrap_or(false);
                    let mut last_emitted_vpn: Option<(bool, Vec<String>)> = None;
                    let mut last_paused_check = std::time::Instant::now();
                    loop {
                        let woke_by_net_event = if registered {
                            tokio::select! {
                                _ = net_notify.notified() => {
                                    tokio::time::sleep(std::time::Duration::from_millis(650)).await;
                                    true
                                }
                                _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => false,
                            }
                        } else {
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                            false
                        };
                        let Some(st) = app_handle.try_state::<AppState>() else {
                            break;
                        };
                        let was_auto_paused = st.vpn_auto_paused.load(Ordering::SeqCst);
                        let was_warp_paused = st.bypass_paused_by_warp.load(Ordering::SeqCst);
                        let engine_running = st.engine.is_running();
                        let auto_pause_cfg = {
                            let cfg = st.config.lock().await;
                            cfg.auto_pause_on_vpn
                        };

                        let Ok(curr_adapters) =
                            tokio::task::spawn_blocking(inspect_windows_up_vpn_adapters).await
                        else {
                            continue;
                        };
                        let adapters_changed = curr_adapters != prev_vpn_adapters;
                        if adapters_changed {
                            benchmark::clear_youtube_ggc_cache();
                            prev_vpn_adapters = curr_adapters;
                        }

                        if !woke_by_net_event {
                            let need_auto_pause_poll =
                                auto_pause_cfg && (engine_running || was_auto_paused);
                            if !need_auto_pause_poll && !was_warp_paused {
                                continue;
                            }
                            let proxy_now = if need_auto_pause_poll {
                                tokio::task::spawn_blocking(has_user_wininet_proxy)
                                    .await
                                    .unwrap_or(false)
                            } else {
                                prev_proxy_active
                            };
                            let proxy_changed = proxy_now != prev_proxy_active;
                            let active_proxy_needs_pause = need_auto_pause_poll
                                && !was_auto_paused
                                && proxy_now
                                && engine_running;
                            let paused_safety_recheck = (was_auto_paused || was_warp_paused)
                                && last_paused_check.elapsed()
                                    >= std::time::Duration::from_secs(30);
                            if !adapters_changed
                                && !proxy_changed
                                && !active_proxy_needs_pause
                                && !paused_safety_recheck
                            {
                                continue;
                            }
                            prev_proxy_active = proxy_now;
                            if was_auto_paused || was_warp_paused {
                                last_paused_check = std::time::Instant::now();
                            }
                        } else if !adapters_changed
                            && !was_auto_paused
                            && !was_warp_paused
                            && !auto_pause_cfg
                        {
                            continue;
                        }

                        let Ok(mut vpn) = tokio::task::spawn_blocking(detect_active_vpn).await else {
                            continue;
                        };
                        prev_proxy_active = vpn.system_proxy.is_some();
                        if st.warp.is_managed_active() || st.warp.is_active_or_connecting() {
                            strip_managed_warp_from_vpn_status(&mut vpn);
                        }
                        let vpn_sig = (vpn.active, vpn.detected_vpns.clone());
                        if woke_by_net_event || last_emitted_vpn.as_ref() != Some(&vpn_sig) {
                            last_emitted_vpn = Some(vpn_sig);
                            let _ = app_handle.emit("vpn-status-changed", &vpn);
                        }

                        let cfg = st.config.lock().await.clone();
                        if st.bypass_paused_by_warp.load(Ordering::SeqCst) && !st.warp.is_busy() {
                            let warp_snap = st.warp.refresh_status().await;
                            let _ = app_handle.emit("warp-status-changed", &warp_snap);
                            resume_bypass_if_warp_disconnected_externally(&app_handle, &st, &cfg);
                        }
                        if st.warp.is_managed_active()
                            && st.bypass_paused_by_warp.load(Ordering::SeqCst)
                        {
                            continue;
                        }
                        if !cfg.auto_pause_on_vpn {
                            st.vpn_auto_paused.store(false, Ordering::SeqCst);
                            continue;
                        }
                        if vpn.active && st.engine.is_running() {
                            let _ = st.engine.stop();
                            st.vpn_auto_paused.store(true, Ordering::SeqCst);
                            st.engine.push_log(
                                "info",
                                if is_english() {
                                    format!(
                                        "Bypass paused automatically while VPN is active ({})",
                                        vpn.detected_vpns.join(", ")
                                    )
                                } else {
                                    format!(
                                        "Обход автоматически приостановлен на время работы VPN ({})",
                                        vpn.detected_vpns.join(", ")
                                    )
                                },
                            );
                            sync_tray_ui(&st, &cfg);
                            let _ = app_handle.emit(
                                "vpn-auto-pause-changed",
                                VpnAutoPauseEvent {
                                    paused: true,
                                    vpns: vpn.detected_vpns,
                                },
                            );
                        } else if !vpn.active && st.vpn_auto_paused.load(Ordering::SeqCst) {
                            st.vpn_auto_paused.store(false, Ordering::SeqCst);
                            if !st.engine.is_running()
                                && !cfg.needs_mandatory_retune()
                                && check_driver_status().installed
                            {
                                let _ = st.engine.start(&cfg, None);
                                st.engine.push_log(
                                    "success",
                                    if is_english() {
                                        "VPN disconnected – bypass resumed automatically".to_string()
                                    } else {
                                        "VPN отключён – обход автоматически возобновлён".to_string()
                                    },
                                );
                                sync_tray_ui(&st, &cfg);
                                let _ = app_handle.emit(
                                    "vpn-auto-pause-changed",
                                    VpnAutoPauseEvent {
                                        paused: false,
                                        vpns: Vec::new(),
                                    },
                                );
                            }
                        }
                    }
                });
            }

            if initial_cfg.auto_sync_sources == "on_startup" {
                let app_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(18)).await;
                    let Some(st) = app_handle.try_state::<AppState>() else {
                        return;
                    };
                    let cfg_snapshot = st.config.lock().await.clone();
                    let (enabled_sources, enabled_ab_sources) =
                        collect_startup_sync_targets(&cfg_snapshot);
                    if enabled_sources.is_empty() && enabled_ab_sources.is_empty() {
                        return;
                    }

                    let mut updated_sources: Vec<ExternalSource> = Vec::new();
                    for mut src in enabled_sources {
                        let still_active = {
                            let live = st.config.lock().await;
                            live.auto_sync_sources == "on_startup"
                                && live.sources.iter().any(|s| s.id == src.id && s.enabled)
                        };
                        if !still_active {
                            continue;
                        }
                        if sync_external_source(&mut src, false).await.is_ok() {
                            reconcile_source_against_config(&mut src, &cfg_snapshot);
                            save_external_source_cache(
                                &src.id,
                                &src.cached_domains,
                                &src.cached_cidrs,
                            );
                            src.cached_domains.clear();
                            src.cached_cidrs.clear();
                            updated_sources.push(src);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    }

                    let mut updated_ab_sources: Vec<AdBlockSource> = Vec::new();
                    for mut src in enabled_ab_sources {
                        let still_active = {
                            let live = st.config.lock().await;
                            live.auto_sync_sources == "on_startup"
                                && live.adblock_enabled
                                && live
                                    .adblock_sources
                                    .iter()
                                    .any(|s| s.id == src.id && s.enabled)
                        };
                        if !still_active {
                            continue;
                        }
                        if sync_adblock_source(&mut src, &cfg_snapshot).await.is_ok() {
                            updated_ab_sources.push(src);
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    }

                    if updated_sources.is_empty() && updated_ab_sources.is_empty() {
                        return;
                    }

                    let mut cfg = st.config.lock().await;
                    for upd in updated_sources {
                        if let Some(slot) = cfg.sources.iter_mut().find(|s| s.id == upd.id) {
                            let still_enabled = slot.enabled;
                            *slot = upd;
                            slot.enabled = still_enabled;
                        }
                    }
                    for upd in updated_ab_sources {
                        if let Some(slot) =
                            cfg.adblock_sources.iter_mut().find(|s| s.id == upd.id)
                        {
                            let still_enabled = slot.enabled;
                            *slot = upd;
                            slot.enabled = still_enabled;
                        }
                    }
                    let _ = save_config(&cfg);
                    refresh_adblock_configured_rules(&st, &cfg);
                    if st.engine.is_running() {
                        st.engine.hot_reload_config(&cfg);
                    }
                    drop(cfg);
                    let _ = app_handle.emit("sources-auto-synced", ());
                });
            }

            if !service_ready_init && !initial_svc.installed && !start_in_tray {
                let app_handle = app.handle().clone();
                let engine_ref = Arc::clone(&engine);
                let installing_flag = Arc::clone(&driver_installing);
                let auto_start =
                    initial_cfg.auto_start_bypass && !initial_cfg.needs_mandatory_retune();

                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(450)).await;
                    let eng_clone = Arc::clone(&engine_ref);
                    if let Ok(Ok(svc)) =
                        tokio::task::spawn_blocking(move || eng_clone.ensure_service_connected(true))
                            .await
                    {
                        let _ = app_handle.emit("service-status-changed", &svc);
                        if svc.connected || svc.fallback_elevated {
                            if !check_driver_status().installed
                                && !installing_flag.swap(true, Ordering::SeqCst)
                            {
                                let _ = app_handle.emit(
                                    "driver-install-state",
                                    DriverInstallEvent {
                                        installing: true,
                                        installed: false,
                                        error: None,
                                    },
                                );
                                let res = engine_ref.install_driver().await;
                                installing_flag.store(false, Ordering::SeqCst);
                                if let Ok(st) = res {
                                    let _ = app_handle.emit(
                                        "driver-install-state",
                                        DriverInstallEvent {
                                            installing: false,
                                            installed: st.installed,
                                            error: None,
                                        },
                                    );
                                }
                            }
                            if auto_start
                                && check_driver_status().installed
                                && !engine_ref.is_running()
                            {
                                if let Some(st) = app_handle.try_state::<AppState>() {
                                    let cfg = st.config.lock().await.clone();
                                    let _ = engine_ref.start(&cfg, None);
                                    sync_tray_ui(&st, &cfg);
                                }
                            }
                        }
                    }
                });
            }

            if service_ready_init && !driver_already_installed {
                let app_handle = app.handle().clone();
                let installing_flag = Arc::clone(&driver_installing);
                let engine_ref = Arc::clone(&engine);
                let auto_start =
                    initial_cfg.auto_start_bypass && !initial_cfg.needs_mandatory_retune();

                installing_flag.store(true, Ordering::SeqCst);
                tauri::async_runtime::spawn(async move {
                    let _ = app_handle.emit(
                        "driver-install-state",
                        DriverInstallEvent {
                            installing: true,
                            installed: false,
                            error: None,
                        },
                    );
                    engine_ref.push_log(
                        "info",
                        loc(
                            "Первый запуск: автоматическая установка сетевого драйвера...",
                            "First launch: installing network driver automatically...",
                        ),
                    );

                    match engine_ref.install_driver().await {
                        Ok(status) => {
                            installing_flag.store(false, Ordering::SeqCst);
                            engine_ref.push_log(
                                "success",
                                loc(
                                    "Сетевой драйвер автоматически установлен",
                                    "Network driver installed automatically",
                                ),
                            );
                            if auto_start && status.installed {
                                if let Some(st) = app_handle.try_state::<AppState>() {
                                    let cfg = st.config.lock().await.clone();
                                    let _ = engine_ref.start(&cfg, None);
                                    sync_tray_ui(&st, &cfg);
                                }
                            }
                            let _ = app_handle.emit(
                                "driver-install-state",
                                DriverInstallEvent {
                                    installing: false,
                                    installed: status.installed,
                                    error: None,
                                },
                            );
                        }
                        Err(err) => {
                            installing_flag.store(false, Ordering::SeqCst);
                            engine_ref.push_log("error", &err);
                            let _ = app_handle.emit(
                                "driver-install-state",
                                DriverInstallEvent {
                                    installing: false,
                                    installed: false,
                                    error: Some(err),
                                },
                            );
                        }
                    }
                });
            }

            let bypass_active_init = engine.is_running();
            let init_labels = tray_labels(bypass_active_init, initial_cfg.language == "en");
            let status_item = MenuItem::with_id(
                app,
                "tray_status",
                init_labels.status,
                false,
                None::<&str>,
            )?;
            let sep_top = PredefinedMenuItem::separator(app)?;
            let open_item =
                MenuItem::with_id(app, "open", init_labels.open, true, None::<&str>)?;
            let toggle_bypass_item = MenuItem::with_id(
                app,
                "toggle_bypass",
                init_labels.toggle_bypass,
                true,
                None::<&str>,
            )?;
            let game_filter_item = CheckMenuItem::with_id(
                app,
                "toggle_game_filter",
                init_labels.game_filter,
                true,
                initial_cfg.game_filter_enabled,
                None::<&str>,
            )?;
            let tg_proxy_item = CheckMenuItem::with_id(
                app,
                "toggle_tg_proxy",
                init_labels.tg_proxy,
                true,
                initial_cfg.tg_proxy_enabled,
                None::<&str>,
            )?;
            let warp_item = CheckMenuItem::with_id(
                app,
                "toggle_warp",
                init_labels.warp,
                true,
                false,
                None::<&str>,
            )?;
            let sep_bottom = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", init_labels.quit, true, None::<&str>)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status_item,
                    &sep_top,
                    &open_item,
                    &toggle_bypass_item,
                    &game_filter_item,
                    &tg_proxy_item,
                    &warp_item,
                    &sep_bottom,
                    &quit_item,
                ],
            )?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip(init_labels.tooltip)
                .on_menu_event(|app, ev| match ev.id.as_ref() {
                    "open" => {
                        show_or_create_main_window(app);
                    }
                    "toggle_bypass" => {
                        if !check_driver_status().installed {
                            return;
                        }
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(st) = app_handle.try_state::<AppState>() {
                                if !st.engine.is_running() && st.warp.is_active_or_connecting() {
                                    let cfg = st.config.lock().await.clone();
                                    sync_tray_ui(&st, &cfg);
                                    return;
                                }
                                st.vpn_auto_paused.store(false, Ordering::SeqCst);
                                st.bypass_paused_by_warp.store(false, Ordering::SeqCst);
                                let cfg = st.config.lock().await.clone();
                                if st.engine.is_running() {
                                    let _ = st.engine.stop();
                                } else if cfg.needs_mandatory_retune() {
                                    show_or_create_main_window(&app_handle);
                                    let _ = app_handle.emit("retune-required", ());
                                } else {
                                    let _ = st.engine.start(&cfg, None);
                                }
                                sync_tray_ui(&st, &cfg);
                                let _ = app_handle.emit("tray-state-changed", ());
                            }
                        });
                    }
                    "toggle_game_filter" => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(st) = app_handle.try_state::<AppState>() {
                                let mut cfg = st.config.lock().await;
                                cfg.game_filter_enabled = !cfg.game_filter_enabled;
                                let _ = save_config(&cfg);
                                if st.engine.is_running() {
                                    let _ = st.engine.start(&cfg, None);
                                }
                                sync_tray_ui(&st, &cfg);
                                let _ = app_handle.emit("tray-state-changed", ());
                            }
                        });
                    }
                    "toggle_tg_proxy" => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(st) = app_handle.try_state::<AppState>() {
                                let mut cfg = st.config.lock().await;
                                cfg.tg_proxy_enabled = !cfg.tg_proxy_enabled;
                                let _ = save_config(&cfg);
                                if cfg.tg_proxy_enabled {
                                    match st.tg_proxy.start(cfg.tg_proxy_port).await {
                                        Ok(s) => st.engine.push_log(
                                            "success",
                                            if is_english() {
                                                format!(
                                                    "Local Telegram Desktop proxy started on 127.0.0.1:{}",
                                                    s.port
                                                )
                                            } else {
                                                format!(
                                                    "Локальный прокси для Telegram Desktop запущен на 127.0.0.1:{}",
                                                    s.port
                                                )
                                            },
                                        ),
                                        Err(err) => st.engine.push_log("warn", err),
                                    }
                                } else {
                                    st.tg_proxy.stop();
                                    st.engine.push_log(
                                        "info",
                                        loc(
                                            "Локальный прокси для Telegram Desktop остановлен",
                                            "Local Telegram Desktop proxy stopped",
                                        ),
                                    );
                                }
                                sync_tray_ui(&st, &cfg);
                                let _ = app_handle.emit("tray-state-changed", ());
                            }
                        });
                    }
                    "toggle_warp" => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(st) = app_handle.try_state::<AppState>() {
                                let snap = st.warp.refresh_status().await;
                                if !snap.installed {
                                    dispatch_warp_action_to_window(&app_handle, &st, "install");
                                    let cfg = st.config.lock().await.clone();
                                    sync_tray_ui(&st, &cfg);
                                    return;
                                }
                                let enable = snap.state != WarpConnectionState::Connected
                                    && snap.state != WarpConnectionState::Connecting;
                                if let Err(err) = perform_warp_toggle(&app_handle, &st, enable).await
                                {
                                    if err == "WARP_TOS_REQUIRED" {
                                        dispatch_warp_action_to_window(&app_handle, &st, "tos");
                                    }
                                }
                            }
                        });
                    }
                    "quit" => {
                        ALLOW_APP_EXIT.store(true, Ordering::SeqCst);
                        if let Some(st) = app.try_state::<AppState>() {
                            let _ = st.engine.stop();
                            st.tg_proxy.stop();
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            if w.is_visible().unwrap_or(false) && !w.is_minimized().unwrap_or(false) {
                                let close_to_tray = app
                                    .try_state::<AppState>()
                                    .map(|s| s.close_to_tray.load(Ordering::SeqCst))
                                    .unwrap_or(true);
                                if close_to_tray {
                                    hide_main_window_to_tray(app);
                                } else {
                                    let _ = w.minimize();
                                }
                            } else {
                                show_or_create_main_window(app);
                            }
                        } else {
                            show_or_create_main_window(app);
                        }
                    }
                });

            let icon_base = app.default_window_icon().map(|base_img| {
                let (small, w, h) = downsample_rgba_to(
                    base_img.rgba(),
                    base_img.width(),
                    base_img.height(),
                    TRAY_ICON_SIZE,
                );
                tauri::image::Image::new_owned(small, w, h)
            });
            let initial_icon_state: u8 = if !initial_cfg.show_tray_status_icon {
                0
            } else if engine.is_running() {
                1
            } else if initial_vpn_auto_paused {
                2
            } else {
                0
            };
            let icon_active = if initial_icon_state == 1 {
                icon_base.as_ref().map(|b| {
                    tauri::image::Image::new_owned(
                        render_tray_icon_with_dot(b.rgba(), b.width(), b.height(), [34, 197, 94]),
                        b.width(),
                        b.height(),
                    )
                })
            } else {
                None
            };
            let icon_paused = if initial_icon_state == 2 {
                icon_base.as_ref().map(|b| {
                    tauri::image::Image::new_owned(
                        render_tray_icon_with_dot(b.rgba(), b.width(), b.height(), [245, 158, 11]),
                        b.width(),
                        b.height(),
                    )
                })
            } else {
                None
            };
            if let Some(icon) = match initial_icon_state {
                1 => icon_active.as_ref().or(icon_base.as_ref()),
                2 => icon_paused.as_ref().or(icon_base.as_ref()),
                _ => icon_base.as_ref(),
            } {
                tray_builder = tray_builder.icon(icon.clone());
            }
            let tray_icon = tray_builder.build(app)?;
            if let Some(st) = app.try_state::<AppState>() {
                if let Ok(mut guard) = st.tray.lock() {
                    *guard = Some(TrayHandles {
                        status_item,
                        open_item,
                        toggle_bypass_item,
                        game_filter_item,
                        tg_proxy_item,
                        warp_item,
                        quit_item,
                        tray_icon,
                        icon_base,
                        icon_active,
                        icon_paused,
                        last_icon_state: initial_icon_state,
                    });
                }
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_app_version_cmd,
            was_just_updated_cmd,
            get_hub_installed_cmd,
            set_autostart_cmd,
            check_app_update_cmd,
            install_app_update_cmd,
            window_show,
            get_last_active_tab_cmd,
            set_last_active_tab_cmd,
            update_window_theme,
            is_win11_cmd,
            open_external_url,
            get_hub_sync,
            get_config,
            save_config_cmd,
            reset_config_cmd,
            export_profile_cmd,
            pick_import_profile_cmd,
            apply_import_profile_cmd,
            get_engine_snapshot,
            get_adblock_rule_count_cmd,
            get_tg_proxy_snapshot_cmd,
            open_tg_proxy_link_cmd,
            get_warp_snapshot_cmd,
            take_pending_warp_action_cmd,
            toggle_warp_cmd,
            accept_warp_tos_cmd,
            install_warp_client_cmd,
            uninstall_warp_client_cmd,
            show_warp_client_cmd,
            start_bypass,
            stop_bypass,
            get_engine_logs,
            clear_engine_logs,
            get_recent_domains,
            clear_recent_domains,
            export_network_report_cmd,
            save_network_report_cmd,
            get_driver_status,
            ensure_service_cmd,
            is_driver_installing,
            install_driver_cmd,
            preview_site_input,
            preview_bulk_sites_cmd,
            add_user_site,
            add_user_sites_bulk_cmd,
            read_clipboard_text_cmd,
            add_ip_rule,
            get_external_source_preview_cmd,
            add_and_sync_source,
            refresh_source_cmd,
            probe_services_cmd,
            probe_single_service_cmd,
            run_benchmark_cmd,
            test_single_strategy_cmd,
            tune_service_strategy_cmd,
            cancel_service_tune_cmd,
            set_service_route_override_cmd,
            get_hosts_status_cmd,
            reset_hosts_to_default_cmd,
            get_hosts_editor_state_cmd,
            fetch_hosts_source_cmd,
            validate_hosts_custom_entry_cmd,
            preview_hosts_file_cmd,
            apply_hosts_changes_cmd,
            get_vpn_status_cmd,
            stop_conflicting_dpi_tools_cmd,
            stop_vpn_conflict_cmd,
            preview_adblock_domain_cmd,
            add_adblock_user_rules_cmd,
            add_and_sync_adblock_source_cmd,
            refresh_adblock_source_cmd,
            remove_adblock_source_cmd,
            run_diagnostics_cmd,
            emergency_reset_cmd,
        ]);

    match builder.build(tauri::generate_context!()) {
        Ok(app) => {
            app.run(|app_handle, event| match event {
                tauri::RunEvent::ExitRequested { api, code, .. } => {
                    if code.is_none() && !ALLOW_APP_EXIT.load(Ordering::SeqCst) {
                        api.prevent_exit();
                    }
                }
                tauri::RunEvent::Exit => {
                    if let Some(st) = app_handle.try_state::<AppState>() {
                        let _ = st.engine.stop();
                        st.tg_proxy.stop();
                    }
                    release_named_app_mutex();
                }
                _ => {}
            });
        }
        Err(e) => {
            eprintln!("Foidy OpenWay startup error: {e}");
        }
    }
}

fn collect_startup_sync_targets(cfg: &AppConfig) -> (Vec<ExternalSource>, Vec<AdBlockSource>) {
    if cfg.auto_sync_sources != "on_startup" {
        return (Vec::new(), Vec::new());
    }
    let sources = cfg
        .sources
        .iter()
        .filter(|s| s.enabled)
        .cloned()
        .collect();
    let adblock_sources = if cfg.adblock_enabled {
        cfg.adblock_sources
            .iter()
            .filter(|s| s.enabled)
            .cloned()
            .collect()
    } else {
        Vec::new()
    };
    (sources, adblock_sources)
}

#[cfg(test)]
mod tray_icon_tests {
    use super::{
        adblock_rules_config_changed, collect_startup_sync_targets, downsample_rgba_to,
        engine_runtime_config_changed, render_tray_icon_with_dot,
    };
    use crate::config::{AdBlockSource, AppConfig, ExternalSource, SiteListKind, SourceKind};

    #[test]
    fn startup_sync_respects_source_and_adblock_master_toggles() {
        let mut cfg = AppConfig {
            sources: vec![
                ExternalSource {
                    id: "s-on".into(),
                    name: "On".into(),
                    url: "https://example.invalid/on.txt".into(),
                    kind: SourceKind::DomainInclude,
                    list_kind: Some(SiteListKind::Include),
                    detected_format: None,
                    enabled: true,
                    last_updated: None,
                    item_count: 0,
                    last_error: None,
                    cached_domains: Vec::new(),
                    cached_cidrs: Vec::new(),
                    domain_count: 0,
                    cidr_count: 0,
                    skipped_existing: 0,
                },
                ExternalSource {
                    id: "s-off".into(),
                    name: "Off".into(),
                    url: "https://example.invalid/off.txt".into(),
                    kind: SourceKind::DomainInclude,
                    list_kind: Some(SiteListKind::Include),
                    detected_format: None,
                    enabled: false,
                    last_updated: None,
                    item_count: 0,
                    last_error: None,
                    cached_domains: Vec::new(),
                    cached_cidrs: Vec::new(),
                    domain_count: 0,
                    cidr_count: 0,
                    skipped_existing: 0,
                },
            ],
            adblock_sources: vec![
                AdBlockSource {
                    id: "ab-on".into(),
                    name: "AB On".into(),
                    url: "https://example.invalid/ab-on.txt".into(),
                    enabled: true,
                    last_updated: None,
                    item_count: 0,
                    last_error: None,
                    cached_domains: Vec::new(),
                    skipped_existing: 0,
                },
                AdBlockSource {
                    id: "ab-off".into(),
                    name: "AB Off".into(),
                    url: "https://example.invalid/ab-off.txt".into(),
                    enabled: false,
                    last_updated: None,
                    item_count: 0,
                    last_error: None,
                    cached_domains: Vec::new(),
                    skipped_existing: 0,
                },
            ],
            auto_sync_sources: "manual".into(),
            adblock_enabled: true,
            ..AppConfig::default()
        };
        let (s, ab) = collect_startup_sync_targets(&cfg);
        assert!(s.is_empty() && ab.is_empty());

        cfg.auto_sync_sources = "on_startup".into();
        cfg.adblock_enabled = false;
        let (s, ab) = collect_startup_sync_targets(&cfg);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].id, "s-on");
        assert!(ab.is_empty());

        cfg.adblock_enabled = true;
        let (s, ab) = collect_startup_sync_targets(&cfg);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].id, "s-on");
        assert_eq!(ab.len(), 1);
        assert_eq!(ab[0].id, "ab-on");
    }

    #[test]
    fn downsamples_large_icon_to_compact_tray_size_and_draws_dot() {
        let big = vec![255u8; 128 * 128 * 4];
        let (small, w, h) = downsample_rgba_to(&big, 128, 128, 32);
        assert_eq!((w, h), (32, 32));
        assert_eq!(small.len(), 32 * 32 * 4);
        assert_eq!(&small[0..4], &[255, 255, 255, 255]);

        let base = vec![0u8; 32 * 32 * 4];
        let with_dot = render_tray_icon_with_dot(&base, 32, 32, [34, 197, 94]);
        assert_eq!(with_dot.len(), base.len());
        assert_eq!(&with_dot[0..4], &[0, 0, 0, 0]);
        let idx = (24 * 32 + 24) * 4;
        assert_eq!(with_dot[idx], 34);
        assert_eq!(with_dot[idx + 1], 197);
        assert_eq!(with_dot[idx + 2], 94);
        assert_eq!(with_dot[idx + 3], 255);
    }

    #[test]
    fn ui_only_config_changes_do_not_trigger_engine_or_adblock_reload() {
        let base = AppConfig::default();
        let mut ui_only = base.clone();
        ui_only.theme = "oled".into();
        ui_only.theme_mode = "light".into();
        ui_only.language = "en".into();
        ui_only.high_contrast = true;
        ui_only.reduce_motion = true;
        ui_only.show_tray_status_icon = true;
        assert!(!engine_runtime_config_changed(&base, &ui_only));
        assert!(!adblock_rules_config_changed(&base, &ui_only));

        // Probe target and draft hosts changes must NOT trigger engine hot-reload
        let mut probe_only = base.clone();
        probe_only.probe_targets[0].enabled = !probe_only.probe_targets[0].enabled;
        probe_only.hosts_custom_entries.push(crate::config::HostsCustomEntry {
            id: "h1".into(),
            ip: "1.1.1.1".into(),
            domain: "example.com".into(),
            comment: String::new(),
            enabled: true,
        });
        assert!(!engine_runtime_config_changed(&base, &probe_only));

        // Changing game_filter_ports while game_filter_enabled == false must NOT reload engine
        let mut ports_while_off = base.clone();
        ports_while_off.game_filter_enabled = false;
        ports_while_off.game_filter_ports = "3074,27000-27050".into();
        assert!(!engine_runtime_config_changed(&base, &ports_while_off));

        // Changing game_filter_ports while game_filter_enabled == true MUST reload engine
        let mut gf_on = base.clone();
        gf_on.game_filter_enabled = true;
        let mut gf_on_ports = gf_on.clone();
        gf_on_ports.game_filter_ports = "3074,27000-27050".into();
        assert!(engine_runtime_config_changed(&gf_on, &gf_on_ports));

        let mut engine_edit = base.clone();
        engine_edit.doh_provider = "cloudflare".into();
        assert!(engine_runtime_config_changed(&base, &engine_edit));
        assert!(!adblock_rules_config_changed(&base, &engine_edit));

        let mut ab_edit = base.clone();
        ab_edit.adblock_groups[0].enabled = !ab_edit.adblock_groups[0].enabled;
        assert!(engine_runtime_config_changed(&base, &ab_edit));
        assert!(adblock_rules_config_changed(&base, &ab_edit));
    }
}
