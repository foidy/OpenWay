use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const FOIDY_APP_ID: &str = "openway";

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
pub fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
pub fn flush_windows_dns_quiet() -> bool {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    Command::new("ipconfig")
        .args(["/flushdns"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn flush_windows_dns_quiet() -> bool {
    false
}

static IS_ENGLISH: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn is_english() -> bool {
    IS_ENGLISH.load(Ordering::Relaxed)
}

#[inline]
pub fn set_current_language(lang: &str) {
    IS_ENGLISH.store(normalize_language(lang) == "en", Ordering::Relaxed);
}

#[inline]
pub fn loc<'a>(ru: &'a str, en: &'a str) -> &'a str {
    if is_english() {
        en
    } else {
        ru
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HubSyncFastPayload {
    pub hub_installed: bool,
    pub theme: Option<String>,
    pub theme_mode: Option<String>,
    pub language: Option<String>,
    pub high_contrast: Option<bool>,
    pub reduce_motion: Option<bool>,
}

struct CachedSharedTheme {
    mtime: Option<SystemTime>,
    payload: HubSyncFastPayload,
}

static SHARED_THEME_CACHE: OnceLock<Mutex<Option<CachedSharedTheme>>> = OnceLock::new();
static APP_DATA_DIR_OVERRIDE: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();
static IS_SERVICE_MODE: AtomicBool = AtomicBool::new(false);

pub fn set_service_mode(enabled: bool) {
    IS_SERVICE_MODE.store(enabled, Ordering::SeqCst);
}

#[inline]
pub fn is_service_mode() -> bool {
    IS_SERVICE_MODE.load(Ordering::Relaxed)
}

#[cfg(windows)]
pub fn is_reparse_point(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    fs::symlink_metadata(path)
        .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        .unwrap_or(false)
}

#[cfg(not(windows))]
pub fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

#[cfg(windows)]
pub fn harden_programdata_dir(dir: &Path, admins_only: bool) {
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{LocalFree, BOOL, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    let sddl = if admins_only {
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
    } else {
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;AU)"
    };
    let sddl_w = to_wide(sddl);
    let mut path_w = to_wide(&dir.to_string_lossy());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .is_ok()
        {
            let mut dacl_present = BOOL(0);
            let mut dacl_defaulted = BOOL(0);
            let mut p_dacl: *mut ACL = std::ptr::null_mut();
            if GetSecurityDescriptorDacl(
                sd,
                &mut dacl_present,
                &mut p_dacl,
                &mut dacl_defaulted,
            )
            .is_ok()
                && dacl_present.as_bool()
            {
                let _ = SetNamedSecurityInfoW(
                    PWSTR(path_w.as_mut_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(p_dacl),
                    None,
                );
            }
            let _ = LocalFree(HLOCAL(sd.0));
        }
    }
}

#[cfg(not(windows))]
pub fn harden_programdata_dir(_dir: &Path, _admins_only: bool) {}

pub fn get_programdata_root_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            let pd_str = pd.to_string_lossy();
            if pd_str.is_ascii() && !pd_str.contains(' ') {
                return PathBuf::from(pd).join("FoidyOpenWay");
            }
        }
        PathBuf::from(r"C:\ProgramData\FoidyOpenWay")
    }
    #[cfg(not(windows))]
    {
        get_app_data_dir()
    }
}

#[cfg(not(test))]
pub fn get_compiled_cache_dir() -> PathBuf {
    if is_service_mode() {
        let root = get_programdata_root_dir();
        let cache = root.join("cache").join("compiled_cache");
        if fs::create_dir_all(&cache).is_ok() {
            harden_programdata_dir(&root.join("cache"), true);
        }
        cache
    } else {
        get_app_data_dir().join("compiled_cache")
    }
}

pub fn set_app_data_dir_override(path: PathBuf) {
    let lock = APP_DATA_DIR_OVERRIDE.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(path);
    }
}

pub fn get_foidy_shared_dir() -> PathBuf {
    dirs::data_dir()
        .map(|p| p.join("FoidyTechnologies"))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn get_app_data_dir() -> PathBuf {
    if let Some(lock) = APP_DATA_DIR_OVERRIDE.get() {
        if let Ok(guard) = lock.lock() {
            if let Some(ref custom) = *guard {
                return custom.clone();
            }
        }
    }
    get_foidy_shared_dir().join("FoidyOpenWay")
}

pub fn get_shared_theme_path() -> PathBuf {
    get_foidy_shared_dir().join("shared_theme.json")
}

pub fn get_foidy_hub_config_path() -> PathBuf {
    get_foidy_shared_dir().join("FoidyHub").join("config.json")
}

pub fn normalize_theme(theme: &str) -> String {
    match theme.trim().to_lowercase().as_str() {
        "monochrome" => "monochrome".to_string(),
        "foidy" | "purple" => "purple".to_string(),
        "midnight" | "oled" => "oled".to_string(),
        _ => "monochrome".to_string(),
    }
}

pub fn normalize_theme_mode(mode: &str) -> String {
    match mode.trim().to_lowercase().as_str() {
        "light" => "light".to_string(),
        "system" => "system".to_string(),
        _ => "dark".to_string(),
    }
}

pub fn normalize_language(lang: &str) -> String {
    match lang.trim().to_lowercase().as_str() {
        "en" | "en-us" | "english" => "en".to_string(),
        _ => "ru".to_string(),
    }
}

static FOIDY_HUB_INSTALLED_CACHE: OnceLock<bool> = OnceLock::new();

pub fn is_foidy_hub_installed() -> bool {
    *FOIDY_HUB_INSTALLED_CACHE.get_or_init(|| {
        #[cfg(windows)]
        {
            has_verified_foidy_hub_install()
        }
        #[cfg(not(windows))]
        {
            false
        }
    })
}

#[cfg(windows)]
pub fn read_reg_sz_value(
    root: windows::Win32::System::Registry::HKEY,
    subkey_str: &str,
    value_name: &str,
) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, KEY_READ, REG_EXPAND_SZ, REG_SZ,
        REG_VALUE_TYPE,
    };

    let subkey = to_wide(subkey_str);
    let val_w = to_wide(value_name);
    let val_ptr = if value_name.is_empty() {
        PCWSTR::null()
    } else {
        PCWSTR(val_w.as_ptr())
    };

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(subkey.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
            return None;
        }
        let mut vtype = REG_VALUE_TYPE(0);
        let mut byte_len: u32 = 0;
        let ok_len =
            RegQueryValueExW(hkey, val_ptr, None, Some(&mut vtype), None, Some(&mut byte_len))
                .is_ok();
        let mut out = None;
        if ok_len && byte_len >= 2 && (vtype == REG_SZ || vtype == REG_EXPAND_SZ) {
            let mut buf = vec![0u16; (byte_len as usize).div_ceil(2)];
            let mut actual = (buf.len() * 2) as u32;
            if RegQueryValueExW(
                hkey,
                val_ptr,
                None,
                Some(&mut vtype),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut actual),
            )
            .is_ok()
            {
                while buf.last() == Some(&0) {
                    buf.pop();
                }
                let s = String::from_utf16_lossy(&buf).trim().to_string();
                if !s.is_empty() {
                    out = Some(s);
                }
            }
        }
        let _ = RegCloseKey(hkey);
        out
    }
}

#[cfg(windows)]
fn extract_exe_path_from_command(cmd: &str) -> Option<PathBuf> {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let p = PathBuf::from(&rest[..end]);
        return Some(p);
    }
    let first = trimmed.split_whitespace().next()?;
    Some(PathBuf::from(first))
}

#[cfg(windows)]
fn has_verified_foidy_hub_install() -> bool {
    use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

    if let Some(cmd) = read_reg_sz_value(
        HKEY_CURRENT_USER,
        r"Software\Classes\foidyhub\shell\open\command",
        "",
    ) {
        if let Some(exe) = extract_exe_path_from_command(&cmd) {
            if exe.is_file() {
                return true;
            }
        }
    }

    let uninstall_keys = [
        (
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{9F82A4D1-5C2B-4E38-9A8C-3B48F1F4D201}_is1",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\Microsoft\Windows\CurrentVersion\Uninstall\{9F82A4D1-5C2B-4E38-9A8C-3B48F1F4D201}_is1",
        ),
        (
            HKEY_LOCAL_MACHINE,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\{9F82A4D1-5C2B-4E38-9A8C-3B48F1F4D201}_is1",
        ),
    ];
    for (root, key) in uninstall_keys {
        if let Some(loc_dir) = read_reg_sz_value(root, key, "InstallLocation") {
            let dir = PathBuf::from(loc_dir.trim_matches('"'));
            if dir.join("FoidyHub.exe").is_file() || dir.join("foidy-hub.exe").is_file() {
                return true;
            }
        }
        if let Some(icon) = read_reg_sz_value(root, key, "DisplayIcon") {
            let p = PathBuf::from(icon.split(',').next().unwrap_or("").trim().trim_matches('"'));
            if p.is_file() {
                return true;
            }
        }
    }

    for base in [
        std::env::var_os("ProgramFiles"),
        std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("Programs").into_os_string()),
    ]
    .into_iter()
    .flatten()
    {
        let base_dir = PathBuf::from(base);
        if base_dir.join("FoidyHub").join("FoidyHub.exe").is_file()
            || base_dir.join("Foidy Hub").join("FoidyHub.exe").is_file()
        {
            return true;
        }
    }

    false
}

fn parse_shared_theme_value(val: &Value, hub_installed: bool) -> HubSyncFastPayload {
    HubSyncFastPayload {
        hub_installed,
        theme: val
            .get("theme")
            .and_then(Value::as_str)
            .map(normalize_theme),
        theme_mode: val
            .get("theme_mode")
            .and_then(Value::as_str)
            .map(normalize_theme_mode),
        language: val
            .get("language")
            .and_then(Value::as_str)
            .map(normalize_language),
        high_contrast: val.get("high_contrast").and_then(Value::as_bool),
        reduce_motion: val.get("reduce_motion").and_then(Value::as_bool),
    }
}

pub fn read_hub_sync_fast() -> HubSyncFastPayload {
    let hub_installed = is_foidy_hub_installed();
    if !hub_installed {
        return HubSyncFastPayload {
            hub_installed: false,
            ..Default::default()
        };
    }

    let shared_path = get_shared_theme_path();
    let current_mtime = fs::metadata(&shared_path)
        .ok()
        .and_then(|m| m.modified().ok());

    let cache = SHARED_THEME_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some(ref entry) = *guard {
            if entry.mtime == current_mtime && entry.payload.hub_installed {
                return entry.payload.clone();
            }
        }
    }

    let payload = if current_mtime.is_some() {
        fs::read_to_string(&shared_path)
            .ok()
            .and_then(|content| serde_json::from_str::<Value>(&content).ok())
            .map(|val| parse_shared_theme_value(&val, true))
            .unwrap_or(HubSyncFastPayload {
                hub_installed: true,
                ..Default::default()
            })
    } else {
        let hub_cfg = get_foidy_hub_config_path();
        fs::read_to_string(&hub_cfg)
            .ok()
            .and_then(|content| serde_json::from_str::<Value>(&content).ok())
            .map(|val| parse_shared_theme_value(&val, true))
            .unwrap_or(HubSyncFastPayload {
                hub_installed: true,
                ..Default::default()
            })
    };

    if let Ok(mut guard) = cache.lock() {
        *guard = Some(CachedSharedTheme {
            mtime: current_mtime,
            payload: payload.clone(),
        });
    }

    payload
}

pub fn read_hub_snapshot() -> HubSyncFastPayload {
    let hub_installed = is_foidy_hub_installed();
    let mut snapshot = HubSyncFastPayload {
        hub_installed,
        ..Default::default()
    };

    if !hub_installed {
        return snapshot;
    }

    let shared_path = get_shared_theme_path();
    if shared_path.exists() {
        let fast = read_hub_sync_fast();
        snapshot.theme = fast.theme;
        snapshot.theme_mode = fast.theme_mode;
        snapshot.language = fast.language;
        snapshot.high_contrast = fast.high_contrast;
        snapshot.reduce_motion = fast.reduce_motion;
    }

    let hub_cfg_path = get_foidy_hub_config_path();
    if hub_cfg_path.exists() {
        if let Ok(content) = fs::read_to_string(&hub_cfg_path) {
            if let Ok(val) = serde_json::from_str::<Value>(&content) {
                if snapshot.theme.is_none() {
                    if let Some(t) = val.get("theme").and_then(Value::as_str) {
                        snapshot.theme = Some(normalize_theme(t));
                    }
                }
                if snapshot.theme_mode.is_none() {
                    if let Some(m) = val.get("theme_mode").and_then(Value::as_str) {
                        snapshot.theme_mode = Some(normalize_theme_mode(m));
                    }
                }
                if snapshot.language.is_none() {
                    if let Some(l) = val.get("language").and_then(Value::as_str) {
                        snapshot.language = Some(normalize_language(l));
                    }
                }
                if snapshot.high_contrast.is_none() {
                    snapshot.high_contrast = val.get("high_contrast").and_then(Value::as_bool);
                }
                if snapshot.reduce_motion.is_none() {
                    snapshot.reduce_motion = val.get("reduce_motion").and_then(Value::as_bool);
                }
            }
        }
    }

    snapshot
}

#[cfg(windows)]
pub fn is_process_elevated() -> bool {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_process_elevated() -> bool {
    false
}
