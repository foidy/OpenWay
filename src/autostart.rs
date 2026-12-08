use std::path::Path;

#[cfg(windows)]
use crate::ecosystem::is_english;

pub const AUTOSTART_REG_VALUE: &str = "Foidy OpenWay";
pub const LEGACY_AUTOSTART_TASK_NAME: &str = "FoidyOpenWayAutostart";

#[cfg(windows)]
const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub fn format_autostart_command(exe_path: &Path) -> String {
    format!("\"{}\" --autostart", exe_path.to_string_lossy())
}

#[cfg(windows)]
fn to_wide(s: &str) -> Vec<u16> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
fn cleanup_legacy_scheduled_task() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let _ = Command::new("schtasks")
        .args(["/Delete", "/F", "/TN", LEGACY_AUTOSTART_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(windows)]
pub fn is_autostart_enabled() -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    };

    let subkey = to_wide(RUN_SUBKEY);
    let val_name = to_wide(AUTOSTART_REG_VALUE);

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ,
            &mut hkey,
        )
        .is_err()
        {
            return false;
        }
        let exists = RegQueryValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            None,
            None,
            None,
            None,
        )
        .is_ok();
        let _ = RegCloseKey(hkey);
        exists
    }
}

#[cfg(not(windows))]
pub fn is_autostart_enabled() -> bool {
    false
}

#[cfg(windows)]
pub fn set_autostart_enabled(enabled: bool) -> Result<(), String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    let subkey = to_wide(RUN_SUBKEY);
    let val_name = to_wide(AUTOSTART_REG_VALUE);

    if !enabled {
        cleanup_legacy_scheduled_task();
        unsafe {
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
            .is_ok()
            {
                let _ = RegDeleteValueW(hkey, PCWSTR(val_name.as_ptr()));
                let _ = RegCloseKey(hkey);
            }
        }
        return Ok(());
    }

    let exe_path = std::env::current_exe().map_err(|e| {
        if is_english() {
            format!("Cannot resolve executable path: {e}")
        } else {
            format!("Не удалось определить путь к приложению: {e}")
        }
    })?;
    let cmd_str = format_autostart_command(&exe_path);
    let cmd_w = to_wide(&cmd_str);
    let byte_slice = unsafe {
        std::slice::from_raw_parts(cmd_w.as_ptr() as *const u8, cmd_w.len() * 2)
    };

    unsafe {
        let mut hkey = HKEY::default();
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
        .ok()
        .map_err(|e| {
            if is_english() {
                format!("Failed to open Windows Startup registry key: {e}")
            } else {
                format!("Не удалось открыть ключ автозапуска Windows: {e}")
            }
        })?;

        let set_res = RegSetValueExW(
            hkey,
            PCWSTR(val_name.as_ptr()),
            0,
            REG_SZ,
            Some(byte_slice),
        )
        .ok();
        let _ = RegCloseKey(hkey);

        set_res.map_err(|e| {
            if is_english() {
                format!("Failed to write Windows Startup entry: {e}")
            } else {
                format!("Не удалось записать автозапуск Windows: {e}")
            }
        })?;
    }

    cleanup_legacy_scheduled_task();
    Ok(())
}

#[cfg(not(windows))]
pub fn set_autostart_enabled(_enabled: bool) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
pub fn refresh_autostart_path_if_enabled() {
    if is_autostart_enabled() {
        let _ = set_autostart_enabled(true);
    }
}

#[cfg(not(windows))]
pub fn refresh_autostart_path_if_enabled() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_quoted_autostart_command() {
        let cmd = format_autostart_command(Path::new(r"C:\Program Files\Foidy OpenWay\FoidyOpenWay.exe"));
        assert_eq!(
            cmd,
            r#""C:\Program Files\Foidy OpenWay\FoidyOpenWay.exe" --autostart"#
        );
    }
}
