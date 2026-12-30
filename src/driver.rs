use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ecosystem::{
    get_app_data_dir, get_programdata_root_dir, harden_programdata_dir, is_english,
    is_process_elevated, is_reparse_point, is_service_mode, loc,
};

const WINDIVERT_ZIP_URLS: &[&str] = &[
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
    "https://reqrypt.org/download/WinDivert-2.2.2-A.zip",
];

const WINDIVERT_DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";
const WINDIVERT_SYS_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";
const MAX_DRIVER_ENTRY_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverStatus {
    pub installed: bool,
    pub elevated: bool,
    pub driver_dir: String,
    pub dll_exists: bool,
    pub sys_exists: bool,
}

pub fn get_driver_dir() -> PathBuf {
    get_programdata_root_dir().join("driver")
}

fn get_legacy_driver_dir() -> PathBuf {
    get_app_data_dir().join("driver")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn verify_driver_file_hash(path: &Path, expected_hex: &str) -> bool {
    if is_reparse_point(path) {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.len() < 4096 || meta.len() > MAX_DRIVER_ENTRY_BYTES {
        return false;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    if file.read_to_end(&mut buf).is_err() || !buf.starts_with(b"MZ") {
        return false;
    }
    sha256_hex(&buf).eq_ignore_ascii_case(expected_hex)
}

pub fn harden_existing_driver_dir() {
    let root = get_programdata_root_dir();
    let dst_dir = get_driver_dir();
    if root.exists() {
        harden_programdata_dir(&root, false);
    }
    if dst_dir.exists() {
        harden_programdata_dir(&dst_dir, false);
    }
}

fn ensure_hardened_driver_dir() -> Result<PathBuf, String> {
    let root = get_programdata_root_dir();
    let dst_dir = get_driver_dir();
    fs::create_dir_all(&dst_dir).map_err(|e| {
        if is_english() {
            format!("Failed to create driver folder: {e}")
        } else {
            format!("Не удалось создать папку драйвера: {e}")
        }
    })?;
    harden_programdata_dir(&root, false);
    harden_programdata_dir(&dst_dir, false);
    Ok(dst_dir)
}

fn write_driver_file_atomic(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = target.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    if fs::rename(&tmp, target).is_err() {
        let _ = fs::remove_file(target);
        if fs::rename(&tmp, target).is_err() {
            let res = fs::write(target, bytes);
            let _ = fs::remove_file(&tmp);
            return res;
        }
    }
    Ok(())
}

pub fn ensure_driver_migrated() -> bool {
    if is_service_mode() {
        return false;
    }
    let target_dll = get_driver_dll_path();
    let target_sys = get_driver_sys_path();
    if verify_driver_file_hash(&target_dll, WINDIVERT_DLL_SHA256)
        && verify_driver_file_hash(&target_sys, WINDIVERT_SYS_SHA256)
    {
        return true;
    }

    let legacy_dir = get_legacy_driver_dir();
    if legacy_dir == get_driver_dir() {
        return false;
    }
    let legacy_dll = legacy_dir.join("WinDivert.dll");
    let legacy_sys = legacy_dir.join("WinDivert64.sys");
    if verify_driver_file_hash(&legacy_dll, WINDIVERT_DLL_SHA256)
        && verify_driver_file_hash(&legacy_sys, WINDIVERT_SYS_SHA256)
        && ensure_hardened_driver_dir().is_ok()
    {
        let mut dll_ok = false;
        let mut sys_ok = false;
        if let Ok(bytes) = fs::read(&legacy_dll) {
            dll_ok = write_driver_file_atomic(&target_dll, &bytes).is_ok();
        }
        if let Ok(bytes) = fs::read(&legacy_sys) {
            sys_ok = write_driver_file_atomic(&target_sys, &bytes).is_ok();
        }
        return dll_ok && sys_ok;
    }
    false
}

pub fn get_driver_dll_path() -> PathBuf {
    get_driver_dir().join("WinDivert.dll")
}

pub fn get_driver_sys_path() -> PathBuf {
    get_driver_dir().join("WinDivert64.sys")
}

pub fn verify_installed_driver_integrity() -> Result<(), String> {
    let dll = get_driver_dll_path();
    let sys = get_driver_sys_path();
    if !verify_driver_file_hash(&dll, WINDIVERT_DLL_SHA256)
        || !verify_driver_file_hash(&sys, WINDIVERT_SYS_SHA256)
    {
        return Err(loc(
            "Нарушена целостность файлов сетевого драйвера. Выполните переустановку драйвера.",
            "Network driver integrity check failed. Please reinstall the driver.",
        )
        .to_string());
    }
    Ok(())
}

pub fn check_driver_status() -> DriverStatus {
    let dir = get_driver_dir();
    if ensure_driver_migrated() {
        return DriverStatus {
            installed: true,
            elevated: is_process_elevated(),
            driver_dir: dir.to_string_lossy().to_string(),
            dll_exists: true,
            sys_exists: true,
        };
    }
    let dll = get_driver_dll_path();
    let sys = get_driver_sys_path();

    let dll_exists = verify_driver_file_hash(&dll, WINDIVERT_DLL_SHA256);
    let sys_exists = verify_driver_file_hash(&sys, WINDIVERT_SYS_SHA256);

    DriverStatus {
        installed: dll_exists && sys_exists,
        elevated: is_process_elevated(),
        driver_dir: dir.to_string_lossy().to_string(),
        dll_exists,
        sys_exists,
    }
}

pub async fn download_and_install_driver() -> Result<DriverStatus, String> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .timeout(Duration::from_secs(30))
        .user_agent(format!("FoidyOpenWay/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| {
            if is_english() {
                format!("Failed to initialize HTTP client: {e}")
            } else {
                format!("Ошибка инициализации HTTP-клиента: {e}")
            }
        })?;

    let mut last_err = String::new();
    let mut archive_bytes = None;

    for url in WINDIVERT_ZIP_URLS {
        match client.get(*url).send().await {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(bytes) if bytes.len() > 16_384 => {
                    archive_bytes = Some(bytes.to_vec());
                    break;
                }
                Ok(_) => {
                    last_err = if is_english() {
                        format!("Archive from {url} is too small")
                    } else {
                        format!("Слишком маленький архив по адресу {url}")
                    };
                }
                Err(e) => {
                    last_err = if is_english() {
                        format!("Failed to read response ({url}): {e}")
                    } else {
                        format!("Ошибка чтения ответа ({url}): {e}")
                    };
                }
            },
            Ok(resp) => {
                last_err = if is_english() {
                    format!("HTTP {} from {url}", resp.status())
                } else {
                    format!("HTTP {} по адресу {url}", resp.status())
                };
            }
            Err(e) => {
                last_err = if is_english() {
                    format!("Failed to connect to {url}: {e}")
                } else {
                    format!("Не удалось подключиться к {url}: {e}")
                };
            }
        }
    }

    let bytes = archive_bytes.ok_or_else(|| {
        if is_english() {
            format!(
                "Failed to download network driver ({last_err}). Check your internet connection and try again."
            )
        } else {
            format!(
                "Не удалось скачать сетевой драйвер ({last_err}). Проверьте интернет-соединение и повторите попытку."
            )
        }
    })?;

    extract_windivert_zip(&bytes)?;
    let status = check_driver_status();
    if !status.installed {
        return Err(loc(
            "Архив скачан, но файлы драйвера не найдены внутри.",
            "Archive downloaded, but required driver files were not found inside.",
        )
        .to_string());
    }
    Ok(status)
}

fn extract_windivert_zip(zip_bytes: &[u8]) -> Result<(), String> {
    let cursor = Cursor::new(zip_bytes);
    let mut archive = zip::ZipArchive::new(cursor).map_err(|e| {
        if is_english() {
            format!("Invalid driver ZIP archive: {e}")
        } else {
            format!("Некорректный ZIP-архив драйвера: {e}")
        }
    })?;

    let _dst_dir = ensure_hardened_driver_dir()?;

    let mut extracted_dll = false;
    let mut extracted_sys = false;

    for i in 0..archive.len() {
        let entry = archive.by_index(i).map_err(|e| {
            if is_english() {
                format!("Failed to read archive entry: {e}")
            } else {
                format!("Ошибка чтения записи архива: {e}")
            }
        })?;
        let name = entry.name().replace('\\', "/").to_ascii_lowercase();

        let is_x64_dll = name.ends_with("/x64/windivert.dll") || name == "x64/windivert.dll";
        let is_x64_sys = name.ends_with("/x64/windivert64.sys")
            || name == "x64/windivert64.sys"
            || name.ends_with("/windivert64.sys")
            || name == "windivert64.sys";

        if is_x64_dll {
            let mut buf = Vec::new();
            entry
                .take(MAX_DRIVER_ENTRY_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| {
                    if is_english() {
                        format!("Failed to extract WinDivert.dll: {e}")
                    } else {
                        format!("Ошибка распаковки WinDivert.dll: {e}")
                    }
                })?;
            if buf.len() as u64 > MAX_DRIVER_ENTRY_BYTES
                || !buf.starts_with(b"MZ")
                || !sha256_hex(&buf).eq_ignore_ascii_case(WINDIVERT_DLL_SHA256)
            {
                return Err(loc(
                    "Контрольная сумма WinDivert.dll не совпадает с эталонной.",
                    "WinDivert.dll checksum mismatch.",
                )
                .to_string());
            }
            write_driver_file_atomic(&get_driver_dll_path(), &buf).map_err(|e| {
                if is_english() {
                    format!("Failed to write WinDivert.dll: {e}")
                } else {
                    format!("Ошибка записи WinDivert.dll: {e}")
                }
            })?;
            extracted_dll = true;
        } else if is_x64_sys {
            let mut buf = Vec::new();
            entry
                .take(MAX_DRIVER_ENTRY_BYTES + 1)
                .read_to_end(&mut buf)
                .map_err(|e| {
                    if is_english() {
                        format!("Failed to extract WinDivert64.sys: {e}")
                    } else {
                        format!("Ошибка распаковки WinDivert64.sys: {e}")
                    }
                })?;
            if buf.len() as u64 > MAX_DRIVER_ENTRY_BYTES
                || !buf.starts_with(b"MZ")
                || !sha256_hex(&buf).eq_ignore_ascii_case(WINDIVERT_SYS_SHA256)
            {
                return Err(loc(
                    "Контрольная сумма WinDivert64.sys не совпадает с эталонной.",
                    "WinDivert64.sys checksum mismatch.",
                )
                .to_string());
            }
            write_driver_file_atomic(&get_driver_sys_path(), &buf).map_err(|e| {
                if is_english() {
                    format!("Failed to write WinDivert64.sys: {e}")
                } else {
                    format!("Ошибка записи WinDivert64.sys: {e}")
                }
            })?;
            extracted_sys = true;
        }
    }

    if !extracted_dll || !extracted_sys {
        return Err(loc(
            "В архиве отсутствуют 64-битные файлы драйвера.",
            "The archive does not contain the required 64-bit driver files.",
        )
        .to_string());
    }

    Ok(())
}
