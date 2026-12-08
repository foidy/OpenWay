use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::ecosystem::{get_app_data_dir, is_english, is_process_elevated, loc};

const WINDIVERT_ZIP_URLS: &[&str] = &[
    "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip",
    "https://reqrypt.org/download/WinDivert-2.2.2-A.zip",
];

type ShaCacheEntry = (Option<SystemTime>, u64, String);
static DRIVER_SHA_CACHE: OnceLock<Mutex<HashMap<PathBuf, ShaCacheEntry>>> = OnceLock::new();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverStatus {
    pub installed: bool,
    pub elevated: bool,
    pub driver_dir: String,
    pub dll_exists: bool,
    pub sys_exists: bool,
    pub dll_sha256: Option<String>,
    pub sys_sha256: Option<String>,
}

pub fn get_driver_dir() -> PathBuf {
    // WinDivert kernel driver loading (NtLoadDriver / SCM) fails with ERROR_FILE_NOT_FOUND (os error 2)
    // when located under a Windows user profile path containing non-ASCII characters (e.g. Cyrillic usernames).
    // Always store WinDivert in an ASCII, space-free system directory.
    #[cfg(windows)]
    {
        if let Some(pd) = std::env::var_os("ProgramData") {
            let pd_str = pd.to_string_lossy();
            if pd_str.is_ascii() && !pd_str.contains(' ') {
                return PathBuf::from(pd).join("FoidyOpenWay").join("driver");
            }
        }
        PathBuf::from(r"C:\ProgramData\FoidyOpenWay\driver")
    }
    #[cfg(not(windows))]
    {
        get_app_data_dir().join("driver")
    }
}

fn get_legacy_driver_dir() -> PathBuf {
    get_app_data_dir().join("driver")
}

pub fn ensure_driver_migrated() {
    let target_dir = get_driver_dir();
    let target_dll = target_dir.join("WinDivert.dll");
    let target_sys = target_dir.join("WinDivert64.sys");
    if is_valid_pe_file(&target_dll) && is_valid_pe_file(&target_sys) {
        return;
    }

    let legacy_dir = get_legacy_driver_dir();
    if legacy_dir == target_dir {
        return;
    }
    let legacy_dll = legacy_dir.join("WinDivert.dll");
    let legacy_sys = legacy_dir.join("WinDivert64.sys");
    if is_valid_pe_file(&legacy_dll)
        && is_valid_pe_file(&legacy_sys)
        && fs::create_dir_all(&target_dir).is_ok()
    {
        let _ = fs::copy(&legacy_dll, &target_dll);
        let _ = fs::copy(&legacy_sys, &target_sys);
    }
}

pub fn get_driver_dll_path() -> PathBuf {
    get_driver_dir().join("WinDivert.dll")
}

pub fn get_driver_sys_path() -> PathBuf {
    get_driver_dir().join("WinDivert64.sys")
}

pub fn check_driver_status() -> DriverStatus {
    ensure_driver_migrated();
    let dir = get_driver_dir();
    let dll = get_driver_dll_path();
    let sys = get_driver_sys_path();

    let dll_exists = is_valid_pe_file(&dll);
    let sys_exists = is_valid_pe_file(&sys);

    DriverStatus {
        installed: dll_exists && sys_exists,
        elevated: is_process_elevated(),
        driver_dir: dir.to_string_lossy().to_string(),
        dll_exists,
        sys_exists,
        dll_sha256: if dll_exists {
            cached_file_sha256(&dll).ok()
        } else {
            None
        },
        sys_sha256: if sys_exists {
            cached_file_sha256(&sys).ok()
        } else {
            None
        },
    }
}

fn is_valid_pe_file(path: &Path) -> bool {
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.len() < 4096 {
        return false;
    }
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic).is_ok() && &magic == b"MZ"
}

fn cached_file_sha256(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    let mtime = meta.modified().ok();
    let len = meta.len();

    let cache = DRIVER_SHA_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock() {
        if let Some((cached_mtime, cached_len, digest)) = guard.get(path) {
            if *cached_mtime == mtime && *cached_len == len {
                return Ok(digest.clone());
            }
        }
    }

    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let digest: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();

    if let Ok(mut guard) = cache.lock() {
        guard.insert(path.to_path_buf(), (mtime, len, digest.clone()));
    }
    Ok(digest)
}

pub async fn download_and_install_driver() -> Result<DriverStatus, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent("FoidyOpenWay/1.0.0")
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

    let dst_dir = get_driver_dir();
    fs::create_dir_all(&dst_dir).map_err(|e| {
        if is_english() {
            format!("Failed to create driver folder: {e}")
        } else {
            format!("Не удалось создать папку драйвера: {e}")
        }
    })?;

    let mut extracted_dll = false;
    let mut extracted_sys = false;

    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| {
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
            entry.read_to_end(&mut buf).map_err(|e| {
                if is_english() {
                    format!("Failed to extract WinDivert.dll: {e}")
                } else {
                    format!("Ошибка распаковки WinDivert.dll: {e}")
                }
            })?;
            if buf.starts_with(b"MZ") {
                fs::write(get_driver_dll_path(), &buf).map_err(|e| {
                    if is_english() {
                        format!("Failed to write WinDivert.dll: {e}")
                    } else {
                        format!("Ошибка записи WinDivert.dll: {e}")
                    }
                })?;
                extracted_dll = true;
            }
        } else if is_x64_sys {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).map_err(|e| {
                if is_english() {
                    format!("Failed to extract WinDivert64.sys: {e}")
                } else {
                    format!("Ошибка распаковки WinDivert64.sys: {e}")
                }
            })?;
            if buf.starts_with(b"MZ") {
                fs::write(get_driver_sys_path(), &buf).map_err(|e| {
                    if is_english() {
                        format!("Failed to write WinDivert64.sys: {e}")
                    } else {
                        format!("Ошибка записи WinDivert64.sys: {e}")
                    }
                })?;
                extracted_sys = true;
            }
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
