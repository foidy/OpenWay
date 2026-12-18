use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::ecosystem::{get_app_data_dir, is_english, loc, FOIDY_APP_ID};

pub const CURRENT_APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_GITHUB_REPO: &str = "foidy/OpenWay";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppUpdateInfo {
    pub has_update: bool,
    pub current_version: String,
    pub latest_version: String,
    pub release_notes: String,
    pub download_url: Option<String>,
    pub is_installer: bool,
    pub release_page_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgressEvent {
    pub stage: String,
    pub percent: u32,
    pub speed: Option<String>,
}

fn update_redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let url = attempt.url();
        let allowed_host = url.host_str().is_some_and(|h| {
            let low = h.to_ascii_lowercase();
            low == "github.com"
                || low == "objects.githubusercontent.com"
                || low == "release-assets.githubusercontent.com"
                || low == "github-releases.githubusercontent.com"
        });
        if url.scheme() == "https" && allowed_host {
            attempt.follow()
        } else {
            attempt.error("disallowed redirect target")
        }
    })
}

fn build_http_client() -> Result<Client, String> {
    Client::builder()
        .https_only(true)
        .redirect(update_redirect_policy())
        .connect_timeout(Duration::from_secs(10))
        .user_agent(format!("FoidyOpenWay/{CURRENT_APP_VERSION}"))
        .build()
        .map_err(|e| {
            if is_english() {
                format!("HTTP client error: {e}")
            } else {
                format!("Ошибка HTTP-клиента: {e}")
            }
        })
}

pub fn is_sinkhole_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified() || v4.octets()[0] == 0,
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified(),
    }
}

fn host_resolves_to_sinkhole(host: &str) -> bool {
    match (host, 443u16).to_socket_addrs() {
        Ok(addrs) => {
            let ips: Vec<IpAddr> = addrs.map(|a| a.ip()).collect();
            !ips.is_empty() && ips.iter().all(|ip| is_sinkhole_ip(*ip))
        }
        Err(_) => true,
    }
}

pub fn extract_first_public_ipv4_from_doh_json(val: &Value) -> Option<IpAddr> {
    let answers = val.get("Answer")?.as_array()?;
    for ans in answers {
        let rtype = ans.get("type").and_then(Value::as_u64).unwrap_or(0);
        if rtype != 1 {
            continue;
        }
        if let Some(data) = ans.get("data").and_then(Value::as_str) {
            if let Ok(v4) = data.trim().parse::<Ipv4Addr>() {
                let ip = IpAddr::V4(v4);
                if !is_sinkhole_ip(ip) {
                    return Some(ip);
                }
            }
        }
    }
    None
}

async fn resolve_host_via_direct_doh(doh_client: &Client, host: &str) -> Option<IpAddr> {
    let urls = [
        format!("https://1.1.1.1/dns-query?name={host}&type=A"),
        format!("https://8.8.8.8/resolve?name={host}&type=A"),
    ];
    for url in urls {
        if let Ok(resp) = doh_client
            .get(&url)
            .header("Accept", "application/dns-json")
            .timeout(Duration::from_secs(5))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(ip) = extract_first_public_ipv4_from_doh_json(&val) {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

async fn build_doh_pinned_client() -> Result<Client, String> {
    let doh_client = Client::builder()
        .connect_timeout(Duration::from_secs(6))
        .no_proxy()
        .user_agent(format!("FoidyOpenWay/{CURRENT_APP_VERSION}"))
        .build()
        .map_err(|e| e.to_string())?;

    const UPDATE_HOSTS: &[&str] = &[
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    ];

    let mut builder = Client::builder()
        .https_only(true)
        .redirect(update_redirect_policy())
        .connect_timeout(Duration::from_secs(12))
        .no_proxy()
        .user_agent(format!("FoidyOpenWay/{CURRENT_APP_VERSION}"));

    for &host in UPDATE_HOSTS {
        if let Some(ip) = resolve_host_via_direct_doh(&doh_client, host).await {
            builder = builder.resolve(host, SocketAddr::new(ip, 443));
        }
    }

    builder.build().map_err(|e| {
        if is_english() {
            format!("Resilient HTTP client error: {e}")
        } else {
            format!("Ошибка защищённого HTTP-клиента: {e}")
        }
    })
}

pub fn parse_lenient_semver(v: &str) -> Option<semver::Version> {
    let clean = v.trim().trim_start_matches(['v', 'V']);
    if let Ok(ver) = semver::Version::parse(clean) {
        return Some(ver);
    }
    let parts: Vec<&str> = clean.split('.').collect();
    if parts.len() == 2 {
        return semver::Version::parse(&format!("{clean}.0")).ok();
    }
    if parts.len() == 1 && !clean.is_empty() {
        return semver::Version::parse(&format!("{clean}.0.0")).ok();
    }
    None
}

pub fn is_newer_version(remote: &str, current: &str) -> bool {
    let r = remote.trim().trim_start_matches(['v', 'V']);
    let c = current.trim().trim_start_matches(['v', 'V']);
    if r.is_empty() {
        return false;
    }
    if let (Some(rv), Some(cv)) = (parse_lenient_semver(r), parse_lenient_semver(c)) {
        return rv > cv;
    }
    r != c
}

pub fn is_valid_update_url(url: &str) -> bool {
    let trimmed = url.trim();
    let lower_raw = trimmed.to_ascii_lowercase();
    if lower_raw.contains("..")
        || lower_raw.contains("%2e")
        || lower_raw.contains("%2f")
        || lower_raw.contains("%5c")
        || lower_raw.contains('\\')
    {
        return false;
    }
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https"
        || parsed.host_str().map(str::to_ascii_lowercase).as_deref() != Some("github.com")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let Some(segments) = parsed.path_segments() else {
        return false;
    };
    let segs: Vec<&str> = segments.collect();
    let Some((owner, repo)) = APP_GITHUB_REPO.split_once('/') else {
        return false;
    };
    if segs.len() != 6 {
        return false;
    }
    segs[0].eq_ignore_ascii_case(owner)
        && segs[1].eq_ignore_ascii_case(repo)
        && segs[2].eq_ignore_ascii_case("releases")
        && segs[3].eq_ignore_ascii_case("download")
        && !segs[4].is_empty()
        && segs[4] != "."
        && segs[4] != ".."
        && !segs[5].is_empty()
        && segs[5].to_ascii_lowercase().ends_with(".exe")
}

fn is_valid_release_page_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if parsed.scheme() != "https"
        || parsed.host_str().map(str::to_ascii_lowercase).as_deref() != Some("github.com")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.port().is_some()
    {
        return false;
    }
    let Some((owner, repo)) = APP_GITHUB_REPO.split_once('/') else {
        return false;
    };
    let Some(segments) = parsed.path_segments() else {
        return false;
    };
    let segs: Vec<&str> = segments.collect();
    segs.len() >= 3
        && segs[0].eq_ignore_ascii_case(owner)
        && segs[1].eq_ignore_ascii_case(repo)
        && segs[2].eq_ignore_ascii_case("releases")
}

fn format_speed(bps: f64) -> String {
    if bps >= 1024.0 * 1024.0 {
        format!("{:.1} MB/s", bps / (1024.0 * 1024.0))
    } else if bps >= 1024.0 {
        format!("{:.0} KB/s", bps / 1024.0)
    } else {
        format!("{:.0} B/s", bps)
    }
}

#[cfg(windows)]
fn normalize_win_dir(p: &Path) -> String {
    p.to_string_lossy()
        .trim()
        .trim_end_matches(['\\', '/'])
        .replace('/', "\\")
        .to_ascii_lowercase()
}

pub fn is_installed_via_inno() -> bool {
    let current_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));

    if let Some(ref dir) = current_dir {
        if dir.join("unins000.exe").exists() || dir.join("unins001.exe").exists() {
            return true;
        }
    }

    #[cfg(windows)]
    {
        use windows::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};

        let subkey_str = format!(r"Software\FoidyTechnologies\Apps\{FOIDY_APP_ID}");
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            if let Some(reg_dir) = crate::ecosystem::read_reg_sz_value(root, &subkey_str, "InstallDir") {
                if let Some(ref cur) = current_dir {
                    if normalize_win_dir(Path::new(&reg_dir)) == normalize_win_dir(cur) {
                        return true;
                    }
                }
            }
        }
    }

    false
}

pub fn select_update_asset(assets: &[Value], prefer_installer: bool) -> Option<(String, bool)> {
    let mut parsed: Vec<(String, String)> = Vec::new();
    for asset in assets {
        if let (Some(name), Some(url)) = (
            asset.get("name").and_then(|v| v.as_str()),
            asset.get("browser_download_url").and_then(|v| v.as_str()),
        ) {
            if is_valid_update_url(url) {
                parsed.push((name.to_string(), url.to_string()));
            }
        }
    }
    if parsed.is_empty() {
        return None;
    }

    let is_setup = |n: &str| {
        let l = n.to_ascii_lowercase();
        l.contains("setup") || l.contains("installer") || l.contains("install")
    };

    if let Some((_, url)) = parsed.iter().find(|(n, _)| is_setup(n)) {
        return Some((url.clone(), true));
    }
    if prefer_installer {
        return Some((parsed[0].1.clone(), true));
    }
    Some((parsed[0].1.clone(), false))
}

pub async fn check_app_update() -> Result<AppUpdateInfo, String> {
    let api_url = format!(
        "https://api.github.com/repos/{}/releases/latest",
        APP_GITHUB_REPO
    );
    let release_page_fallback = format!("https://github.com/{}/releases/latest", APP_GITHUB_REPO);

    let send_req = |client: Client, url: String| async move {
        client
            .get(&url)
            .timeout(Duration::from_secs(12))
            .header("Accept", "application/vnd.github.v3+json")
            .send()
            .await
    };

    let res = if host_resolves_to_sinkhole("api.github.com") {
        let pinned = build_doh_pinned_client().await?;
        send_req(pinned, api_url.clone()).await
    } else {
        let primary = build_http_client()?;
        match send_req(primary, api_url.clone()).await {
            Ok(r) => Ok(r),
            Err(_) => {
                let pinned = build_doh_pinned_client().await?;
                send_req(pinned, api_url.clone()).await
            }
        }
    }
    .map_err(|e| {
        if is_english() {
            format!("Failed to check updates: {e}")
        } else {
            format!("Не удалось проверить обновления: {e}")
        }
    })?;

    if res.status().as_u16() == 404 {
        return Ok(AppUpdateInfo {
            has_update: false,
            current_version: CURRENT_APP_VERSION.to_string(),
            latest_version: CURRENT_APP_VERSION.to_string(),
            release_notes: String::new(),
            download_url: None,
            is_installer: is_installed_via_inno(),
            release_page_url: format!("https://github.com/{}/releases", APP_GITHUB_REPO),
        });
    }

    if !res.status().is_success() {
        return Err(if is_english() {
            format!("GitHub Releases returned HTTP {}", res.status())
        } else {
            format!("GitHub Releases вернул HTTP {}", res.status())
        });
    }

    let body: Value = res.json().await.map_err(|e| e.to_string())?;
    let latest_version = body
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();

    let release_notes = body
        .get("body")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();

    let release_page_url = body
        .get("html_url")
        .and_then(|v| v.as_str())
        .filter(|u| is_valid_release_page_url(u))
        .map(str::to_string)
        .unwrap_or(release_page_fallback);

    let prefer_installer = is_installed_via_inno();
    let (download_url, is_installer) = body
        .get("assets")
        .and_then(|v| v.as_array())
        .and_then(|arr| select_update_asset(arr, prefer_installer))
        .map(|(u, inst)| (Some(u), inst))
        .unwrap_or((None, prefer_installer));

    let has_update =
        is_newer_version(&latest_version, CURRENT_APP_VERSION) && download_url.is_some();

    Ok(AppUpdateInfo {
        has_update,
        current_version: CURRENT_APP_VERSION.to_string(),
        latest_version,
        release_notes,
        download_url,
        is_installer,
        release_page_url,
    })
}

fn is_valid_pe_header(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic).is_ok() && &magic == b"MZ"
}

pub async fn download_update_file<F>(
    download_url: &str,
    is_installer: bool,
    on_progress: F,
) -> Result<PathBuf, String>
where
    F: Fn(UpdateProgressEvent) + Send + Sync + 'static,
{
    if !is_valid_update_url(download_url) {
        return Err(loc(
            "Недопустимая ссылка для загрузки обновления",
            "Invalid update download URL",
        )
        .to_string());
    }

    let updates_dir = get_app_data_dir().join("updates");
    fs::create_dir_all(&updates_dir).map_err(|e| e.to_string())?;

    let filename = if is_installer {
        "FoidyOpenWay_Setup_Update.exe"
    } else {
        "FoidyOpenWay_Portable_Update.exe"
    };
    let dest_path = updates_dir.join(filename);
    let tmp_path = updates_dir.join(format!("{filename}.tmp"));

    let safe_url = download_url.trim().replace(' ', "%20");
    let response = if host_resolves_to_sinkhole("github.com")
        || host_resolves_to_sinkhole("objects.githubusercontent.com")
        || host_resolves_to_sinkhole("release-assets.githubusercontent.com")
    {
        let pinned = build_doh_pinned_client().await?;
        pinned
            .get(&safe_url)
            .timeout(Duration::from_secs(600))
            .send()
            .await
    } else {
        let client = build_http_client()?;
        match client
            .get(&safe_url)
            .timeout(Duration::from_secs(600))
            .send()
            .await
        {
            Ok(r) => Ok(r),
            Err(_) => {
                let pinned = build_doh_pinned_client().await?;
                pinned
                    .get(&safe_url)
                    .timeout(Duration::from_secs(600))
                    .send()
                    .await
            }
        }
    }
    .map_err(|e| {
        if is_english() {
            format!("Failed to start download: {e}")
        } else {
            format!("Не удалось начать загрузку: {e}")
        }
    })?;

    if !response.status().is_success() {
        return Err(if is_english() {
            format!("Download failed: HTTP {}", response.status())
        } else {
            format!("Ошибка загрузки: HTTP {}", response.status())
        });
    }

    let total_size = response.content_length().unwrap_or(0);
    let mut stream = response.bytes_stream();
    let mut file = File::create(&tmp_path).map_err(|e| {
        if is_english() {
            format!("Cannot create update file: {e}")
        } else {
            format!("Не удалось создать файл обновления: {e}")
        }
    })?;

    let mut downloaded: u64 = 0;
    let mut bytes_window: u64 = 0;
    let mut last_tick = Instant::now();
    let mut speed_label: Option<String> = None;

    on_progress(UpdateProgressEvent {
        stage: "downloading".to_string(),
        percent: 1,
        speed: None,
    });

    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            if is_english() {
                format!("Download stream interrupted: {e}")
            } else {
                format!("Загрузка прервана: {e}")
            }
        })?;
        file.write_all(&chunk).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            if is_english() {
                format!("Disk write error: {e}")
            } else {
                format!("Ошибка записи на диск: {e}")
            }
        })?;

        let len = chunk.len() as u64;
        downloaded += len;
        bytes_window += len;

        let elapsed = last_tick.elapsed();
        if elapsed >= Duration::from_millis(300) {
            let bps = bytes_window as f64 / elapsed.as_secs_f64();
            speed_label = Some(format_speed(bps));
            bytes_window = 0;
            last_tick = Instant::now();
        }

        if total_size > 0 {
            let pct = ((downloaded as f64 / total_size as f64) * 90.0).round() as u32;
            on_progress(UpdateProgressEvent {
                stage: "downloading".to_string(),
                percent: pct.clamp(1, 92),
                speed: speed_label.clone(),
            });
        }
    }

    file.flush().map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        e.to_string()
    })?;
    drop(file);

    if downloaded < 16_384 || (total_size > 0 && downloaded != total_size) || !is_valid_pe_header(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(loc(
            "Загруженный файл обновления повреждён или неполный. Попробуйте ещё раз.",
            "Downloaded update file is incomplete or corrupted. Please try again.",
        )
        .to_string());
    }

    if dest_path.exists() {
        let _ = fs::remove_file(&dest_path);
    }
    fs::rename(&tmp_path, &dest_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        if is_english() {
            format!("Failed to finalize update file: {e}")
        } else {
            format!("Не удалось подготовить файл обновления: {e}")
        }
    })?;

    on_progress(UpdateProgressEvent {
        stage: "installing".to_string(),
        percent: 96,
        speed: None,
    });

    Ok(dest_path)
}

#[cfg(windows)]
fn spawn_installer_elevated(installer_path: &Path, args_str: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb = crate::ecosystem::to_wide("runas");
    let file: Vec<u16> = installer_path
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let params = crate::ecosystem::to_wide(args_str);

    unsafe {
        let inst = ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params.as_ptr()),
            PCWSTR::null(),
            SW_HIDE,
        );
        let code = inst.0 as isize;
        if code <= 32 {
            if code == 5 || code == 1223 {
                return Err(loc(
                    "Установка обновления отменена пользователем (UAC)",
                    "Update installation cancelled by user (UAC)",
                )
                .to_string());
            }
            return Err(if is_english() {
                format!("Failed to launch update installer (code {code})")
            } else {
                format!("Не удалось запустить установщик обновления (код {code})")
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn apply_update_and_relaunch(downloaded_path: &Path, is_installer: bool) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use crate::ecosystem::CREATE_NO_WINDOW;

    if is_installer {
        let args = [
            "/VERYSILENT",
            "/SUPPRESSMSGBOXES",
            "/NORESTART",
            "/CLOSEAPPLICATIONS",
            "/FORCECLOSEAPPLICATIONS",
            "/RELAUNCH=1",
        ];
        match std::process::Command::new(downloaded_path)
            .args(args)
            .spawn()
        {
            Ok(_) => Ok(()),
            Err(e) if e.raw_os_error() == Some(740) || e.raw_os_error() == Some(5) => {
                spawn_installer_elevated(downloaded_path, &args.join(" "))
            }
            Err(e) => Err(if is_english() {
                format!("Failed to launch update installer: {e}")
            } else {
                format!("Не удалось запустить установщик обновления: {e}")
            }),
        }
    } else {
        let current_exe = std::env::current_exe().map_err(|e| {
            if is_english() {
                format!("Cannot locate current executable: {e}")
            } else {
                format!("Не удалось определить путь приложения: {e}")
            }
        })?;
        let pid = std::process::id();
        let helper_path =
            std::env::temp_dir().join(format!("foidy_openway_selfupdate_{pid}.cmd"));
        let script = format!(
            "@echo off\r\nchcp 65001 >nul\r\nset \"SRC={}\"\r\nset \"DST={}\"\r\nfor /L %%i in (1,1,40) do (\r\n  tasklist /FI \"PID eq {pid}\" 2>nul | find \"{pid}\" >nul\r\n  if errorlevel 1 goto :replace\r\n  ping -n 2 127.0.0.1 >nul\r\n)\r\n:replace\r\nfor /L %%j in (1,1,15) do (\r\n  copy /y \"%SRC%\" \"%DST%\" >nul 2>nul\r\n  if not errorlevel 1 goto :launch\r\n  ping -n 2 127.0.0.1 >nul\r\n)\r\n:launch\r\ndel /f /q \"%SRC%\" >nul 2>nul\r\nstart \"\" \"%DST%\" --updated\r\ndel /f /q \"%~f0\" >nul 2>nul\r\n",
            downloaded_path.display(),
            current_exe.display()
        );
        fs::write(&helper_path, script.as_bytes()).map_err(|e| {
            if is_english() {
                format!("Failed to prepare portable updater: {e}")
            } else {
                format!("Не удалось подготовить скрипт обновления: {e}")
            }
        })?;

        std::process::Command::new("cmd.exe")
            .args(["/C", &helper_path.to_string_lossy()])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| {
                if is_english() {
                    format!("Failed to start portable updater: {e}")
                } else {
                    format!("Не удалось запустить скрипт обновления: {e}")
                }
            })?;
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn apply_update_and_relaunch(
    _downloaded_path: &Path,
    _is_installer: bool,
) -> Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_comparison_and_url_validation() {
        assert!(is_newer_version("1.0.1", "1.0.0"));
        assert!(is_newer_version("v1.2", "1.1.9"));
        assert!(!is_newer_version("1.0.0", "1.0.0"));
        assert!(!is_newer_version("0.9.9", "1.0.0"));

        assert!(is_valid_update_url(
            "https://github.com/foidy/OpenWay/releases/download/v1.0.1/FoidyOpenWay_Setup.exe"
        ));
        assert!(is_valid_update_url(
            "https://github.com/foidy/openway/releases/download/v1.0.1/FoidyOpenWay.exe"
        ));
        assert!(!is_valid_update_url(
            "https://evil.example.com/FoidyOpenWaySetup.exe"
        ));
        assert!(!is_valid_update_url(
            "https://github.com/foidy/OpenWay/releases/download/v1.0.1/payload.zip"
        ));
        assert!(!is_valid_update_url(
            "https://github.com/foidy/OpenWay/releases/download/../../../../other/repo/releases/download/v1/evil.exe"
        ));
        assert!(!is_valid_update_url(
            "https://github.com/foidy/OpenWay/releases/download/v1.0.1/%2e%2e/evil.exe"
        ));
        assert!(!is_valid_update_url(
            "https://github.com/foidy/OpenWay/releases/download/v1.0.1/FoidyOpenWay_Setup.exe?foo=bar"
        ));
        assert!(is_valid_release_page_url(
            "https://github.com/foidy/OpenWay/releases/tag/v1.0.5"
        ));
        assert!(!is_valid_release_page_url("https://evil.example.com/releases"));
    }

    #[test]
    fn test_select_update_asset_prefers_setup_installer() {
        let assets = vec![
            serde_json::json!({
                "name": "FoidyOpenWay.exe",
                "browser_download_url": "https://github.com/foidy/OpenWay/releases/download/v1.1.0/FoidyOpenWay.exe"
            }),
            serde_json::json!({
                "name": "FoidyOpenWay_Setup.exe",
                "browser_download_url": "https://github.com/foidy/OpenWay/releases/download/v1.1.0/FoidyOpenWay_Setup.exe"
            }),
        ];
        let (inst_url, is_inst) = select_update_asset(&assets, true).unwrap();
        assert!(is_inst);
        assert!(inst_url.contains("Setup.exe"));

        let (fallback_url, is_inst_fallback) = select_update_asset(&assets, false).unwrap();
        assert!(is_inst_fallback);
        assert!(fallback_url.contains("Setup.exe"));
    }

    #[test]
    fn test_select_update_asset_falls_back_to_setup_when_portable_absent() {
        let assets = vec![serde_json::json!({
            "name": "Foidy OpenWay Setup.exe",
            "browser_download_url": "https://github.com/foidy/OpenWay/releases/download/v1.1.0/Foidy%20OpenWay%20Setup.exe"
        })];
        let (url, is_inst) = select_update_asset(&assets, false).unwrap();
        assert!(is_inst);
        assert!(url.contains("Setup.exe"));
    }

    #[test]
    fn test_sinkhole_detection_and_doh_json_parser() {
        assert!(is_sinkhole_ip(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0))));
        assert!(is_sinkhole_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!is_sinkhole_ip(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6))));

        let sample = serde_json::json!({
            "Status": 0,
            "Answer": [
                { "name": "api.github.com", "type": 1, "data": "0.0.0.0" },
                { "name": "api.github.com", "type": 1, "data": "140.82.121.6" }
            ]
        });
        assert_eq!(
            extract_first_public_ipv4_from_doh_json(&sample),
            Some(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6)))
        );
    }
}
