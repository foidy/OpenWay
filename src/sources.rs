use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime};

use chrono::Local;
use serde::{Deserialize, Serialize};

use crate::config::{
    parse_exact_domain, parse_site_input, AdBlockSource, AppConfig, ExternalSource, SiteListKind,
    SourceKind,
};
use crate::ecosystem::{get_app_data_dir, is_english, is_reparse_point, is_service_mode, loc};
use crate::engine::matcher::is_valid_cidr_string;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExternalSourceCacheData {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

type AdblockMemEntry = (Option<SystemTime>, Arc<Vec<String>>);
type ExternalMemEntry = (Option<SystemTime>, Arc<ExternalSourceCacheData>);

static ADBLOCK_MEM_CACHE: OnceLock<Mutex<HashMap<String, AdblockMemEntry>>> = OnceLock::new();
static EXTERNAL_MEM_CACHE: OnceLock<Mutex<HashMap<String, ExternalMemEntry>>> = OnceLock::new();

const OWCACHE_MAGIC: &[u8; 4] = b"OWC1";
const OWCACHE_KIND_EXTERNAL: u8 = 1;
const OWCACHE_KIND_ADBLOCK: u8 = 2;
const OWCACHE_HEADER_LEN: usize = 32;

#[inline]
pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn encode_owcache_lists(kind: u8, domains: &[String], cidrs: &[String]) -> Vec<u8> {
    let domains_bytes: usize = domains.iter().map(|s| s.len() + 1).sum();
    let cidrs_bytes: usize = cidrs.iter().map(|s| s.len() + 1).sum();
    let mut buf = Vec::with_capacity(OWCACHE_HEADER_LEN + domains_bytes + cidrs_bytes);
    buf.extend_from_slice(&[0u8; OWCACHE_HEADER_LEN]);

    let dom_start = buf.len();
    for (i, d) in domains.iter().enumerate() {
        if i > 0 {
            buf.push(b'\n');
        }
        buf.extend_from_slice(d.as_bytes());
    }
    let dom_len = buf.len() - dom_start;

    let cidr_start = buf.len();
    for (i, c) in cidrs.iter().enumerate() {
        if i > 0 {
            buf.push(b'\n');
        }
        buf.extend_from_slice(c.as_bytes());
    }
    let cidr_len = buf.len() - cidr_start;

    buf[0..4].copy_from_slice(OWCACHE_MAGIC);
    buf[4] = kind;
    buf[5] = 0; // flags
    buf[6..8].copy_from_slice(&0u16.to_le_bytes());
    buf[16..20].copy_from_slice(&(domains.len() as u32).to_le_bytes());
    buf[20..24].copy_from_slice(&(cidrs.len() as u32).to_le_bytes());
    buf[24..28].copy_from_slice(&(dom_len as u32).to_le_bytes());
    buf[28..32].copy_from_slice(&(cidr_len as u32).to_le_bytes());

    let checksum = fnv1a_64(&buf[16..]);
    buf[8..16].copy_from_slice(&checksum.to_le_bytes());
    buf
}

fn decode_owcache_lists(bytes: &[u8], expected_kind: u8) -> Option<(Vec<String>, Vec<String>)> {
    if bytes.len() < OWCACHE_HEADER_LEN {
        return None;
    }
    if &bytes[0..4] != OWCACHE_MAGIC || bytes[4] != expected_kind {
        return None;
    }
    let stored_sum = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
    if fnv1a_64(&bytes[16..]) != stored_sum {
        return None;
    }

    let dom_count = u32::from_le_bytes(bytes[16..20].try_into().ok()?) as usize;
    let cidr_count = u32::from_le_bytes(bytes[20..24].try_into().ok()?) as usize;
    let dom_len = u32::from_le_bytes(bytes[24..28].try_into().ok()?) as usize;
    let cidr_len = u32::from_le_bytes(bytes[28..32].try_into().ok()?) as usize;

    let expected_total = OWCACHE_HEADER_LEN
        .checked_add(dom_len)?
        .checked_add(cidr_len)?;
    if bytes.len() != expected_total {
        return None;
    }

    let dom_slice = &bytes[OWCACHE_HEADER_LEN..OWCACHE_HEADER_LEN + dom_len];
    let cidr_slice = &bytes[OWCACHE_HEADER_LEN + dom_len..];
    let dom_str = std::str::from_utf8(dom_slice).ok()?;
    let cidr_str = std::str::from_utf8(cidr_slice).ok()?;

    let dom_cap = dom_count.min(dom_len / 2 + 1).min(500_000);
    let mut domains = Vec::with_capacity(dom_cap);
    if !dom_str.is_empty() {
        for line in dom_str.split('\n') {
            if !line.is_empty() {
                domains.push(line.to_string());
            }
        }
    }

    let cidr_cap = cidr_count.min(cidr_len / 2 + 1).min(500_000);
    let mut cidrs = Vec::with_capacity(cidr_cap);
    if !cidr_str.is_empty() {
        for line in cidr_str.split('\n') {
            if !line.is_empty() {
                cidrs.push(line.to_string());
            }
        }
    }

    Some((domains, cidrs))
}

pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("owcache.tmp");
    fs::write(&tmp, bytes)?;
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(path);
        if fs::rename(&tmp, path).is_err() {
            let res = fs::write(path, bytes);
            let _ = fs::remove_file(&tmp);
            return res;
        }
    }
    Ok(())
}

fn sanitize_cache_id(source_id: &str) -> String {
    source_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn external_source_owcache_path(source_id: &str) -> std::path::PathBuf {
    get_app_data_dir()
        .join("sources_cache")
        .join(format!("{}.owcache", sanitize_cache_id(source_id)))
}

fn external_source_legacy_path(source_id: &str) -> std::path::PathBuf {
    get_app_data_dir()
        .join("sources_cache")
        .join(format!("{}.json", sanitize_cache_id(source_id)))
}

pub(crate) fn source_cache_fingerprint_meta(source_id: &str, is_adblock: bool) -> (u64, u64) {
    let (primary, legacy) = if is_adblock {
        (
            adblock_owcache_file_path(source_id),
            adblock_legacy_file_path(source_id),
        )
    } else {
        (
            external_source_owcache_path(source_id),
            external_source_legacy_path(source_id),
        )
    };
    let meta = fs::metadata(&primary).or_else(|_| fs::metadata(&legacy));
    match meta {
        Ok(m) => {
            let len = m.len();
            let mtime_ns = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            (len, mtime_ns)
        }
        Err(_) => (0, 0),
    }
}

pub fn save_external_source_cache(source_id: &str, domains: &[String], cidrs: &[String]) {
    let ow_path = external_source_owcache_path(source_id);
    let legacy_path = external_source_legacy_path(source_id);
    let encoded = encode_owcache_lists(OWCACHE_KIND_EXTERNAL, domains, cidrs);
    if write_file_atomic(&ow_path, &encoded).is_ok() {
        let _ = fs::remove_file(&legacy_path);
    }
    let mtime = fs::metadata(&ow_path).ok().and_then(|m| m.modified().ok());
    let data = ExternalSourceCacheData {
        domains: domains.to_vec(),
        cidrs: cidrs.to_vec(),
    };
    let cache = EXTERNAL_MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = cache.lock() {
        guard.insert(source_id.to_string(), (mtime, Arc::new(data)));
    }
}

const MAX_CACHE_FILE_BYTES: u64 = 32 * 1024 * 1024;

fn read_cache_file_safe(path: &Path) -> Option<Vec<u8>> {
    if is_reparse_point(path) || path.parent().is_some_and(is_reparse_point) {
        return None;
    }
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_CACHE_FILE_BYTES {
        return None;
    }
    fs::read(path).ok()
}

pub fn load_external_source_cache_arc(source_id: &str) -> Arc<ExternalSourceCacheData> {
    let ow_path = external_source_owcache_path(source_id);
    let ow_mtime = fs::symlink_metadata(&ow_path)
        .ok()
        .filter(|m| m.file_type().is_file() && !is_reparse_point(&ow_path))
        .and_then(|m| m.modified().ok());

    let cache = EXTERNAL_MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if ow_mtime.is_some() {
        if let Ok(guard) = cache.lock() {
            if let Some((cached_mtime, data)) = guard.get(source_id) {
                if *cached_mtime == ow_mtime {
                    return Arc::clone(data);
                }
            }
        }
        if let Some((domains, cidrs)) = read_cache_file_safe(&ow_path)
            .and_then(|bytes| decode_owcache_lists(&bytes, OWCACHE_KIND_EXTERNAL))
        {
            let arc = Arc::new(ExternalSourceCacheData { domains, cidrs });
            if let Ok(mut guard) = cache.lock() {
                guard.insert(source_id.to_string(), (ow_mtime, Arc::clone(&arc)));
            }
            return arc;
        }
    }

    let legacy_path = external_source_legacy_path(source_id);
    let legacy_mtime = fs::symlink_metadata(&legacy_path)
        .ok()
        .filter(|m| m.file_type().is_file() && !is_reparse_point(&legacy_path))
        .and_then(|m| m.modified().ok());
    if legacy_mtime.is_some() {
        if let Ok(guard) = cache.lock() {
            if let Some((cached_mtime, data)) = guard.get(source_id) {
                if *cached_mtime == legacy_mtime {
                    return Arc::clone(data);
                }
            }
        }
        if let Some(data) = read_cache_file_safe(&legacy_path)
            .and_then(|bytes| serde_json::from_slice::<ExternalSourceCacheData>(&bytes).ok())
        {
            let final_mtime = if !is_service_mode() {
                let encoded =
                    encode_owcache_lists(OWCACHE_KIND_EXTERNAL, &data.domains, &data.cidrs);
                if write_file_atomic(&ow_path, &encoded).is_ok() {
                    let _ = fs::remove_file(&legacy_path);
                    fs::metadata(&ow_path).ok().and_then(|m| m.modified().ok())
                } else {
                    legacy_mtime
                }
            } else {
                legacy_mtime
            };
            let arc = Arc::new(data);
            if let Ok(mut guard) = cache.lock() {
                guard.insert(source_id.to_string(), (final_mtime, Arc::clone(&arc)));
            }
            return arc;
        }
    }

    let arc = Arc::new(ExternalSourceCacheData::default());
    if let Ok(mut guard) = cache.lock() {
        guard.insert(source_id.to_string(), (None, Arc::clone(&arc)));
    }
    arc
}

pub fn delete_external_source_cache(source_id: &str) {
    let _ = fs::remove_file(external_source_owcache_path(source_id));
    let _ = fs::remove_file(external_source_legacy_path(source_id));
    if let Some(cache) = EXTERNAL_MEM_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.remove(source_id);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenWayPack {
    pub name: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

pub async fn sync_external_source(
    source: &mut ExternalSource,
    allow_auto_name: bool,
) -> Result<usize, String> {
    let raw_text = fetch_source_text(&source.url).await?;
    let count = apply_source_content(source, &raw_text, allow_auto_name)?;
    source.item_count = count;
    source.skipped_existing = 0;
    source.last_updated = Some(Local::now().format("%d.%m.%Y %H:%M").to_string());
    source.last_error = None;
    Ok(count)
}

fn is_forbidden_remote_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(|v4| is_forbidden_remote_ip(IpAddr::V4(v4)))
        }
    }
}

pub fn is_safe_remote_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    let Ok(parsed) = reqwest::Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".internal")
    {
        return false;
    }
    if let Ok(ip) = h.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_forbidden_remote_ip(ip) {
            return false;
        }
    }
    true
}

fn is_unsafe_local_source_path(raw: &str) -> bool {
    let s = raw.trim().trim_matches('"');
    if s.is_empty() || s.starts_with(r"\\") || s.starts_with("//") {
        return true;
    }
    let path = Path::new(s);
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => return true,
            #[cfg(windows)]
            std::path::Component::Prefix(p) => {
                if !matches!(p.kind(), std::path::Prefix::Disk(_)) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

pub(crate) async fn fetch_remote_text_bounded(
    url_str: &str,
    max_bytes: usize,
    timeout_secs: u64,
    size_err: String,
) -> Result<String, String> {
    if !is_safe_remote_url(url_str) {
        return Err(loc(
            "Недопустимый или локальный адрес источника",
            "Invalid or local source URL is not allowed",
        )
        .to_string());
    }
    let parsed = reqwest::Url::parse(url_str).map_err(|_| {
        loc("Некорректный адрес источника", "Invalid source URL").to_string()
    })?;
    if let Some(host) = parsed.host_str() {
        let port = parsed.port_or_known_default().unwrap_or(443);
        if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
            for addr in addrs {
                if is_forbidden_remote_ip(addr.ip()) {
                    return Err(loc(
                        "Адрес источника указывает на локальную или приватную сеть",
                        "Source URL resolves to a local or private network address",
                    )
                    .to_string());
                }
            }
        }
    }

    let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        if is_safe_remote_url(attempt.url().as_str()) {
            attempt.follow()
        } else {
            attempt.error("disallowed redirect target")
        }
    });

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(redirect_policy)
        .user_agent(format!("FoidyOpenWay/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| {
            if is_english() {
                format!("HTTP client error: {e}")
            } else {
                format!("Ошибка HTTP-клиента: {e}")
            }
        })?;

    let mut resp = client.get(url_str).send().await.map_err(|e| {
        if is_english() {
            format!("Failed to download source: {e}")
        } else {
            format!("Не удалось загрузить источник: {e}")
        }
    })?;

    if !resp.status().is_success() {
        return Err(if is_english() {
            format!("Server returned HTTP {}", resp.status().as_u16())
        } else {
            format!("Сервер вернул код HTTP {}", resp.status().as_u16())
        });
    }

    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(size_err);
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        if is_english() {
            format!("Failed to read response body: {e}")
        } else {
            format!("Ошибка чтения содержимого: {e}")
        }
    })? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(size_err);
        }
        buf.extend_from_slice(&chunk);
    }

    String::from_utf8(buf).map_err(|_| {
        loc(
            "Содержимое источника не является корректным текстом UTF-8",
            "Source content is not valid UTF-8 text",
        )
        .to_string()
    })
}

async fn read_local_source_text_bounded(
    raw: &str,
    max_bytes: u64,
    size_err: String,
) -> Result<String, String> {
    if is_unsafe_local_source_path(raw) {
        return Err(loc(
            "Сетевые (UNC) и служебные пути к файлам не поддерживаются",
            "Network (UNC) and device file paths are not supported",
        )
        .to_string());
    }
    let path = std::path::PathBuf::from(raw.trim().trim_matches('"'));
    tokio::task::spawn_blocking(move || {
        if is_reparse_point(&path) {
            return Err(loc(
                "Символические ссылки не поддерживаются для файлов источников",
                "Symbolic links are not supported for source files",
            )
            .to_string());
        }
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            if is_english() {
                format!("Failed to open source file: {e}")
            } else {
                format!("Не удалось открыть файл источника: {e}")
            }
        })?;
        if !meta.file_type().is_file() {
            return Err(loc(
                "Указанный путь не является обычным файлом",
                "Specified path is not a regular file",
            )
            .to_string());
        }
        if meta.len() > max_bytes {
            return Err(size_err);
        }
        fs::read_to_string(&path).map_err(|e| {
            if is_english() {
                format!("Failed to read source file: {e}")
            } else {
                format!("Не удалось прочитать файл источника: {e}")
            }
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

async fn fetch_source_text(location: &str) -> Result<String, String> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return Err(loc("Пустой адрес источника", "Source URL or path is empty").to_string());
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        fetch_remote_text_bounded(
            trimmed,
            8 * 1024 * 1024,
            15,
            loc("Размер источника превышает лимит 8 МБ", "Source size exceeds 8 MB limit")
                .to_string(),
        )
        .await
    } else {
        read_local_source_text_bounded(
            trimmed,
            8 * 1024 * 1024,
            loc(
                "Размер файла источника превышает лимит 8 МБ",
                "Source file size exceeds 8 MB limit",
            )
            .to_string(),
        )
        .await
    }
}

pub(crate) fn looks_like_html_document(raw: &str) -> bool {
    let head: String = raw
        .trim_start_matches('\u{feff}')
        .trim_start()
        .chars()
        .take(256)
        .collect::<String>()
        .to_ascii_lowercase();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<?xml")
        || (head.contains("<head") && head.contains("<body"))
}

pub fn parse_exact_domain_token(raw: &str) -> Option<String> {
    let domain = parse_exact_domain(raw).ok()?;

    if domain.parse::<IpAddr>().is_ok() {
        return None;
    }

    let tld = domain.rsplit('.').next()?;
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.starts_with("xn--")
            && tld.len() > 5
            && tld.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if !valid_tld {
        return None;
    }

    if matches!(
        tld,
        "local" | "lan" | "home" | "arpa" | "internal" | "localhost" | "localdomain"
    ) {
        return None;
    }

    Some(domain)
}

pub fn parse_strict_domain_token(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | ',' | ';'));
    if trimmed.is_empty() || trimmed.contains('<') || trimmed.contains('>') {
        return None;
    }

    let parsed = parse_site_input(trimmed).ok()?;
    let domain = parsed.domain;

    if domain.parse::<IpAddr>().is_ok() {
        return None;
    }

    let tld = domain.rsplit('.').next()?;
    let valid_tld = (tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic()))
        || (tld.starts_with("xn--")
            && tld.len() > 5
            && tld.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
    if !valid_tld {
        return None;
    }

    if matches!(
        tld,
        "local" | "lan" | "home" | "arpa" | "internal" | "localhost" | "localdomain"
    ) {
        return None;
    }

    Some(domain)
}

fn classify_token_into(token: &str, domains: &mut Vec<String>, cidrs: &mut Vec<String>) -> bool {
    let clean = token
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | ',' | ';'));
    if clean.is_empty() {
        return false;
    }
    if is_valid_cidr_string(clean) {
        cidrs.push(clean.to_string());
        return true;
    }
    if let Some(d) = parse_strict_domain_token(clean) {
        domains.push(d);
        return true;
    }
    false
}

fn collect_json_entries(
    val: &serde_json::Value,
    domains: &mut Vec<String>,
    cidrs: &mut Vec<String>,
    depth: u8,
) {
    if depth > 6 {
        return;
    }
    match val {
        serde_json::Value::String(s) => {
            let _ = classify_token_into(s, domains, cidrs);
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_json_entries(item, domains, cidrs, depth + 1);
            }
        }
        serde_json::Value::Object(map) => {
            const LIST_KEYS: &[&str] = &[
                "domains",
                "domain",
                "domain_suffix",
                "hosts",
                "host",
                "sites",
                "cidrs",
                "cidr",
                "ip_cidr",
                "ips",
                "ip",
                "subnets",
                "list",
                "items",
                "entries",
                "rules",
                "include",
                "exclude",
                "payload",
            ];
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if LIST_KEYS.contains(&kl.as_str()) {
                    collect_json_entries(v, domains, cidrs, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn parse_mixed_text_line(stripped: &str) -> Option<&str> {
    if let Some((prefix, rest)) = stripped.split_once(',') {
        let p = prefix.trim().to_ascii_uppercase();
        if matches!(
            p.as_str(),
            "DOMAIN" | "DOMAIN-SUFFIX" | "HOST" | "HOST-SUFFIX" | "IP-CIDR" | "IP-CIDR6"
        ) {
            return rest.split(',').next().map(str::trim).filter(|s| !s.is_empty());
        }
    }

    if let Some((_, rest)) = stripped.split_once("=/") {
        let dom = rest.split('/').next().map(str::trim).unwrap_or("");
        if !dom.is_empty() {
            return Some(dom);
        }
    }

    if let Some(rest) = stripped
        .strip_prefix("||")
        .or_else(|| stripped.strip_prefix("@@||"))
    {
        let dom = rest.split(['^', '$', '/']).next().unwrap_or("").trim();
        if !dom.is_empty() {
            return Some(dom);
        }
    }

    let parts: Vec<&str> = stripped.split_whitespace().collect();
    if parts.len() == 1 {
        Some(parts[0])
    } else if parts.len() == 2
        && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::1")
    {
        Some(parts[1])
    } else {
        None
    }
}

fn parse_mixed_list_strict(raw: &str) -> (Vec<String>, Vec<String>, usize, usize) {
    let mut domains = Vec::new();
    let mut cidrs = Vec::new();
    let mut non_empty_lines = 0usize;
    let mut invalid_lines = 0usize;

    for line in raw.lines() {
        let trimmed_line = line.trim_start_matches('\u{feff}').trim();
        if trimmed_line.is_empty()
            || trimmed_line.starts_with('#')
            || trimmed_line.starts_with("//")
            || trimmed_line.starts_with('!')
            || trimmed_line.starts_with(';')
        {
            continue;
        }
        let stripped = trimmed_line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        non_empty_lines += 1;

        if let Some(candidate) = parse_mixed_text_line(stripped) {
            if !classify_token_into(candidate, &mut domains, &mut cidrs) {
                invalid_lines += 1;
            }
        } else {
            invalid_lines += 1;
        }
    }

    domains.sort();
    domains.dedup();
    cidrs.sort();
    cidrs.dedup();
    (domains, cidrs, non_empty_lines, invalid_lines)
}

fn derive_source_kind(
    list_kind: SiteListKind,
    detected_format: &str,
    has_domains: bool,
    has_cidrs: bool,
) -> SourceKind {
    match list_kind {
        SiteListKind::Include => {
            if detected_format == "openway_pack" {
                SourceKind::OpenWayPack
            } else if has_domains && has_cidrs {
                SourceKind::MixedInclude
            } else if has_cidrs {
                SourceKind::IpInclude
            } else {
                SourceKind::DomainInclude
            }
        }
        SiteListKind::Exclude => {
            if has_domains && has_cidrs {
                SourceKind::MixedExclude
            } else if has_cidrs {
                SourceKind::IpExclude
            } else {
                SourceKind::DomainExclude
            }
        }
    }
}

pub fn apply_source_content(
    source: &mut ExternalSource,
    raw_text: &str,
    allow_auto_name: bool,
) -> Result<usize, String> {
    let cleaned = raw_text.trim_start_matches('\u{feff}').trim();
    if cleaned.is_empty() {
        return Err(loc("Источник пуст", "Source is empty").to_string());
    }
    if looks_like_html_document(cleaned) {
        return Err(loc(
            "По ссылке открылась HTML-страница, а не файл списка",
            "The URL returned an HTML page instead of a list file",
        )
        .to_string());
    }

    let list_kind = source.effective_list_kind();
    let mut domains = Vec::new();
    let mut cidrs = Vec::new();
    let detected_format: &'static str;

    if cleaned.starts_with('{') || cleaned.starts_with('[') {
        let json_val: serde_json::Value = serde_json::from_str(cleaned).map_err(|e| {
            if is_english() {
                format!("File starts like JSON, but contains a syntax error: {e}")
            } else {
                format!("Файл начинается как JSON, но содержит ошибку синтаксиса: {e}")
            }
        })?;

        let is_openway_pack = json_val.as_object().is_some_and(|obj| {
            let has_dom_arr = obj.get("domains").is_some_and(|v| v.is_array());
            let has_cidr_arr = obj.get("cidrs").is_some_and(|v| v.is_array());
            has_dom_arr || has_cidr_arr
        });

        if is_openway_pack {
            let pack: OpenWayPack = serde_json::from_value(json_val).map_err(|e| {
                if is_english() {
                    format!("Invalid OpenWay JSON pack format: {e}")
                } else {
                    format!("Некорректный формат OpenWay JSON-пакета: {e}")
                }
            })?;
            if allow_auto_name {
                if let Some(pack_name) = pack.name.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    source.name = pack_name.to_string();
                }
            }
            for item in &pack.domains {
                let _ = classify_token_into(item, &mut domains, &mut cidrs);
            }
            for item in &pack.cidrs {
                let _ = classify_token_into(item, &mut domains, &mut cidrs);
            }
            detected_format = "openway_pack";
        } else {
            collect_json_entries(&json_val, &mut domains, &mut cidrs, 0);
            detected_format = "json_list";
        }

        domains.sort();
        domains.dedup();
        cidrs.sort();
        cidrs.dedup();

        let total = domains.len() + cidrs.len();
        if total == 0 {
            return Err(loc(
                "В JSON-файле не найдено ни одного корректного домена или IP/CIDR",
                "No valid domains or IP/CIDR entries were found in the JSON file",
            )
            .to_string());
        }
    } else {
        let (parsed_domains, parsed_cidrs, non_empty_lines, invalid_lines) =
            parse_mixed_list_strict(cleaned);
        let total = parsed_domains.len() + parsed_cidrs.len();
        if total == 0 {
            return Err(loc(
                "В источнике не найдено ни одного корректного домена или IP/CIDR",
                "No valid domains or IP/CIDR entries were found in the source",
            )
            .to_string());
        }
        if non_empty_lines >= 5 && invalid_lines * 10 > non_empty_lines * 6 {
            return Err(loc(
                "Файл не похож на список доменов или IP – слишком много посторонних строк",
                "File does not look like a domain or IP list – too many unrecognized lines",
            )
            .to_string());
        }
        domains = parsed_domains;
        cidrs = parsed_cidrs;
        detected_format = match (!domains.is_empty(), !cidrs.is_empty()) {
            (true, true) => "mixed_list",
            (false, true) => "ip_list",
            _ => "domain_txt",
        };
    }

    let total = domains.len() + cidrs.len();
    source.list_kind = Some(list_kind);
    source.detected_format = Some(detected_format.to_string());
    source.kind = derive_source_kind(list_kind, detected_format, !domains.is_empty(), !cidrs.is_empty());
    source.domain_count = domains.len();
    source.cidr_count = cidrs.len();
    source.cached_domains = domains;
    source.cached_cidrs = cidrs;
    Ok(total)
}

fn domain_covered_by_set(set: &HashSet<String>, domain: &str) -> bool {
    if set.contains(domain) {
        return true;
    }
    let mut rest = domain;
    while let Some(dot) = rest.find('.') {
        rest = &rest[dot + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

pub fn reconcile_source_against_config(source: &mut ExternalSource, cfg: &AppConfig) {
    let mut existing_include_domains = HashSet::new();
    let mut existing_exclude_domains = HashSet::new();
    let mut existing_include_cidrs = HashSet::new();
    let mut existing_exclude_cidrs = HashSet::new();

    for group in &cfg.site_groups {
        let target = match group.list_kind {
            SiteListKind::Include => &mut existing_include_domains,
            SiteListKind::Exclude => &mut existing_exclude_domains,
        };
        for d in &group.domains {
            if let Some(norm) = parse_strict_domain_token(d) {
                target.insert(norm);
            }
        }
        for sub in &group.subgroups {
            for d in &sub.domains {
                if let Some(norm) = parse_strict_domain_token(d) {
                    target.insert(norm);
                }
            }
            let cidr_target = match group.list_kind {
                SiteListKind::Include => &mut existing_include_cidrs,
                SiteListKind::Exclude => &mut existing_exclude_cidrs,
            };
            for c in &sub.cidrs {
                cidr_target.insert(c.trim().to_ascii_lowercase());
            }
        }
    }

    for site in &cfg.user_sites {
        let target = match site.list_kind {
            SiteListKind::Include => &mut existing_include_domains,
            SiteListKind::Exclude => &mut existing_exclude_domains,
        };
        if let Some(norm) = parse_strict_domain_token(&site.domain) {
            target.insert(norm);
        }
        for rel in &site.related_domains {
            if let Some(norm) = parse_strict_domain_token(rel) {
                target.insert(norm);
            }
        }
    }

    for rule in &cfg.ip_rules {
        match rule.list_kind {
            SiteListKind::Include => {
                existing_include_cidrs.insert(rule.cidr.trim().to_ascii_lowercase());
            }
            SiteListKind::Exclude => {
                existing_exclude_cidrs.insert(rule.cidr.trim().to_ascii_lowercase());
            }
        }
    }

    for group in &cfg.ip_groups {
        for sub in &group.subgroups {
            match group.list_kind {
                SiteListKind::Include => {
                    existing_include_cidrs.insert(sub.cidr.trim().to_ascii_lowercase());
                }
                SiteListKind::Exclude => {
                    existing_exclude_cidrs.insert(sub.cidr.trim().to_ascii_lowercase());
                }
            }
        }
    }

    for other in &cfg.sources {
        if other.id == source.id {
            continue;
        }
        let disk_cache = if other.cached_domains.is_empty() && other.cached_cidrs.is_empty() {
            Some(load_external_source_cache_arc(&other.id))
        } else {
            None
        };
        let other_domains: &[String] = match disk_cache.as_deref() {
            Some(c) => &c.domains,
            None => &other.cached_domains,
        };
        let other_cidrs: &[String] = match disk_cache.as_deref() {
            Some(c) => &c.cidrs,
            None => &other.cached_cidrs,
        };
        match other.effective_list_kind() {
            SiteListKind::Include => {
                for d in other_domains {
                    existing_include_domains.insert(d.clone());
                }
                for c in other_cidrs {
                    existing_include_cidrs.insert(c.trim().to_ascii_lowercase());
                }
            }
            SiteListKind::Exclude => {
                for d in other_domains {
                    existing_exclude_domains.insert(d.clone());
                }
                for c in other_cidrs {
                    existing_exclude_cidrs.insert(c.trim().to_ascii_lowercase());
                }
            }
        }
    }

    let before_total = source.cached_domains.len() + source.cached_cidrs.len();

    match source.effective_list_kind() {
        SiteListKind::Include => {
            source.cached_domains.retain(|d| {
                !domain_covered_by_set(&existing_include_domains, d)
                    && !domain_covered_by_set(&existing_exclude_domains, d)
            });
            source.cached_cidrs.retain(|c| {
                let norm = c.trim().to_ascii_lowercase();
                !existing_include_cidrs.contains(&norm) && !existing_exclude_cidrs.contains(&norm)
            });
        }
        SiteListKind::Exclude => {
            source
                .cached_domains
                .retain(|d| !domain_covered_by_set(&existing_exclude_domains, d));
            source
                .cached_cidrs
                .retain(|c| !existing_exclude_cidrs.contains(&c.trim().to_ascii_lowercase()));
        }
    }

    let after_total = source.cached_domains.len() + source.cached_cidrs.len();
    source.domain_count = source.cached_domains.len();
    source.cidr_count = source.cached_cidrs.len();
    source.item_count = after_total;
    source.skipped_existing = before_total.saturating_sub(after_total);
}

const ADBLOCK_MAX_SOURCE_BYTES: usize = 16 * 1024 * 1024;
const ADBLOCK_MAX_DOMAINS_PER_SOURCE: usize = 120_000;

fn adblock_owcache_file_path(source_id: &str) -> std::path::PathBuf {
    get_app_data_dir()
        .join("adblock_cache")
        .join(format!("{}.owcache", sanitize_cache_id(source_id)))
}

fn adblock_legacy_file_path(source_id: &str) -> std::path::PathBuf {
    get_app_data_dir()
        .join("adblock_cache")
        .join(format!("{}.txt", sanitize_cache_id(source_id)))
}

pub fn save_adblock_source_cache(source_id: &str, domains: &[String]) {
    let ow_path = adblock_owcache_file_path(source_id);
    let legacy_path = adblock_legacy_file_path(source_id);
    let encoded = encode_owcache_lists(OWCACHE_KIND_ADBLOCK, domains, &[]);
    if write_file_atomic(&ow_path, &encoded).is_ok() {
        let _ = fs::remove_file(&legacy_path);
    }
    let mtime = fs::metadata(&ow_path).ok().and_then(|m| m.modified().ok());
    let cache = ADBLOCK_MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(mut guard) = cache.lock() {
        guard.insert(source_id.to_string(), (mtime, Arc::new(domains.to_vec())));
    }
}

pub fn load_adblock_source_cache_arc(source_id: &str) -> Arc<Vec<String>> {
    let ow_path = adblock_owcache_file_path(source_id);
    let ow_mtime = fs::symlink_metadata(&ow_path)
        .ok()
        .filter(|m| m.file_type().is_file() && !is_reparse_point(&ow_path))
        .and_then(|m| m.modified().ok());

    let cache = ADBLOCK_MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if ow_mtime.is_some() {
        if let Ok(guard) = cache.lock() {
            if let Some((cached_mtime, domains)) = guard.get(source_id) {
                if *cached_mtime == ow_mtime {
                    return Arc::clone(domains);
                }
            }
        }
        if let Some((domains, _)) = read_cache_file_safe(&ow_path)
            .and_then(|bytes| decode_owcache_lists(&bytes, OWCACHE_KIND_ADBLOCK))
        {
            let arc = Arc::new(domains);
            if let Ok(mut guard) = cache.lock() {
                guard.insert(source_id.to_string(), (ow_mtime, Arc::clone(&arc)));
            }
            return arc;
        }
    }

    let legacy_path = adblock_legacy_file_path(source_id);
    let legacy_mtime = fs::symlink_metadata(&legacy_path)
        .ok()
        .filter(|m| m.file_type().is_file() && !is_reparse_point(&legacy_path))
        .and_then(|m| m.modified().ok());
    if legacy_mtime.is_some() {
        if let Ok(guard) = cache.lock() {
            if let Some((cached_mtime, domains)) = guard.get(source_id) {
                if *cached_mtime == legacy_mtime {
                    return Arc::clone(domains);
                }
            }
        }
        if let Some(raw_bytes) = read_cache_file_safe(&legacy_path) {
            if let Ok(raw) = String::from_utf8(raw_bytes) {
                let domains: Vec<String> = raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty())
                    .map(ToString::to_string)
                    .collect();
                let final_mtime = if !is_service_mode() {
                    let encoded = encode_owcache_lists(OWCACHE_KIND_ADBLOCK, &domains, &[]);
                    if write_file_atomic(&ow_path, &encoded).is_ok() {
                        let _ = fs::remove_file(&legacy_path);
                        fs::metadata(&ow_path).ok().and_then(|m| m.modified().ok())
                    } else {
                        legacy_mtime
                    }
                } else {
                    legacy_mtime
                };
                let arc = Arc::new(domains);
                if let Ok(mut guard) = cache.lock() {
                    guard.insert(source_id.to_string(), (final_mtime, Arc::clone(&arc)));
                }
                return arc;
            }
        }
    }

    let arc = Arc::new(Vec::new());
    if let Ok(mut guard) = cache.lock() {
        guard.insert(source_id.to_string(), (None, Arc::clone(&arc)));
    }
    arc
}

pub fn delete_adblock_source_cache(source_id: &str) {
    let _ = fs::remove_file(adblock_owcache_file_path(source_id));
    let _ = fs::remove_file(adblock_legacy_file_path(source_id));
    if let Some(cache) = ADBLOCK_MEM_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            guard.remove(source_id);
        }
    }
}

pub fn parse_adblock_domains_text(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for line in raw.lines() {
        if out.len() >= ADBLOCK_MAX_DOMAINS_PER_SOURCE {
            break;
        }
        let s = line.trim_start_matches('\u{feff}').trim();
        if s.is_empty()
            || s.starts_with('#')
            || s.starts_with('!')
            || s.starts_with("//")
            || s.starts_with(';')
            || s.starts_with("@@")
            || s.starts_with('[')
        {
            continue;
        }
        let s = s.split('#').next().unwrap_or("").trim();
        if s.is_empty() {
            continue;
        }

        let candidate: Option<&str> = if let Some(rest) = s.strip_prefix("||") {
            let (before_mod, modifier) = match rest.split_once('$') {
                Some((head, m)) => (head, Some(m.trim())),
                None => (rest, None),
            };
            let mod_ok = match modifier {
                None => true,
                Some(m) => m.eq_ignore_ascii_case("important"),
            };
            if !mod_ok {
                None
            } else {
                let dom_part = match before_mod.strip_suffix('^') {
                    Some(d) => d.trim(),
                    None if !before_mod.contains('^') => before_mod.trim(),
                    None => "", // extra path after `^`, e.g. `||example.com^/ads`
                };
                if dom_part.is_empty()
                    || dom_part.contains('/')
                    || dom_part.contains('*')
                    || dom_part.contains(':')
                {
                    None
                } else {
                    Some(dom_part)
                }
            }
        } else {
            let mut parts = s.split_whitespace();
            let first = parts.next();
            let second = parts.next();
            match (first, second) {
                (Some("0.0.0.0" | "127.0.0.1" | "::" | "::1"), Some(dom)) => Some(dom),
                (Some(only), None)
                    if !only.contains('/') && !only.contains('$') && !only.contains('^') =>
                {
                    Some(only)
                }
                _ => None,
            }
        };

        let Some(tok) = candidate else {
            continue;
        };
        let tok = tok.strip_prefix("*.").unwrap_or(tok);
        // Use `parse_exact_domain_token` so ad subdomains (e.g. `spade.twitch.tv`) do not collapse to root domains
        if let Some(domain) = parse_exact_domain_token(tok) {
            if seen.insert(domain.clone()) {
                out.push(domain);
            }
        }
    }

    out
}

async fn fetch_adblock_source_text(location: &str) -> Result<String, String> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return Err(
            loc("Пустой адрес базы антирекламы", "Filter list URL or path is empty").to_string(),
        );
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        fetch_remote_text_bounded(
            trimmed,
            ADBLOCK_MAX_SOURCE_BYTES,
            20,
            loc(
                "Размер базы превышает лимит 16 МБ",
                "Filter list size exceeds 16 MB limit",
            )
            .to_string(),
        )
        .await
    } else {
        read_local_source_text_bounded(
            trimmed,
            ADBLOCK_MAX_SOURCE_BYTES as u64,
            loc(
                "Размер файла базы превышает лимит 16 МБ",
                "Filter list file exceeds 16 MB limit",
            )
            .to_string(),
        )
        .await
    }
}

pub async fn sync_adblock_source(
    source: &mut AdBlockSource,
    cfg: &AppConfig,
) -> Result<usize, String> {
    let raw_text = fetch_adblock_source_text(&source.url).await?;
    if looks_like_html_document(&raw_text) {
        return Err(loc(
            "По ссылке вернулась HTML-страница, а не список доменов",
            "The URL returned an HTML page instead of a domain list",
        )
        .to_string());
    }
    let mut parsed = parse_adblock_domains_text(&raw_text);
    if parsed.is_empty() {
        return Err(loc(
            "В источнике не найдено корректных доменов",
            "No valid domains were found in the filter list",
        )
        .to_string());
    }

    let mut existing = HashSet::new();
    for g in &cfg.adblock_groups {
        for d in &g.domains {
            if let Some(norm) = parse_exact_domain_token(d) {
                existing.insert(norm);
            }
        }
    }
    for r in &cfg.adblock_user_rules {
        if !r.allow {
            if let Some(norm) = parse_exact_domain_token(&r.domain) {
                existing.insert(norm);
            }
        }
    }
    for other in &cfg.adblock_sources {
        if other.id == source.id {
            continue;
        }
        if !other.cached_domains.is_empty() {
            for d in &other.cached_domains {
                if let Some(norm) = parse_exact_domain_token(d) {
                    existing.insert(norm);
                }
            }
        } else {
            let cached = load_adblock_source_cache_arc(&other.id);
            for d in cached.iter() {
                if let Some(norm) = parse_exact_domain_token(d) {
                    existing.insert(norm);
                }
            }
        }
    }

    let before = parsed.len();
    parsed.retain(|d| !domain_covered_by_set(&existing, d));
    let after = parsed.len();

    save_adblock_source_cache(&source.id, &parsed);
    source.cached_domains = parsed;
    source.item_count = after;
    source.skipped_existing = before.saturating_sub(after);
    source.last_updated = Some(Local::now().format("%d.%m.%Y %H:%M").to_string());
    source.last_error = None;
    Ok(after)
}

#[cfg(test)]
pub fn parse_domain_list_text(raw: &str) -> Vec<String> {
    parse_mixed_list_strict(raw).0
}

#[cfg(test)]
pub fn parse_cidr_list_text(raw: &str) -> Vec<String> {
    parse_mixed_list_strict(raw).1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blank_source(list_kind: SiteListKind) -> ExternalSource {
        ExternalSource {
            id: "s1".into(),
            name: "test".into(),
            url: "test.txt".into(),
            kind: match list_kind {
                SiteListKind::Include => SourceKind::DomainInclude,
                SiteListKind::Exclude => SourceKind::DomainExclude,
            },
            list_kind: Some(list_kind),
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
        }
    }

    #[test]
    fn parses_mixed_urls_and_hosts_lines() {
        let sample = "
            # Comment
            https://www.youtube.com/watch?v=123
            0.0.0.0 discord.com
            *.example.org
            ||adguard-site.net^
            DOMAIN-SUFFIX,rule-site.io
        ";
        let domains = parse_domain_list_text(sample);
        assert!(domains.contains(&"youtube.com".to_string()));
        assert!(domains.contains(&"discord.com".to_string()));
        assert!(domains.contains(&"example.org".to_string()));
        assert!(domains.contains(&"adguard-site.net".to_string()));
        assert!(domains.contains(&"rule-site.io".to_string()));
    }

    #[test]
    fn auto_detects_openway_pack_json_list_ip_list_and_mixed_txt() {
        let mut s_pack = blank_source(SiteListKind::Include);
        let ow_json = r#"{"name":"Gaming Pack","domains":["example.org"],"cidrs":["104.16.0.0/13"]}"#;
        let cnt = apply_source_content(&mut s_pack, ow_json, true).unwrap();
        assert_eq!(cnt, 2);
        assert_eq!(s_pack.detected_format.as_deref(), Some("openway_pack"));
        assert_eq!(s_pack.kind, SourceKind::OpenWayPack);
        assert_eq!(s_pack.name, "Gaming Pack");

        let mut s_json = blank_source(SiteListKind::Exclude);
        let arr_json = r#"["corp-portal.ru", "198.51.100.0/24"]"#;
        let cnt = apply_source_content(&mut s_json, arr_json, false).unwrap();
        assert_eq!(cnt, 2);
        assert_eq!(s_json.detected_format.as_deref(), Some("json_list"));
        assert_eq!(s_json.kind, SourceKind::MixedExclude);
        assert_eq!(s_json.effective_list_kind(), SiteListKind::Exclude);

        let mut s_ip = blank_source(SiteListKind::Include);
        let cnt = apply_source_content(&mut s_ip, "1.1.1.1\n104.16.0.0/13\n", false).unwrap();
        assert_eq!(cnt, 2);
        assert_eq!(s_ip.detected_format.as_deref(), Some("ip_list"));
        assert_eq!(s_ip.kind, SourceKind::IpInclude);

        let mut s_mix = blank_source(SiteListKind::Include);
        let cnt = apply_source_content(&mut s_mix, "example.org\n92.223.80.0/20\n", false).unwrap();
        assert_eq!(cnt, 2);
        assert_eq!(s_mix.detected_format.as_deref(), Some("mixed_list"));
        assert_eq!(s_mix.kind, SourceKind::MixedInclude);
    }

    #[test]
    fn rejects_non_domain_garbage_and_html() {
        let mut src = blank_source(SiteListKind::Include);
        assert!(apply_source_content(&mut src, "<html><body>Hello world</body></html>", false).is_err());
        assert!(apply_source_content(
            &mut src,
            "just random text\nversion 1.0.0\nfoo bar baz\nhello world\nno domains here",
            false
        )
        .is_err());
        assert!(parse_strict_domain_token("v1.0.0").is_none());
        assert!(parse_strict_domain_token("192.168.1.1").is_none());
        assert!(parse_strict_domain_token("printer.local").is_none());
    }

    #[test]
    fn reconciles_source_to_only_genuinely_new_domains() {
        let cfg = AppConfig::default();
        let mut src = blank_source(SiteListKind::Include);
        src.id = "s-reconcile".into();
        src.name = "Mixed".into();
        src.cached_domains = vec![
            "youtube.com".into(),        // covered by built-in YouTube group
            "m.youtube.com".into(),      // subdomain covered by built-in YouTube group
            "online.sberbank.ru".into(), // protected by built-in RU exclusions
            "brand-new-site.org".into(), // genuinely new
        ];
        reconcile_source_against_config(&mut src, &cfg);
        assert_eq!(src.cached_domains, vec!["brand-new-site.org".to_string()]);
        assert_eq!(src.item_count, 1);
        assert_eq!(src.skipped_existing, 3);
    }

    #[test]
    fn parses_cidr_lines() {
        let sample = "104.16.0.0/13 # cloudflare\n1.1.1.1\ninvalid";
        let cidrs = parse_cidr_list_text(sample);
        assert_eq!(cidrs, vec!["1.1.1.1", "104.16.0.0/13"]);
    }

    #[test]
    fn adblock_parser_preserves_exact_subdomains_and_skips_conditional_modifiers() {
        let sample = "\
            ! AdGuard DNS Filter sample\n\
            ||edge.ads.twitch.tv^\n\
            ||spade.twitch.tv^\n\
            ||ads-api.x.com^\n\
            ||ads.youtube.com^$important\n\
            ||twitch.tv^$dnstype=HTTPS\n\
            ||x.com^$third-party\n\
            ||example.com/ads.js^\n\
            @@||spade.twitch.tv^\n\
            0.0.0.0 collector.github.com\n\
        ";
        let parsed = parse_adblock_domains_text(sample);
        assert!(parsed.contains(&"edge.ads.twitch.tv".to_string()));
        assert!(parsed.contains(&"spade.twitch.tv".to_string()));
        assert!(parsed.contains(&"ads-api.x.com".to_string()));
        assert!(parsed.contains(&"ads.youtube.com".to_string()));
        assert!(parsed.contains(&"collector.github.com".to_string()));
        assert!(!parsed.contains(&"twitch.tv".to_string()));
        assert!(!parsed.contains(&"x.com".to_string()));
        assert!(!parsed.contains(&"youtube.com".to_string()));
        assert!(!parsed.contains(&"github.com".to_string()));
        assert!(!parsed.contains(&"example.com".to_string()));
    }

    #[test]
    fn owcache_lists_binary_roundtrip_and_checksum_validation() {
        let domains = vec![
            "ads.example.com".to_string(),
            "tracker.example.org".to_string(),
            "youtube.com".to_string(),
        ];
        let cidrs = vec!["104.16.0.0/13".to_string(), "1.1.1.1".to_string()];

        let encoded = encode_owcache_lists(OWCACHE_KIND_EXTERNAL, &domains, &cidrs);
        let (dec_d, dec_c) =
            decode_owcache_lists(&encoded, OWCACHE_KIND_EXTERNAL).expect("valid external owcache");
        assert_eq!(dec_d, domains);
        assert_eq!(dec_c, cidrs);

        assert!(decode_owcache_lists(&encoded, OWCACHE_KIND_ADBLOCK).is_none());

        let mut bad = encoded.clone();
        bad[OWCACHE_HEADER_LEN] ^= 0xFF;
        assert!(decode_owcache_lists(&bad, OWCACHE_KIND_EXTERNAL).is_none());

        let empty = encode_owcache_lists(OWCACHE_KIND_ADBLOCK, &[], &[]);
        let (ed, ec) =
            decode_owcache_lists(&empty, OWCACHE_KIND_ADBLOCK).expect("valid empty owcache");
        assert!(ed.is_empty());
        assert!(ec.is_empty());

        let mut huge_count = empty.clone();
        huge_count[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        let sum = fnv1a_64(&huge_count[16..]);
        huge_count[8..16].copy_from_slice(&sum.to_le_bytes());
        let (hd, hc) =
            decode_owcache_lists(&huge_count, OWCACHE_KIND_ADBLOCK).expect("bounded capacity");
        assert!(hd.is_empty());
        assert!(hc.is_empty());
    }

    #[test]
    fn remote_and_local_source_security_validation() {
        assert!(is_safe_remote_url("https://raw.githubusercontent.com/user/repo/main/list.txt"));
        assert!(!is_safe_remote_url("http://127.0.0.1:8080/list.txt"));
        assert!(!is_safe_remote_url("http://169.254.169.254/latest/meta-data"));
        assert!(!is_safe_remote_url("http://192.168.1.1/list.txt"));
        assert!(!is_safe_remote_url("http://localhost/list.txt"));
        assert!(!is_safe_remote_url("file:///C:/Windows/win.ini"));
        assert!(is_unsafe_local_source_path(r"\\attacker.example\share\list.txt"));
        assert!(is_unsafe_local_source_path(r"\\.\CON"));
        assert!(is_unsafe_local_source_path(r"C:\lists\..\secret.txt"));
        assert!(!is_unsafe_local_source_path(r"C:\lists\my_domains.txt"));
    }
}
