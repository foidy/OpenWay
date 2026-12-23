use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use chrono::Local;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{AppConfig, HostsCustomEntry, HostsSource, HostsSourceEntry, HostsSourceSection, SiteListKind};
use crate::diagnostics::{inspect_hosts_file, HostsStatus};
use crate::ecosystem::{get_app_data_dir, is_english, is_reparse_point, loc};
#[cfg(windows)]
use crate::ecosystem::{flush_windows_dns_quiet, to_wide};
use crate::engine::matcher::is_protected_update_domain;
use crate::sources::{fetch_remote_text_bounded, is_safe_remote_url, looks_like_html_document};

pub const WINDOWS_HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";
pub const DEFAULT_WINDOWS_HOSTS_HEADER: &str =
    "# Windows default hosts\r\n127.0.0.1 localhost\r\n::1 localhost\r\n";
pub const OPENWAY_HOSTS_START: &str = "# >>> FOIDY OPENWAY HOSTS START >>>";
pub const OPENWAY_HOSTS_END: &str = "# <<< FOIDY OPENWAY HOSTS END <<<";

const HOSTS_MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
const HOSTS_MAX_ENTRIES_PER_SOURCE: usize = 4000;
const HOSTS_MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemHostsEntry {
    pub id: String,
    pub ip: String,
    pub domain: String,
    #[serde(default)]
    pub comment: String,
    pub enabled: bool,
    #[serde(default)]
    pub section: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsEditorState {
    pub hosts_managed_enabled: bool,
    pub sources: Vec<HostsSource>,
    pub custom_entries: Vec<HostsCustomEntry>,
    pub system_entries: Vec<SystemHostsEntry>,
    pub raw_preview: String,
    pub status: HostsStatus,
    pub bypass_domains: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsApplyPayload {
    pub hosts_managed_enabled: bool,
    pub sources: Vec<HostsSource>,
    pub custom_entries: Vec<HostsCustomEntry>,
    pub system_entries: Vec<SystemHostsEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsApplyResult {
    pub config: AppConfig,
    pub editor: HostsEditorState,
    pub active_entries: usize,
    pub applied_via: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsSourceFetchResult {
    pub source: HostsSource,
    pub entry_count: usize,
    pub filtered_sinkhole_count: usize,
}

pub fn decode_hosts_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(slice).into_owned()
}

pub fn normalize_hosts_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(loc("Укажите ссылку на файл hosts", "Enter a hosts file URL").to_string());
    }
    let parsed = reqwest::Url::parse(trimmed).map_err(|_| {
        loc(
            "Некорректный URL. Укажите ссылку вида https://github.com/... или https://raw.githubusercontent.com/...",
            "Invalid URL. Provide a link like https://github.com/... or https://raw.githubusercontent.com/...",
        )
        .to_string()
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(loc(
            "Поддерживаются только ссылки http:// и https://",
            "Only http:// and https:// URLs are supported",
        )
        .to_string());
    }

    let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let normalized = if host == "github.com" || host == "www.github.com" {
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        if segs.len() >= 5 && (segs[2] == "blob" || segs[2] == "raw") {
            let owner = segs[0];
            let repo = segs[1];
            let rest = segs[3..].join("/");
            format!("https://raw.githubusercontent.com/{owner}/{repo}/{rest}")
        } else {
            return Err(loc(
                "Укажите прямую ссылку на файл в репозитории GitHub (с /blob/ или raw.githubusercontent.com)",
                "Provide a direct link to a file on GitHub (with /blob/ or raw.githubusercontent.com)",
            )
            .to_string());
        }
    } else if host == "gist.github.com" {
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        if segs.len() >= 2 {
            let owner = segs[0];
            let gist_id = segs[1];
            if segs.contains(&"raw") {
                format!("https://gist.githubusercontent.com/{}", segs.join("/"))
            } else {
                format!("https://gist.githubusercontent.com/{owner}/{gist_id}/raw")
            }
        } else {
            trimmed.to_string()
        }
    } else {
        trimmed.to_string()
    };

    if !is_safe_remote_url(&normalized) {
        return Err(loc(
            "Недопустимый или локальный адрес источника",
            "Invalid or local source URL is not allowed",
        )
        .to_string());
    }

    Ok(normalized)
}

pub fn is_sinkhole_or_non_routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.octets()[0] == 0
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.to_ipv4_mapped().is_some_and(|v4| {
                    v4.is_unspecified()
                        || v4.is_loopback()
                        || v4.is_broadcast()
                        || v4.is_multicast()
                })
        }
    }
}

pub fn normalize_hosts_domain(raw: &str) -> Option<String> {
    let clean = raw
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 253 || !clean.contains('.') {
        return None;
    }
    if clean.starts_with('.') || clean.contains("..") {
        return None;
    }
    if matches!(
        clean.as_str(),
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-localnet"
            | "ip6-mcastprefix"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "ip6-allhosts"
    ) {
        return None;
    }
    for label in clean.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
    }
    if clean.parse::<IpAddr>().is_ok() {
        return None;
    }
    Some(clean)
}

fn sanitize_single_line_comment(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ").trim().to_string()
}

fn is_commented_hosts_line(comment_body: &str) -> Option<(IpAddr, Vec<String>, String)> {
    let trimmed = comment_body.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (data_part, inline_comment) = match trimmed.split_once('#') {
        Some((left, right)) => (left.trim(), sanitize_single_line_comment(right)),
        None => (trimmed, String::new()),
    };
    let mut parts = data_part.split_whitespace();
    let ip_tok = parts.next()?;
    let ip = ip_tok.parse::<IpAddr>().ok()?;
    let domains: Vec<String> = parts.filter_map(normalize_hosts_domain).collect();
    if domains.is_empty() {
        return None;
    }
    Some((ip, domains, inline_comment))
}

fn extract_section_heading(comment_line: &str) -> Option<String> {
    let body = comment_line.trim_start_matches('#').trim();
    if body.is_empty() {
        return None;
    }
    if is_commented_hosts_line(body).is_some() {
        return None;
    }
    let cleaned = body
        .trim_matches(|c: char| matches!(c, '#' | '=' | '-' | '*' | '~' | '|' | ':' | ' ' | '\t'))
        .trim();
    if cleaned.is_empty() || cleaned.chars().count() > 64 {
        return None;
    }
    let lower = cleaned.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("www.")
        || lower.starts_with("updated")
        || lower.starts_with("last update")
        || lower.starts_with("last modified")
        || lower.starts_with("последнее обновление")
        || lower.starts_with("обновлено")
        || lower.starts_with("generated")
        || lower.starts_with("license")
        || lower.starts_with("copyright")
        || lower.starts_with("source")
        || lower.starts_with("author")
        || lower.starts_with("total ")
        || lower.starts_with("version")
        || lower.starts_with("windows default")
        || lower.starts_with("foidy openway")
        || lower.starts_with(">>>")
        || lower.starts_with("<<<")
    {
        return None;
    }
    if !cleaned.chars().any(|c| c.is_alphanumeric()) {
        return None;
    }
    Some(sanitize_single_line_comment(cleaned))
}

fn make_section_id(name: &str, idx: usize) -> String {
    let slug: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let compact = slug.trim_matches('-');
    if compact.is_empty() {
        format!("sec-{idx}")
    } else {
        format!("sec-{idx}-{compact}")
    }
}

pub fn parse_remote_hosts_text(raw: &str) -> Result<(Vec<HostsSourceSection>, usize, usize), String> {
    if looks_like_html_document(raw) {
        return Err(loc(
            "По ссылке вернулась HTML-страница, а не текстовый файл hosts",
            "The URL returned an HTML page instead of a plain hosts file",
        )
        .to_string());
    }

    let default_section_name = loc("Общие", "General").to_string();
    let mut current_section = default_section_name.clone();
    let mut section_order: Vec<String> = Vec::new();
    let mut section_map: HashMap<String, Vec<HostsSourceEntry>> = HashMap::new();
    let mut seen_domains: HashSet<String> = HashSet::new();
    let mut total_entries = 0usize;
    let mut filtered_sinkhole = 0usize;

    for raw_line in raw.lines() {
        if total_entries >= HOSTS_MAX_ENTRIES_PER_SOURCE {
            break;
        }
        let trimmed = raw_line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if let Some(heading) = extract_section_heading(trimmed) {
                current_section = heading;
            }
            continue;
        }

        let (data_part, inline_comment) = match trimmed.split_once('#') {
            Some((left, right)) => {
                let c = sanitize_single_line_comment(right);
                (left.trim(), if c.is_empty() { None } else { Some(c) })
            }
            None => (trimmed, None),
        };
        if data_part.is_empty() {
            continue;
        }

        let mut parts = data_part.split_whitespace();
        let Some(ip_tok) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_tok.parse::<IpAddr>() else {
            continue;
        };

        let host_tokens: Vec<&str> = parts.collect();
        if host_tokens.is_empty() {
            continue;
        }

        if is_sinkhole_or_non_routable_ip(ip) {
            filtered_sinkhole += host_tokens
                .iter()
                .filter(|h| !h.eq_ignore_ascii_case("localhost"))
                .count();
            continue;
        }

        let ip_str = ip.to_string();
        for tok in host_tokens {
            if total_entries >= HOSTS_MAX_ENTRIES_PER_SOURCE {
                break;
            }
            let Some(domain) = normalize_hosts_domain(tok) else {
                continue;
            };
            if is_protected_update_domain(&domain) {
                continue;
            }
            if !seen_domains.insert(domain.clone()) {
                continue;
            }

            if !section_map.contains_key(&current_section) {
                section_order.push(current_section.clone());
                section_map.insert(current_section.clone(), Vec::new());
            }
            if let Some(list) = section_map.get_mut(&current_section) {
                list.push(HostsSourceEntry {
                    ip: ip_str.clone(),
                    domain,
                    comment: inline_comment.clone(),
                    enabled: true,
                });
                total_entries += 1;
            }
        }
    }

    if total_entries == 0 {
        if filtered_sinkhole > 0 {
            return Err(loc(
                "Все записи в этом списке используют 0.0.0.0 / 127.0.0.1 и были пропущены. Для блокировки рекламы используйте вкладку «Антиреклама».",
                "All entries in this list use 0.0.0.0 / 127.0.0.1 and were skipped. Use the AdBlock tab for ad blocking.",
            )
            .to_string());
        }
        return Err(loc(
            "В файле не найдено корректных записей формата «IP домен»",
            "No valid \"IP domain\" entries were found in the file",
        )
        .to_string());
    }

    let sections = section_order
        .into_iter()
        .enumerate()
        .filter_map(|(idx, name)| {
            let entries = section_map.remove(&name)?;
            if entries.is_empty() {
                return None;
            }
            Some(HostsSourceSection {
                id: make_section_id(&name, idx),
                name,
                enabled: true,
                entries,
            })
        })
        .collect();

    Ok((sections, total_entries, filtered_sinkhole))
}

fn infer_source_name_from_url(url: &str) -> String {
    if let Ok(parsed) = reqwest::Url::parse(url) {
        let segs: Vec<&str> = parsed
            .path_segments()
            .map(|s| s.filter(|p| !p.is_empty()).collect())
            .unwrap_or_default();
        if parsed.host_str() == Some("raw.githubusercontent.com") && segs.len() >= 2 {
            let file = segs.last().copied().unwrap_or("hosts");
            return format!("{}/{} ({file})", segs[0], segs[1]);
        }
        if let Some(last) = segs.last().copied() {
            if !last.is_empty() && last != "raw" {
                return last.to_string();
            }
        }
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    loc("Внешний hosts", "External hosts").to_string()
}

pub async fn fetch_hosts_source(
    name: Option<&str>,
    raw_url: &str,
    existing: Option<&HostsSource>,
) -> Result<HostsSourceFetchResult, String> {
    let normalized_url = normalize_hosts_url(raw_url)?;
    let raw_text = fetch_remote_text_bounded(
        &normalized_url,
        HOSTS_MAX_SOURCE_BYTES,
        20,
        loc(
            "Размер файла hosts превышает лимит 4 МБ",
            "Hosts file size exceeds 4 MB limit",
        )
        .to_string(),
    )
    .await?;

    let (mut sections, entry_count, filtered_sinkhole_count) = parse_remote_hosts_text(&raw_text)?;

    if let Some(prev) = existing {
        let prev_section_enabled: HashMap<String, bool> = prev
            .sections
            .iter()
            .map(|s| (s.name.trim().to_ascii_lowercase(), s.enabled))
            .collect();
        let prev_domain_enabled: HashMap<String, bool> = prev
            .sections
            .iter()
            .flat_map(|s| s.entries.iter())
            .map(|e| (e.domain.to_ascii_lowercase(), e.enabled))
            .collect();

        for sec in &mut sections {
            if let Some(&was_enabled) = prev_section_enabled.get(&sec.name.trim().to_ascii_lowercase()) {
                sec.enabled = was_enabled;
            }
            for entry in &mut sec.entries {
                if let Some(&was_enabled) = prev_domain_enabled.get(&entry.domain.to_ascii_lowercase()) {
                    entry.enabled = was_enabled;
                }
            }
        }
    }

    let resolved_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| existing.map(|e| e.name.clone()))
        .unwrap_or_else(|| infer_source_name_from_url(&normalized_url));

    let source = HostsSource {
        id: existing
            .map(|e| e.id.clone())
            .unwrap_or_else(|| format!("hosts-src-{}", Uuid::new_v4().simple())),
        name: resolved_name,
        url: normalized_url,
        enabled: existing.map(|e| e.enabled).unwrap_or(true),
        last_updated: Some(Local::now().format("%d.%m.%Y %H:%M").to_string()),
        entry_count,
        filtered_sinkhole_count,
        last_error: None,
        sections,
    };

    Ok(HostsSourceFetchResult {
        source,
        entry_count,
        filtered_sinkhole_count,
    })
}

pub fn parse_system_hosts_entries(content: &str) -> Vec<SystemHostsEntry> {
    let mut out = Vec::new();
    let mut in_openway_block = false;
    let mut current_section = String::new();
    let mut idx = 0usize;

    for raw_line in content.lines() {
        let trimmed = raw_line.trim_start_matches('\u{feff}').trim();
        if trimmed == OPENWAY_HOSTS_START {
            in_openway_block = true;
            continue;
        }
        if trimmed == OPENWAY_HOSTS_END {
            in_openway_block = false;
            continue;
        }
        if in_openway_block || trimmed.is_empty() {
            continue;
        }

        if trimmed.starts_with('#') {
            let body = trimmed.trim_start_matches('#').trim();
            if let Some((ip, domains, comment)) = is_commented_hosts_line(body) {
                let ip_str = ip.to_string();
                for dom in domains {
                    idx += 1;
                    out.push(SystemHostsEntry {
                        id: format!("sys-{idx}"),
                        ip: ip_str.clone(),
                        domain: dom,
                        comment: comment.clone(),
                        enabled: false,
                        section: current_section.clone(),
                    });
                }
            } else if let Some(heading) = extract_section_heading(trimmed) {
                current_section = heading;
            }
            continue;
        }

        let (data_part, inline_comment) = match trimmed.split_once('#') {
            Some((left, right)) => (left.trim(), sanitize_single_line_comment(right)),
            None => (trimmed, String::new()),
        };
        let mut parts = data_part.split_whitespace();
        let Some(ip_tok) = parts.next() else {
            continue;
        };
        let Ok(ip) = ip_tok.parse::<IpAddr>() else {
            continue;
        };
        let hosts: Vec<String> = parts
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if hosts.is_empty() {
            continue;
        }
        let is_std_localhost = (ip_tok == "127.0.0.1" || ip_tok == "::1")
            && hosts.iter().all(|h| h == "localhost");
        if is_std_localhost {
            continue;
        }

        let ip_str = ip.to_string();
        for host in hosts {
            if host == "localhost" {
                continue;
            }
            idx += 1;
            out.push(SystemHostsEntry {
                id: format!("sys-{idx}"),
                ip: ip_str.clone(),
                domain: host,
                comment: inline_comment.clone(),
                enabled: true,
                section: current_section.clone(),
            });
        }
    }

    out
}

pub fn read_system_hosts_entries() -> Vec<SystemHostsEntry> {
    match std::fs::read(WINDOWS_HOSTS_PATH) {
        Ok(bytes) => parse_system_hosts_entries(&decode_hosts_bytes(&bytes)),
        Err(_) => Vec::new(),
    }
}

pub fn validate_and_sanitize_custom_entry(
    ip: &str,
    domain: &str,
    comment: &str,
) -> Result<(String, String, String), String> {
    let parsed_ip: IpAddr = ip.trim().parse().map_err(|_| {
        loc(
            "Укажите корректный IPv4 или IPv6 адрес (например, 1.2.3.4)",
            "Enter a valid IPv4 or IPv6 address (e.g. 1.2.3.4)",
        )
        .to_string()
    })?;
    let norm_domain = normalize_hosts_domain(domain).ok_or_else(|| {
        loc(
            "Укажите корректный домен (например, example.com)",
            "Enter a valid domain (e.g. example.com)",
        )
        .to_string()
    })?;
    if is_protected_update_domain(&norm_domain) {
        return Err(loc(
            "Домены обновлений Foidy OpenWay защищены и не могут переопределяться в hosts",
            "Foidy OpenWay update domains are protected and cannot be overridden in hosts",
        )
        .to_string());
    }
    Ok((
        parsed_ip.to_string(),
        norm_domain,
        sanitize_single_line_comment(comment),
    ))
}

pub fn build_hosts_file_content(
    hosts_managed_enabled: bool,
    sources: &[HostsSource],
    custom_entries: &[HostsCustomEntry],
    system_entries: &[SystemHostsEntry],
) -> (String, usize) {
    let mut out = String::from(DEFAULT_WINDOWS_HOSTS_HEADER);
    let mut active_managed_count = 0usize;

    let valid_system: Vec<&SystemHostsEntry> = system_entries
        .iter()
        .filter(|e| e.ip.trim().parse::<IpAddr>().is_ok() && !e.domain.trim().is_empty())
        .collect();

    if !valid_system.is_empty() {
        out.push_str("\r\n");
        let mut last_sec = String::new();
        for entry in valid_system {
            let ip = entry.ip.trim();
            let dom = entry.domain.trim().to_ascii_lowercase();
            if dom == "localhost" && (ip == "127.0.0.1" || ip == "::1") {
                continue;
            }
            if !entry.section.trim().is_empty() && entry.section.trim() != last_sec {
                last_sec = sanitize_single_line_comment(&entry.section);
                out.push_str(&format!("# {last_sec}\r\n"));
            }
            let comment = sanitize_single_line_comment(&entry.comment);
            let prefix = if entry.enabled { "" } else { "# " };
            if comment.is_empty() {
                out.push_str(&format!("{prefix}{ip} {dom}\r\n"));
            } else {
                out.push_str(&format!("{prefix}{ip} {dom} # {comment}\r\n"));
            }
        }
    }

    if hosts_managed_enabled {
        let mut seen_domains: HashSet<String> = HashSet::new();
        let mut managed_body = String::new();

        let mut custom_lines = Vec::new();
        for entry in custom_entries {
            if !entry.enabled {
                continue;
            }
            let Ok((ip, dom, comment)) =
                validate_and_sanitize_custom_entry(&entry.ip, &entry.domain, &entry.comment)
            else {
                continue;
            };
            if !seen_domains.insert(dom.clone()) {
                continue;
            }
            active_managed_count += 1;
            if comment.is_empty() {
                custom_lines.push(format!("{ip} {dom}"));
            } else {
                custom_lines.push(format!("{ip} {dom} # {comment}"));
            }
        }

        if !custom_lines.is_empty() {
            managed_body.push_str("# Custom\r\n");
            for line in custom_lines {
                managed_body.push_str(&line);
                managed_body.push_str("\r\n");
            }
        }

        for src in sources {
            if !src.enabled {
                continue;
            }
            let mut src_block = String::new();
            for sec in &src.sections {
                if !sec.enabled {
                    continue;
                }
                let mut sec_lines = Vec::new();
                for entry in &sec.entries {
                    if !entry.enabled {
                        continue;
                    }
                    let Ok(parsed_ip) = entry.ip.trim().parse::<IpAddr>() else {
                        continue;
                    };
                    if is_sinkhole_or_non_routable_ip(parsed_ip) {
                        continue;
                    }
                    let Some(dom) = normalize_hosts_domain(&entry.domain) else {
                        continue;
                    };
                    if is_protected_update_domain(&dom) || !seen_domains.insert(dom.clone()) {
                        continue;
                    }
                    active_managed_count += 1;
                    let c = entry
                        .comment
                        .as_deref()
                        .map(sanitize_single_line_comment)
                        .unwrap_or_default();
                    if c.is_empty() {
                        sec_lines.push(format!("{parsed_ip} {dom}"));
                    } else {
                        sec_lines.push(format!("{parsed_ip} {dom} # {c}"));
                    }
                }
                if !sec_lines.is_empty() {
                    let sec_title = sanitize_single_line_comment(&sec.name);
                    if !sec_title.is_empty() {
                        src_block.push_str(&format!("# {sec_title}\r\n"));
                    }
                    for line in sec_lines {
                        src_block.push_str(&line);
                        src_block.push_str("\r\n");
                    }
                }
            }
            if !src_block.is_empty() {
                if !managed_body.is_empty() {
                    managed_body.push_str("\r\n");
                }
                let src_name = sanitize_single_line_comment(&src.name);
                managed_body.push_str(&format!("# [Source] {src_name}\r\n"));
                managed_body.push_str(&src_block);
            }
        }

        if !managed_body.is_empty() {
            out.push_str("\r\n");
            out.push_str(OPENWAY_HOSTS_START);
            out.push_str("\r\n");
            out.push_str(&managed_body);
            out.push_str(OPENWAY_HOSTS_END);
            out.push_str("\r\n");
        }
    }

    (out, active_managed_count)
}

pub fn collect_active_managed_hosts_domains(cfg: &AppConfig) -> Vec<String> {
    if !cfg.hosts_managed_enabled {
        return Vec::new();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for entry in &cfg.hosts_custom_entries {
        if !entry.enabled {
            continue;
        }
        let Ok(ip) = entry.ip.trim().parse::<IpAddr>() else {
            continue;
        };
        if is_sinkhole_or_non_routable_ip(ip) {
            continue;
        }
        if let Some(dom) = normalize_hosts_domain(&entry.domain) {
            if seen.insert(dom.clone()) {
                out.push(dom);
            }
        }
    }

    for src in &cfg.hosts_sources {
        if !src.enabled {
            continue;
        }
        for sec in &src.sections {
            if !sec.enabled {
                continue;
            }
            for entry in &sec.entries {
                if !entry.enabled {
                    continue;
                }
                let Ok(ip) = entry.ip.trim().parse::<IpAddr>() else {
                    continue;
                };
                if is_sinkhole_or_non_routable_ip(ip) {
                    continue;
                }
                if let Some(dom) = normalize_hosts_domain(&entry.domain) {
                    if seen.insert(dom.clone()) {
                        out.push(dom);
                    }
                }
            }
        }
    }

    out
}

pub fn collect_enabled_bypass_domains(cfg: &AppConfig) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for g in &cfg.site_groups {
        if !g.enabled || g.list_kind != SiteListKind::Include {
            continue;
        }
        for d in &g.domains {
            let norm = d.trim().to_ascii_lowercase();
            if !norm.is_empty() && seen.insert(norm.clone()) {
                out.push(norm);
            }
        }
        for sub in &g.subgroups {
            if !sub.enabled {
                continue;
            }
            for d in &sub.domains {
                let norm = d.trim().to_ascii_lowercase();
                if !norm.is_empty() && seen.insert(norm.clone()) {
                    out.push(norm);
                }
            }
        }
    }
    for site in &cfg.user_sites {
        if site.list_kind != SiteListKind::Include || !cfg.is_user_site_effectively_enabled(site) {
            continue;
        }
        let norm = site.domain.trim().to_ascii_lowercase();
        if !norm.is_empty() && seen.insert(norm.clone()) {
            out.push(norm);
        }
        for rel in &site.related_domains {
            let r = rel.trim().to_ascii_lowercase();
            if !r.is_empty() && seen.insert(r.clone()) {
                out.push(r);
            }
        }
    }
    out
}

pub fn build_hosts_editor_state(cfg: &AppConfig) -> HostsEditorState {
    let system_entries = read_system_hosts_entries();
    let (raw_preview, _) = build_hosts_file_content(
        cfg.hosts_managed_enabled,
        &cfg.hosts_sources,
        &cfg.hosts_custom_entries,
        &system_entries,
    );
    let status = inspect_hosts_file();
    let bypass_domains = collect_enabled_bypass_domains(cfg);

    HostsEditorState {
        hosts_managed_enabled: cfg.hosts_managed_enabled,
        sources: cfg.hosts_sources.clone(),
        custom_entries: cfg.hosts_custom_entries.clone(),
        system_entries,
        raw_preview,
        status,
        bypass_domains,
    }
}

#[cfg(windows)]
pub fn write_hosts_content_direct(content: &str) -> Result<HostsStatus, String> {
    if content.len() > HOSTS_MAX_FILE_BYTES {
        return Err(loc(
            "Итоговый файл hosts превышает допустимый размер 2 МБ",
            "Resulting hosts file exceeds the 2 MB safety limit",
        )
        .to_string());
    }

    let hosts_path = PathBuf::from(WINDOWS_HOSTS_PATH);
    if let Ok(meta) = std::fs::metadata(&hosts_path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&hosts_path, perms);
        }
    }

    std::fs::write(&hosts_path, content.as_bytes()).map_err(|e| {
        if is_english() {
            format!("Failed to write system hosts file (Administrator rights or OpenWay service required): {e}")
        } else {
            format!(
                "Не удалось записать системный файл hosts (требуются права Администратора или запущенная служба OpenWay): {e}"
            )
        }
    })?;

    let _ = flush_windows_dns_quiet();
    crate::benchmark::clear_youtube_ggc_cache();
    Ok(inspect_hosts_file())
}

#[cfg(not(windows))]
pub fn write_hosts_content_direct(_content: &str) -> Result<HostsStatus, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn apply_hosts_via_uac_helper(content: &str) -> Result<HostsStatus, String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    if content.len() > HOSTS_MAX_FILE_BYTES {
        return Err(loc(
            "Итоговый файл hosts превышает допустимый размер 2 МБ",
            "Resulting hosts file exceeds the 2 MB safety limit",
        )
        .to_string());
    }

    let app_dir = get_app_data_dir();
    std::fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;
    let tmp_path = app_dir.join(format!("hosts_apply_{}.tmp", Uuid::new_v4().simple()));
    std::fs::write(&tmp_path, content.as_bytes()).map_err(|e| e.to_string())?;

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let verb_w = to_wide("runas");
    let file_w = to_wide(&exe.to_string_lossy());
    let params = format!("--apply-hosts \"{}\"", tmp_path.to_string_lossy());
    let params_w = to_wide(&params);

    let mut sei = SHELLEXECUTEINFOW {
        cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS,
        lpVerb: PCWSTR(verb_w.as_ptr()),
        lpFile: PCWSTR(file_w.as_ptr()),
        lpParameters: PCWSTR(params_w.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };

    let launched = unsafe { ShellExecuteExW(&mut sei) };
    if launched.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        let err = unsafe { GetLastError() };
        if err == ERROR_CANCELLED {
            return Err(loc(
                "Запрос прав Администратора был отменён",
                "Administrator permission request was cancelled",
            )
            .to_string());
        }
        return Err(if is_english() {
            format!("Failed to request Administrator rights (code {})", err.0)
        } else {
            format!("Не удалось запросить права Администратора (код {})", err.0)
        });
    }

    let mut exit_code: u32 = 1;
    if !sei.hProcess.is_invalid() {
        unsafe {
            let _ = WaitForSingleObject(sei.hProcess, 20_000);
            let _ = GetExitCodeProcess(sei.hProcess, &mut exit_code);
            let _ = CloseHandle(sei.hProcess);
        }
    }

    let _ = std::fs::remove_file(&tmp_path);

    if exit_code == 0 {
        crate::benchmark::clear_youtube_ggc_cache();
        Ok(inspect_hosts_file())
    } else {
        Err(loc(
            "Не удалось применить изменения в системный файл hosts",
            "Failed to apply changes to the system hosts file",
        )
        .to_string())
    }
}

#[cfg(not(windows))]
pub fn apply_hosts_via_uac_helper(_content: &str) -> Result<HostsStatus, String> {
    Err("Windows only".to_string())
}

pub fn apply_hosts_from_staged_file(staged_path: &Path) -> Result<(), String> {
    if is_reparse_point(staged_path)
        || staged_path.parent().is_some_and(is_reparse_point)
    {
        return Err("Refusing symlink for staged hosts file".to_string());
    }
    let file_name = staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !file_name.starts_with("hosts_apply_") || !file_name.ends_with(".tmp") {
        return Err("Invalid staged hosts filename".to_string());
    }
    let parent_leaf = staged_path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !parent_leaf.eq_ignore_ascii_case("FoidyOpenWay") {
        return Err("Invalid staged hosts directory".to_string());
    }
    let meta = std::fs::symlink_metadata(staged_path).map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() || meta.len() > HOSTS_MAX_FILE_BYTES as u64 {
        return Err("Invalid staged hosts file".to_string());
    }
    let bytes = std::fs::read(staged_path).map_err(|e| e.to_string())?;
    let text = String::from_utf8(bytes).map_err(|_| "Staged hosts file is not UTF-8".to_string())?;
    let _ = write_hosts_content_direct(&text)?;
    let _ = std::fs::remove_file(staged_path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_github_blob_and_raw_urls() {
        assert_eq!(
            normalize_hosts_url("https://github.com/user/repo/blob/main/hosts").unwrap(),
            "https://raw.githubusercontent.com/user/repo/main/hosts"
        );
        assert_eq!(
            normalize_hosts_url("https://github.com/user/repo/raw/main/dir/hosts.txt").unwrap(),
            "https://raw.githubusercontent.com/user/repo/main/dir/hosts.txt"
        );
        assert_eq!(
            normalize_hosts_url("https://raw.githubusercontent.com/user/repo/main/hosts").unwrap(),
            "https://raw.githubusercontent.com/user/repo/main/hosts"
        );
        assert!(normalize_hosts_url("https://github.com/user/repo").is_err());
        assert!(normalize_hosts_url("http://127.0.0.1/hosts").is_err());
    }

    #[test]
    fn parses_sections_and_skips_sinkhole_entries() {
        let sample = "\
# Updated: 2026-01-01
# Последнее обновление: 14 ноября 2026
# Service A
1.2.3.4 app.example.com api.example.com # main
0.0.0.0 ads.example.com
127.0.0.1 tracker.example.com

# === Service B ===
# https://example.org
5.6.7.8 portal.example.org
::1 blocked.local.test
";
        let (sections, count, filtered) = parse_remote_hosts_text(sample).unwrap();
        assert_eq!(count, 3);
        assert_eq!(filtered, 3);
        assert_eq!(sections.len(), 2);
        assert_eq!(sections[0].name, "Service A");
        assert_eq!(sections[0].entries.len(), 2);
        assert_eq!(sections[0].entries[0].domain, "app.example.com");
        assert_eq!(sections[0].entries[0].comment.as_deref(), Some("main"));
        assert_eq!(sections[1].name, "Service B");
        assert_eq!(sections[1].entries.len(), 1);
        assert_eq!(sections[1].entries[0].domain, "portal.example.org");
    }

    #[test]
    fn rejects_all_sinkhole_adblock_list() {
        let sample = "0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.org\n";
        assert!(parse_remote_hosts_text(sample).is_err());
    }

    #[test]
    fn builds_default_header_and_openway_markers_cleanly() {
        let sources = vec![HostsSource {
            id: "s1".into(),
            name: "Community".into(),
            url: "https://raw.githubusercontent.com/a/b/main/hosts".into(),
            enabled: true,
            last_updated: None,
            entry_count: 2,
            filtered_sinkhole_count: 0,
            last_error: None,
            sections: vec![HostsSourceSection {
                id: "sec-0".into(),
                name: "Service A".into(),
                enabled: true,
                entries: vec![
                    HostsSourceEntry {
                        ip: "1.2.3.4".into(),
                        domain: "app.example.com".into(),
                        comment: None,
                        enabled: true,
                    },
                    HostsSourceEntry {
                        ip: "1.2.3.4".into(),
                        domain: "disabled.example.com".into(),
                        comment: None,
                        enabled: false,
                    },
                ],
            }],
        }];
        let custom = vec![HostsCustomEntry {
            id: "c1".into(),
            ip: "9.9.9.9".into(),
            domain: "app.example.com".into(),
            comment: "override".into(),
            enabled: true,
        }];
        let (text, active) = build_hosts_file_content(true, &sources, &custom, &[]);
        assert!(text.starts_with(DEFAULT_WINDOWS_HOSTS_HEADER));
        assert!(text.contains(OPENWAY_HOSTS_START));
        assert!(text.contains(OPENWAY_HOSTS_END));
        assert!(text.contains("9.9.9.9 app.example.com # override"));
        assert!(!text.contains("1.2.3.4 app.example.com"));
        assert!(!text.contains("disabled.example.com"));
        assert_eq!(active, 1);

        let parsed_sys = parse_system_hosts_entries(&text);
        assert!(parsed_sys.is_empty());
    }

    #[test]
    fn parses_existing_active_and_commented_system_entries() {
        let raw = "\
# Windows default hosts
127.0.0.1 localhost
::1 localhost

# Local dev
127.0.0.1 dev.local.test # app
# 10.0.0.5 staging.example.org

# >>> FOIDY OPENWAY HOSTS START >>>
# Service A
1.2.3.4 app.example.com
# <<< FOIDY OPENWAY HOSTS END <<<
";
        let entries = parse_system_hosts_entries(raw);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].domain, "dev.local.test");
        assert!(entries[0].enabled);
        assert_eq!(entries[0].section, "Local dev");
        assert_eq!(entries[1].domain, "staging.example.org");
        assert!(!entries[1].enabled);
    }
}
