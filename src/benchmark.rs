use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::net::TcpStream;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const FALLBACK_YOUTUBE_GGC_URL: &str = "https://redirector.googlevideo.com/generate_204";
const ROTATION_FAKE_SNIS: &[&str] = &[
    "yastatic.net",
    "st.max.ru",
    "st.ozone.ru",
    "static.rutube.ru",
    "avatars.mds.yandex.net",
];
static YOUTUBE_GGC_CACHE: OnceLock<Mutex<Option<(Instant, String)>>> = OnceLock::new();

pub fn clear_youtube_ggc_cache() {
    if let Some(cache) = YOUTUBE_GGC_CACHE.get() {
        if let Ok(mut guard) = cache.lock() {
            *guard = None;
        }
    }
}

fn extract_ggc_host_from_html(html: &str) -> Option<String> {
    let mut search = html;
    while let Some(pos) = search.find(".googlevideo.com") {
        let prefix = &search[..pos];
        let host_start = prefix
            .char_indices()
            .rev()
            .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
            .map(|(i, c)| i + c.len_utf8())
            .unwrap_or(0);
        let candidate = format!("{}.googlevideo.com", &prefix[host_start..]);
        if candidate.starts_with("rr")
            && candidate.contains("---sn-")
            && candidate.len() <= 80
            && candidate
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
        {
            return Some(candidate.to_ascii_lowercase());
        }
        search = &search[pos + 16..];
    }
    None
}

fn get_cached_youtube_ggc_url() -> Option<String> {
    let cache = YOUTUBE_GGC_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, url)) = guard.as_ref() {
            if ts.elapsed() < Duration::from_secs(600) {
                return Some(url.clone());
            }
        }
    }
    None
}

fn build_ggc_discovery_client(force_ipv4: bool) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_millis(5000))
        .connect_timeout(Duration::from_millis(3000))
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
    if force_ipv4 {
        builder = builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    builder.build()
}

async fn discover_youtube_ggc_url_detailed(force_ipv4: bool) -> (String, bool) {
    if let Some(url) = get_cached_youtube_ggc_url() {
        return (url, true);
    }

    let Ok(client) = build_ggc_discovery_client(force_ipv4) else {
        return (FALLBACK_YOUTUBE_GGC_URL.to_string(), false);
    };

    let overall_deadline = Instant::now() + Duration::from_millis(5000);
    let fetched = tokio::time::timeout(
        Duration::from_millis(3500),
        client
            .get("https://www.youtube.com/watch?v=jNQXAC9IVRw")
            .header("Cookie", "SOCS=CAESEwgDEgk0ODE3Nzk3MjQaAmVuIAEaBgiA_LyaBg")
            .send(),
    )
    .await;

    if let Ok(Ok(mut resp)) = fetched {
        let mut body = String::with_capacity(64 * 1024);
        while body.len() < 1_500_000 {
            let remaining = overall_deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, resp.chunk()).await {
                Ok(Ok(Some(chunk))) => {
                    let prev_len = body.len();
                    body.push_str(&String::from_utf8_lossy(&chunk));
                    let mut scan_from = prev_len.saturating_sub(128);
                    while scan_from > 0 && !body.is_char_boundary(scan_from) {
                        scan_from -= 1;
                    }
                    if let Some(host) = extract_ggc_host_from_html(&body[scan_from..]) {
                        let url = format!("https://{host}/generate_204");
                        let cache = YOUTUBE_GGC_CACHE.get_or_init(|| Mutex::new(None));
                        if let Ok(mut guard) = cache.lock() {
                            *guard = Some((Instant::now(), url.clone()));
                        }
                        return (url, true);
                    }
                }
                _ => break,
            }
        }
    }

    (FALLBACK_YOUTUBE_GGC_URL.to_string(), false)
}

async fn discover_youtube_ggc_url(force_ipv4: bool) -> String {
    discover_youtube_ggc_url_detailed(force_ipv4).await.0
}

async fn try_warm_youtube_ggc_cache(
    engine: &Arc<EngineBridge>,
    bench_cfg: &AppConfig,
    base_strategies: &[StrategyProfile],
) {
    let _ = discover_youtube_ggc_url(true).await;
    if get_cached_youtube_ggc_url().is_some() {
        return;
    }
    if let Some(tcp_strat) = base_strategies
        .iter()
        .find(|s| s.id == "ow-fakedsplit-tcp")
        .filter(|s| base_strategies.first().map(|f| f.id.as_str()) != Some(s.id.as_str()))
    {
        if engine.hot_swap_strategy(bench_cfg, tcp_strat.clone()).is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = discover_youtube_ggc_url(true).await;
        }
    }
}

use crate::config::{
    default_probe_targets, parse_site_input, AppConfig, FoolingMode, ProbeTarget,
    ServiceRouteOverride, ServiceStrategyCheck, SiteListKind, StrategyProfile, TcpDesyncMethod,
    UserSiteEntry,
};
use crate::ecosystem::{flush_windows_dns_quiet, is_english, loc};
use crate::service::EngineBridge;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceProbeResult {
    pub id: String,
    pub name: String,
    pub url: String,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub latency_ms: Option<u64>,
    #[serde(default)]
    pub tcp_rtt_ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrategyBenchmarkItem {
    pub strategy_id: String,
    pub strategy_name: String,
    pub score: u8,
    pub reachable_count: usize,
    pub total_count: usize,
    pub avg_latency_ms: Option<u64>,
    pub index: usize,
    pub total_strategies: usize,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchmarkSummary {
    pub results: Vec<StrategyBenchmarkItem>,
    pub best_strategy_id: Option<String>,
    pub best_strategy_name: Option<String>,
    pub best_score: u8,
    pub synthesized_profile: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleStrategyTestResult {
    pub strategy_id: String,
    pub strategy_name: String,
    pub score: u8,
    pub reachable_count: usize,
    pub total_count: usize,
    pub avg_latency_ms: Option<u64>,
    pub probes: Vec<ServiceProbeResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceTuneProgress {
    pub service_key: String,
    pub strategy_id: String,
    pub strategy_name: String,
    pub index: usize,
    pub total: usize,
    pub phase: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceTuneResult {
    pub applied: bool,
    pub cancelled: bool,
    pub service_key: String,
    pub active_strategy_id: String,
    pub override_strategy_id: Option<String>,
    pub override_strategy_name: Option<String>,
    pub latency_ms: Option<u64>,
    pub used_real_ggc: bool,
    pub tested_count: usize,
    pub probe_result: Option<ServiceProbeResult>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tested_results: BTreeMap<String, ServiceStrategyCheck>,
}

static STRATEGY_TEST_BUSY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

static SERVICE_TUNE_CANCEL: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn cancel_service_tune() {
    SERVICE_TUNE_CANCEL.store(true, std::sync::atomic::Ordering::SeqCst);
}

pub fn service_key_to_probe_id(service_key: &str) -> Option<&'static str> {
    match service_key {
        "youtube" => Some("probe-youtube"),
        "discord" => Some("probe-discord"),
        "cloudflare" => Some("probe-cloudflare"),
        "spotify" => Some("probe-spotify"),
        _ => None,
    }
}

pub fn probe_id_to_service_key(probe_id: &str) -> Option<&'static str> {
    match probe_id {
        "probe-youtube" => Some("youtube"),
        "probe-discord" => Some("discord"),
        "probe-cloudflare" => Some("cloudflare"),
        "probe-spotify" => Some("spotify"),
        _ => None,
    }
}

pub fn extract_service_results_from_probes(
    probes: &[ServiceProbeResult],
) -> BTreeMap<String, ServiceStrategyCheck> {
    let mut out = BTreeMap::new();
    for p in probes {
        if let Some(key) = probe_id_to_service_key(&p.id) {
            out.insert(
                key.to_string(),
                ServiceStrategyCheck {
                    reachable: p.reachable,
                    latency_ms: if p.reachable {
                        p.tcp_rtt_ms.or(p.latency_ms)
                    } else {
                        None
                    },
                },
            );
        }
    }
    out
}

pub fn is_strategy_test_busy() -> bool {
    STRATEGY_TEST_BUSY.load(std::sync::atomic::Ordering::SeqCst)
}

struct StrategyTestBusyGuard;

impl StrategyTestBusyGuard {
    fn acquire() -> Option<Self> {
        if STRATEGY_TEST_BUSY
            .compare_exchange(
                false,
                true,
                std::sync::atomic::Ordering::SeqCst,
                std::sync::atomic::Ordering::SeqCst,
            )
            .is_ok()
        {
            Some(Self)
        } else {
            None
        }
    }
}

impl Drop for StrategyTestBusyGuard {
    fn drop(&mut self) {
        STRATEGY_TEST_BUSY.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

async fn measure_tcp_rtt(url: &str, force_ipv4: bool) -> Option<u64> {
    let host = extract_url_host(url)?;
    let port = if url.starts_with("http://") { 80u16 } else { 443u16 };
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_millis(800),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .ok()?
    .ok()?
    .collect();

    if force_ipv4 {
        let target_addr: SocketAddr = addrs.into_iter().find(|a| a.is_ipv4())?;
        let started = Instant::now();
        return match tokio::time::timeout(
            Duration::from_millis(1500),
            TcpStream::connect(target_addr),
        )
        .await
        {
            Ok(Ok(_stream)) => Some((started.elapsed().as_millis() as u64).max(1)),
            _ => None,
        };
    }

    // Dual-stack (e.g. Cloudflare WARP): follow OS address order (IPv6 first when tunnel has IPv6)
    // and fall back to the other address family if the preferred family fails or times out.
    let mut candidates: Vec<SocketAddr> = Vec::with_capacity(2);
    if let Some(&first) = addrs.first() {
        candidates.push(first);
        if let Some(&alt) = addrs.iter().find(|a| a.is_ipv4() != first.is_ipv4()) {
            candidates.push(alt);
        }
    }
    for target_addr in candidates {
        let started = Instant::now();
        if let Ok(Ok(_stream)) =
            tokio::time::timeout(Duration::from_millis(1800), TcpStream::connect(target_addr)).await
        {
            return Some((started.elapsed().as_millis() as u64).max(1));
        }
    }
    None
}

fn extract_url_host(url: &str) -> Option<String> {
    let after_scheme = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url);
    let authority = after_scheme.split(['/', '?', '#']).next()?.trim();
    if authority.is_empty() {
        return None;
    }
    let host = authority
        .split(':')
        .next()
        .unwrap_or(authority)
        .trim()
        .to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

fn build_probe_client(timeout_ms: u64, connect_timeout_ms: u64) -> Result<reqwest::Client, reqwest::Error> {
    build_probe_client_with_mode(timeout_ms, connect_timeout_ms, true)
}

fn build_probe_client_with_mode(
    timeout_ms: u64,
    connect_timeout_ms: u64,
    force_ipv4: bool,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_millis(timeout_ms))
        .connect_timeout(Duration::from_millis(connect_timeout_ms))
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36");
    if force_ipv4 {
        builder = builder.local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    }
    builder.build()
}

const PROBE_STALL_READ_TARGET: usize = 40_960;
const FREEZE_WINDOW_MIN_BYTES: usize = 12_288;
const FREEZE_WINDOW_MAX_BYTES: usize = 40_960;

fn classify_stream_stall(read_bytes: usize) -> &'static str {
    if (FREEZE_WINDOW_MIN_BYTES..=FREEZE_WINDOW_MAX_BYTES).contains(&read_bytes) {
        "stream_stalled_16kb"
    } else {
        "stream_interrupted"
    }
}

async fn probe_single_url(
    client: &reqwest::Client,
    url: &str,
    chunk_timeout_ms: u64,
) -> Result<(u16, u64), String> {
    let range_header = format!("bytes=0-{}", PROBE_STALL_READ_TARGET - 1);
    let mut started = Instant::now();
    let mut resp_res = client
        .get(url)
        .header("Range", &range_header)
        .send()
        .await;
    for _ in 0..2 {
        match &resp_res {
            Ok(_) => break,
            Err(err) if err.is_timeout() => break,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(40)).await;
                started = Instant::now();
                resp_res = client
                    .get(url)
                    .header("Range", &range_header)
                    .send()
                    .await;
            }
        }
    }

    match resp_res {
        Ok(mut resp) => {
            let code = resp.status().as_u16();
            let ttfb_ms = (started.elapsed().as_millis() as u64).max(1);
            let mut stream_ok = true;
            let mut read_bytes = 0usize;
            while read_bytes < PROBE_STALL_READ_TARGET {
                match tokio::time::timeout(Duration::from_millis(chunk_timeout_ms), resp.chunk()).await {
                    Ok(Ok(Some(chunk))) => {
                        read_bytes += chunk.len();
                    }
                    Ok(Ok(None)) => break,
                    Ok(Err(_)) | Err(_) => {
                        stream_ok = false;
                        break;
                    }
                }
            }
            if stream_ok {
                Ok((code, ttfb_ms))
            } else {
                Err(classify_stream_stall(read_bytes).to_string())
            }
        }
        Err(err) => {
            let msg = if err.is_timeout() {
                "timeout".to_string()
            } else if err.is_connect() {
                "reset".to_string()
            } else {
                "unreachable".to_string()
            };
            Err(msg)
        }
    }
}

pub async fn probe_services_with_warp(
    targets: &[ProbeTarget],
    warp_active: bool,
) -> Vec<ServiceProbeResult> {
    probe_services_inner_mode(targets, true, None, !warp_active, warp_active, None).await
}

async fn probe_services_inner(
    targets: &[ProbeTarget],
    use_true_rtt: bool,
    shared_client: Option<&reqwest::Client>,
) -> Vec<ServiceProbeResult> {
    probe_services_inner_mode(targets, use_true_rtt, shared_client, true, false, None).await
}

async fn probe_services_inner_pinned(
    targets: &[ProbeTarget],
    use_true_rtt: bool,
    shared_client: Option<&reqwest::Client>,
    pinned_ggc_url: Option<String>,
) -> Vec<ServiceProbeResult> {
    probe_services_inner_mode(
        targets,
        use_true_rtt,
        shared_client,
        true,
        false,
        pinned_ggc_url,
    )
    .await
}

async fn probe_services_inner_mode(
    targets: &[ProbeTarget],
    use_true_rtt: bool,
    shared_client: Option<&reqwest::Client>,
    force_ipv4: bool,
    warp_active: bool,
    pinned_ggc_url: Option<String>,
) -> Vec<ServiceProbeResult> {
    let owned_client;
    let client = if let Some(c) = shared_client {
        c
    } else {
        let (total_timeout_ms, connect_timeout_ms) = if warp_active {
            (6500, 5000)
        } else if use_true_rtt {
            (4000, 3000)
        } else {
            (2500, 2000)
        };
        match build_probe_client_with_mode(total_timeout_ms, connect_timeout_ms, force_ipv4) {
            Ok(c) => {
                owned_client = c;
                &owned_client
            }
            Err(e) => {
                return targets
                    .iter()
                    .filter(|t| t.enabled)
                    .map(|t| ServiceProbeResult {
                        id: t.id.clone(),
                        name: t.name.clone(),
                        url: t.url.clone(),
                        reachable: false,
                        status_code: None,
                        latency_ms: None,
                        tcp_rtt_ms: None,
                        error: Some(e.to_string()),
                    })
                    .collect();
            }
        }
    };

    let chunk_timeout_ms = if warp_active {
        3500
    } else if use_true_rtt {
        2500
    } else {
        1800
    };
    let active_targets: Vec<ProbeTarget> = targets.iter().filter(|t| t.enabled).cloned().collect();
    let mut handles = Vec::with_capacity(active_targets.len());

    for target in active_targets {
        let client_c = client.clone();
        let pinned_for_target = if target.id == "probe-youtube" {
            pinned_ggc_url.clone()
        } else {
            None
        };
        handles.push(tokio::spawn(async move {
            let extra_ggc = if target.id == "probe-youtube" {
                if let Some(pinned) = pinned_for_target {
                    Some(pinned)
                } else if use_true_rtt {
                    Some(discover_youtube_ggc_url(force_ipv4).await)
                } else {
                    Some(
                        get_cached_youtube_ggc_url()
                            .unwrap_or_else(|| FALLBACK_YOUTUBE_GGC_URL.to_string()),
                    )
                }
            } else {
                None
            };

            let mut urls = Vec::with_capacity(1 + target.extra_urls.len() + 1);
            urls.push(target.url.clone());
            urls.extend(target.extra_urls.iter().cloned());
            if let Some(ggc) = extra_ggc {
                if !urls.iter().any(|u| u == &ggc) {
                    urls.push(ggc);
                }
            }

            let rtt_url = target.url.clone();
            let rtt_handle = tokio::spawn(async move { measure_tcp_rtt(&rtt_url, force_ipv4).await });

            let mut sub_handles = Vec::with_capacity(urls.len());
            for u in urls {
                let cc = client_c.clone();
                sub_handles.push(tokio::spawn(async move {
                    probe_single_url(&cc, &u, chunk_timeout_ms).await
                }));
            }

            let mut primary_code = None;
            let mut ttfbs = Vec::new();
            let mut first_err: Option<String> = None;

            for (idx, sh) in sub_handles.into_iter().enumerate() {
                match sh.await {
                    Ok(Ok((code, ttfb))) => {
                        if idx == 0 {
                            primary_code = Some(code);
                        }
                        ttfbs.push(ttfb);
                    }
                    Ok(Err(e)) => {
                        if first_err.is_none() {
                            first_err = Some(if idx > 0 {
                                format!("cdn:{e}")
                            } else {
                                e
                            });
                        }
                    }
                    Err(_) => {
                        if first_err.is_none() {
                            first_err = Some("unreachable".to_string());
                        }
                    }
                }
            }

            if first_err.is_none() && !ttfbs.is_empty() {
                let tcp_rtt = rtt_handle.await.ok().flatten();
                let display_ms = if use_true_rtt {
                    tcp_rtt.unwrap_or_else(|| *ttfbs.iter().min().unwrap_or(&0))
                } else {
                    ttfbs.iter().sum::<u64>() / ttfbs.len() as u64
                };
                ServiceProbeResult {
                    id: target.id,
                    name: target.name,
                    url: target.url,
                    reachable: true,
                    status_code: primary_code,
                    latency_ms: Some(display_ms),
                    tcp_rtt_ms: tcp_rtt,
                    error: None,
                }
            } else {
                rtt_handle.abort();
                ServiceProbeResult {
                    id: target.id,
                    name: target.name,
                    url: target.url,
                    reachable: false,
                    status_code: primary_code,
                    latency_ms: None,
                    tcp_rtt_ms: None,
                    error: first_err.or_else(|| Some("unreachable".to_string())),
                }
            }
        }));
    }

    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            out.push(res);
        }
    }
    out
}

async fn warmup_probe_dns(targets: &[ProbeTarget]) {
    let mut hosts = Vec::new();
    for t in targets {
        if let Ok(info) = parse_site_input(&t.url) {
            hosts.push(info.domain);
        }
        for u in &t.extra_urls {
            if let Ok(info) = parse_site_input(u) {
                hosts.push(info.domain);
            }
        }
    }
    hosts.sort();
    hosts.dedup();
    let mut joins = Vec::with_capacity(hosts.len());
    for host in hosts {
        joins.push(tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_millis(600),
                tokio::net::lookup_host((host.as_str(), 443)),
            )
            .await;
        }));
    }
    for j in joins {
        let _ = j.await;
    }
}

struct SynthSpec<'a> {
    name: &'a str,
    method: TcpDesyncMethod,
    splits: &'a [&'a str],
    fooling: &'a [FoolingMode],
    ttl: u8,
    auto_ttl_delta: u8,
    repeats: u8,
    sni: &'a str,
    bad_seq_delta: i32,
    zero4: bool,
    stun_precursor: bool,
    seqovl_len: u16,
    dupsid: bool,
    ip_id_zero: bool,
    nofake4: bool,
    udp_len_pad: u16,
    quic_upgrade: bool,
}

fn build_isp_synthesis_candidates() -> Vec<StrategyProfile> {
    let specs: &[SynthSpec<'_>] = &[
        SynthSpec {
            name: "1",
            method: TcpDesyncMethod::HostFakeSplit,
            splits: &[],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 4,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: false,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "2",
            method: TcpDesyncMethod::HostFakeSplit,
            splits: &[],
            fooling: &[FoolingMode::BadTs, FoolingMode::Md5Sig],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 4,
            sni: "ozon.ru",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: false,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "3",
            method: TcpDesyncMethod::HostFakeSplit,
            splits: &["midsld-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 4,
            sni: "www.google.com",
            bad_seq_delta: 2,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "4",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 8,
            sni: "www.google.com",
            bad_seq_delta: 10_000_000,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 681,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "5",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["1", "sld", "sld+3", "endhost-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 1000,
            zero4: true,
            stun_precursor: false,
            seqovl_len: 600,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "6",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["sld", "sld+3", "endhost-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: -10_000,
            zero4: true,
            stun_precursor: false,
            seqovl_len: 600,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "7",
            method: TcpDesyncMethod::FakeOnly,
            splits: &[],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 2,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "8",
            method: TcpDesyncMethod::SeqOvlSplit,
            splits: &["2", "sld+2", "midsld+2", "endhost-3"],
            fooling: &[],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 0,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 600,
            dupsid: false,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "9",
            method: TcpDesyncMethod::FakedSplit,
            splits: &["1", "midsld"],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "10",
            method: TcpDesyncMethod::FakeTlsRecSplit,
            splits: &["midsld"],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 4,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "11",
            method: TcpDesyncMethod::FakeMultiSplit,
            splits: &["1", "sniext", "midsld"],
            fooling: &[FoolingMode::BadSum],
            ttl: 6,
            auto_ttl_delta: 2,
            repeats: 2,
            sni: "www.gosuslugi.ru",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: false,
            ip_id_zero: false,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "12",
            method: TcpDesyncMethod::FakeMultiDisorder,
            splits: &["1", "midsld"],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 4,
            auto_ttl_delta: 2,
            repeats: 3,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: false,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "13",
            method: TcpDesyncMethod::FakedDisorder,
            splits: &["midsld"],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 5,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 24,
            dupsid: true,
            ip_id_zero: true,
            nofake4: true,
            udp_len_pad: 32,
            quic_upgrade: true,
        },
        SynthSpec {
            name: "14",
            method: TcpDesyncMethod::FakedDisorder,
            splits: &["1", "sld+2", "midsld-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 2,
            zero4: true,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "15",
            method: TcpDesyncMethod::FakedDisorder,
            splits: &["2", "midsld"],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 4,
            auto_ttl_delta: 2,
            repeats: 5,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "16",
            method: TcpDesyncMethod::Disorder2,
            splits: &["1", "sld+1", "midsld+1"],
            fooling: &[],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 0,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 681,
            dupsid: false,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "17",
            method: TcpDesyncMethod::FakedSplit,
            splits: &["1", "sld+1", "midsld+1"],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 10,
            auto_ttl_delta: 3,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 620,
            dupsid: true,
            ip_id_zero: true,
            nofake4: true,
            udp_len_pad: 32,
            quic_upgrade: true,
        },
        SynthSpec {
            name: "18",
            method: TcpDesyncMethod::HostFakeSplit,
            splits: &["midsld-1"],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 10,
            auto_ttl_delta: 3,
            repeats: 4,
            sni: "max.ru",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "19",
            method: TcpDesyncMethod::FakeTlsRecSplit,
            splits: &["midsld"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 10,
            auto_ttl_delta: 3,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: -10_000,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "20",
            method: TcpDesyncMethod::FakeOnly,
            splits: &[],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 10,
            auto_ttl_delta: 3,
            repeats: 6,
            sni: "ya.ru",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "21",
            method: TcpDesyncMethod::FakedSplit,
            splits: &["1", "sld+1", "midsld+1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 5,
            sni: "www.google.com",
            bad_seq_delta: -10_000,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 620,
            dupsid: true,
            ip_id_zero: true,
            nofake4: true,
            udp_len_pad: 32,
            quic_upgrade: true,
        },
        SynthSpec {
            name: "22",
            method: TcpDesyncMethod::FakedSplit,
            splits: &["2", "midsld"],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 5,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: true,
            udp_len_pad: 32,
            quic_upgrade: true,
        },
        SynthSpec {
            name: "23",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["midsld-1"],
            fooling: &[FoolingMode::BadTs, FoolingMode::Md5Sig],
            ttl: 8,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 654,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "24",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["sniext+1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadTs],
            ttl: 6,
            auto_ttl_delta: 2,
            repeats: 4,
            sni: "www.google.com",
            bad_seq_delta: 1000,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 681,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "25",
            method: TcpDesyncMethod::FakeMultiSplit,
            splits: &["1", "host+1"],
            fooling: &[FoolingMode::BadSeq],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 1000,
            zero4: false,
            stun_precursor: true,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "26",
            method: TcpDesyncMethod::FakeOnly,
            splits: &[],
            fooling: &[FoolingMode::BadSeq],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 2,
            zero4: false,
            stun_precursor: true,
            seqovl_len: 0,
            dupsid: false,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "27",
            method: TcpDesyncMethod::FakeMultiDisorder,
            splits: &["2", "host+1"],
            fooling: &[FoolingMode::DataNoAck],
            ttl: 5,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
        },
        SynthSpec {
            name: "28",
            method: TcpDesyncMethod::FakedSplit,
            splits: &["1", "host", "midsld-1"],
            fooling: &[FoolingMode::BadTs, FoolingMode::Md5Sig],
            ttl: 6,
            auto_ttl_delta: 2,
            repeats: 6,
            sni: "yastatic.net",
            bad_seq_delta: 0,
            zero4: false,
            stun_precursor: true,
            seqovl_len: 654,
            dupsid: true,
            ip_id_zero: true,
            nofake4: true,
            udp_len_pad: 32,
            quic_upgrade: true,
        },
    ];

    let en = is_english();
    specs
        .iter()
        .enumerate()
        .map(|(i, s)| StrategyProfile {
            id: format!("ow-synth-{i}"),
            name: if en {
                format!("Tuning Profile #{}", s.name)
            } else {
                format!("Профиль настройки #{}", s.name)
            },
            description: loc(
                "Автоматически подобран для вашего провайдера",
                "Automatically tuned for your ISP",
            )
            .to_string(),
            builtin: false,
            auto_generated: true,
            tcp_method: s.method,
            split_positions: s.splits.iter().map(|v| (*v).to_string()).collect(),
            fooling: s.fooling.to_vec(),
            fake_ttl: s.ttl,
            auto_ttl_delta: s.auto_ttl_delta,
            tspu_hop_ttl: None,
            fake_repeats: s.repeats,
            fake_sni: s.sni.to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: s.ip_id_zero,
            bad_seq_delta: s.bad_seq_delta,
            send_precursor_zero: s.zero4,
            send_precursor_stun: s.stun_precursor,
            seqovl_len: s.seqovl_len,
            dupsid: s.dupsid,
            syndata_enabled: false,
            nofake4: s.nofake4,
            udp_len_pad: s.udp_len_pad,
            quic_upgrade: s.quic_upgrade,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            route_overrides: Vec::new(),
            service_results: BTreeMap::new(),
            last_score: None,
            last_latency_ms: None,
        })
        .collect::<Vec<_>>()
        .into_iter()
        .chain([
            StrategyProfile {
                id: "ow-synth-clone-ch".to_string(),
                name: if en {
                    "Tuning Profile #29".to_string()
                } else {
                    "Профиль настройки #29".to_string()
                },
                description: loc(
                    "Автоматически подобран для вашего провайдера",
                    "Automatically tuned for your ISP",
                )
                .to_string(),
                builtin: false,
                auto_generated: true,
                tcp_method: TcpDesyncMethod::FakedSplit,
                split_positions: vec!["1".into(), "midsld".into()],
                fooling: vec![FoolingMode::BadTs],
                fake_ttl: 5,
                auto_ttl_delta: 2,
                tspu_hop_ttl: None,
                fake_repeats: 6,
                fake_sni: "yastatic.net".to_string(),
                udp_fake_enabled: true,
                udp_fake_repeats: 6,
                udp_cutoff: 4,
                http_host_mix: true,
                ip_id_zero: true,
                bad_seq_delta: 0,
                send_precursor_zero: false,
                send_precursor_stun: false,
                seqovl_len: 0,
                dupsid: true,
                syndata_enabled: false,
                nofake4: false,
                udp_len_pad: 0,
                quic_upgrade: false,
                clone_client_hello: true,
                fake_stutter: false,
                tcpseg_repeats: 0,
                route_overrides: Vec::new(),
                service_results: BTreeMap::new(),
                last_score: None,
                last_latency_ms: None,
            },
            StrategyProfile {
                id: "ow-synth-deep-sni".to_string(),
                name: if en {
                    "Tuning Profile #30".to_string()
                } else {
                    "Профиль настройки #30".to_string()
                },
                description: loc(
                    "Автоматически подобран для вашего провайдера",
                    "Automatically tuned for your ISP",
                )
                .to_string(),
                builtin: false,
                auto_generated: true,
                tcp_method: TcpDesyncMethod::MultiSplit,
                split_positions: vec![
                    "1".into(),
                    "host".into(),
                    "host+2".into(),
                    "midsld".into(),
                    "endhost-1".into(),
                ],
                fooling: Vec::new(),
                fake_ttl: 5,
                auto_ttl_delta: 2,
                tspu_hop_ttl: None,
                fake_repeats: 0,
                fake_sni: "www.google.com".to_string(),
                udp_fake_enabled: true,
                udp_fake_repeats: 4,
                udp_cutoff: 4,
                http_host_mix: true,
                ip_id_zero: false,
                bad_seq_delta: 0,
                send_precursor_zero: false,
                send_precursor_stun: false,
                seqovl_len: 0,
                dupsid: false,
                syndata_enabled: false,
                nofake4: false,
                udp_len_pad: 0,
                quic_upgrade: false,
                clone_client_hello: false,
                fake_stutter: false,
                tcpseg_repeats: 4,
                route_overrides: Vec::new(),
                service_results: BTreeMap::new(),
                last_score: None,
                last_latency_ms: None,
            },
            StrategyProfile {
                id: "ow-synth-deep-disorder".to_string(),
                name: if en {
                    "Tuning Profile #31".to_string()
                } else {
                    "Профиль настройки #31".to_string()
                },
                description: loc(
                    "Автоматически подобран для вашего провайдера",
                    "Automatically tuned for your ISP",
                )
                .to_string(),
                builtin: false,
                auto_generated: true,
                tcp_method: TcpDesyncMethod::MultiDisorder,
                split_positions: vec![
                    "1".into(),
                    "host+1".into(),
                    "midsld".into(),
                    "endhost-1".into(),
                ],
                fooling: Vec::new(),
                fake_ttl: 5,
                auto_ttl_delta: 2,
                tspu_hop_ttl: None,
                fake_repeats: 0,
                fake_sni: "www.google.com".to_string(),
                udp_fake_enabled: true,
                udp_fake_repeats: 4,
                udp_cutoff: 4,
                http_host_mix: true,
                ip_id_zero: false,
                bad_seq_delta: 0,
                send_precursor_zero: false,
                send_precursor_stun: false,
                seqovl_len: 0,
                dupsid: false,
                syndata_enabled: false,
                nofake4: false,
                udp_len_pad: 0,
                quic_upgrade: false,
                clone_client_hello: false,
                fake_stutter: false,
                tcpseg_repeats: 0,
                route_overrides: Vec::new(),
                service_results: BTreeMap::new(),
                last_score: None,
                last_latency_ms: None,
            },
            StrategyProfile {
                id: "ow-synth-stutter".to_string(),
                name: if en {
                    "Tuning Profile #32".to_string()
                } else {
                    "Профиль настройки #32".to_string()
                },
                description: loc(
                    "Автоматически подобран для вашего провайдера",
                    "Automatically tuned for your ISP",
                )
                .to_string(),
                builtin: false,
                auto_generated: true,
                tcp_method: TcpDesyncMethod::MultiSplit,
                split_positions: vec!["1".into(), "host+1".into(), "midsld".into()],
                fooling: vec![FoolingMode::BadTs],
                fake_ttl: 5,
                auto_ttl_delta: 2,
                tspu_hop_ttl: None,
                fake_repeats: 0,
                fake_sni: "yastatic.net".to_string(),
                udp_fake_enabled: true,
                udp_fake_repeats: 6,
                udp_cutoff: 4,
                http_host_mix: true,
                ip_id_zero: false,
                bad_seq_delta: 0,
                send_precursor_zero: false,
                send_precursor_stun: false,
                seqovl_len: 0,
                dupsid: false,
                syndata_enabled: false,
                nofake4: false,
                udp_len_pad: 0,
                quic_upgrade: false,
                clone_client_hello: false,
                fake_stutter: true,
                tcpseg_repeats: 6,
                route_overrides: Vec::new(),
                service_results: BTreeMap::new(),
                last_score: None,
                last_latency_ms: None,
            },
        ])
        .collect()
}

fn trimmed_mean(values: &mut [u64]) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    if values.len() >= 4 {
        let trimmed = &values[..values.len() - 1];
        Some(trimmed.iter().sum::<u64>() / trimmed.len() as u64)
    } else {
        Some(values.iter().sum::<u64>() / values.len() as u64)
    }
}

fn summarize_probe_batch(probes: &[ServiceProbeResult]) -> (u8, Option<u64>, Option<u64>) {
    let total = probes.len().max(1);
    let reachable_count = probes.iter().filter(|p| p.reachable).count();
    let score = ((reachable_count * 100) / total) as u8;

    let mut ttfb_vals: Vec<u64> = probes.iter().filter_map(|p| p.latency_ms).collect();
    let avg_ttfb = trimmed_mean(&mut ttfb_vals);

    let mut tcp_vals: Vec<u64> = probes.iter().filter_map(|p| p.tcp_rtt_ms).collect();
    let display_tcp_ping = trimmed_mean(&mut tcp_vals).or(avg_ttfb);

    (score, avg_ttfb, display_tcp_ping)
}

async fn evaluate_strategy(
    engine: &Arc<EngineBridge>,
    cfg: &AppConfig,
    strat: &StrategyProfile,
    targets: &[ProbeTarget],
    bench_client: Option<&reqwest::Client>,
) -> Result<(u8, usize, usize, Option<u64>, Option<u64>, Vec<ServiceProbeResult>), String> {
    engine.hot_swap_strategy(cfg, strat.clone())?;
    tokio::time::sleep(Duration::from_millis(20)).await;

    let probes = probe_services_inner(targets, false, bench_client).await;
    let total = probes.len().max(1);
    let reachable_count = probes.iter().filter(|p| p.reachable).count();
    let (score, avg_ttfb, display_tcp_ping) = summarize_probe_batch(&probes);

    Ok((score, reachable_count, total, avg_ttfb, display_tcp_ping, probes))
}

fn evaluate_service_subset(probes: &[ServiceProbeResult], ids: &[&str]) -> Option<(bool, u64)> {
    let subset: Vec<&ServiceProbeResult> = probes
        .iter()
        .filter(|p| ids.iter().any(|id| *id == p.id))
        .collect();
    if subset.is_empty() {
        return None;
    }
    let all_ok = subset.iter().all(|p| p.reachable);
    let lats: Vec<u64> = subset.iter().filter_map(|p| p.latency_ms).collect();
    let avg = if lats.is_empty() {
        u64::MAX
    } else {
        lats.iter().sum::<u64>() / lats.len() as u64
    };
    Some((all_ok, avg))
}

fn strategy_uses_fake_sni(s: &StrategyProfile) -> bool {
    s.fake_repeats > 0
        || matches!(
            s.tcp_method,
            TcpDesyncMethod::FakeSplit
                | TcpDesyncMethod::FakeMultiSplit
                | TcpDesyncMethod::FakeDisorder
                | TcpDesyncMethod::FakeMultiDisorder
                | TcpDesyncMethod::FakeSeqOvl
                | TcpDesyncMethod::FakedSplit
                | TcpDesyncMethod::FakedDisorder
                | TcpDesyncMethod::HostFakeSplit
                | TcpDesyncMethod::FakeOnly
                | TcpDesyncMethod::FakeTlsRecSplit
        )
}

fn build_ttl_probe_profile(ttl: u8) -> StrategyProfile {
    StrategyProfile {
        id: format!("ow-ttl-probe-{ttl}"),
        name: if is_english() {
            format!("Route calibration (TTL={ttl})")
        } else {
            format!("Калибровка маршрута (TTL={ttl})")
        },
        description: loc(
            "Проверка длины маршрута до фильтра провайдера",
            "Measuring route distance to ISP filter",
        )
        .to_string(),
        builtin: false,
        auto_generated: true,
        tcp_method: TcpDesyncMethod::FakeOnly,
        split_positions: Vec::new(),
        fooling: vec![FoolingMode::LowTtl],
        fake_ttl: ttl,
        auto_ttl_delta: 2,
        tspu_hop_ttl: None,
        fake_repeats: 5,
        fake_sni: "www.google.com".to_string(),
        udp_fake_enabled: false,
        udp_fake_repeats: 0,
        udp_cutoff: 1,
        http_host_mix: false,
        ip_id_zero: true,
        bad_seq_delta: 0,
        send_precursor_zero: false,
        send_precursor_stun: false,
        seqovl_len: 0,
        dupsid: true,
        syndata_enabled: false,
        nofake4: false,
        udp_len_pad: 0,
        quic_upgrade: false,
        clone_client_hello: false,
        fake_stutter: false,
        tcpseg_repeats: 0,
        route_overrides: Vec::new(),
        service_results: BTreeMap::new(),
        last_score: None,
        last_latency_ms: None,
    }
}

async fn bisect_tspu_hop_ttl<F, Fut>(mut probe_ttl: F) -> Option<u8>
where
    F: FnMut(u8) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    if probe_ttl(4).await {
        if probe_ttl(2).await {
            if probe_ttl(1).await {
                return None;
            }
            return Some(2);
        }
        return Some(if probe_ttl(3).await { 3 } else { 4 });
    }

    if probe_ttl(6).await {
        return Some(if probe_ttl(5).await { 5 } else { 6 });
    }

    if probe_ttl(2).await {
        if probe_ttl(1).await {
            return None;
        }
        return Some(2);
    }
    if probe_ttl(3).await {
        return Some(3);
    }

    if probe_ttl(8).await {
        return Some(if probe_ttl(7).await { 7 } else { 8 });
    }

    if probe_ttl(10).await {
        return Some(if probe_ttl(9).await { 9 } else { 10 });
    }

    if probe_ttl(12).await {
        return Some(if probe_ttl(11).await { 11 } else { 12 });
    }

    None
}

async fn fast_ttl_probe_urls(client: &reqwest::Client, urls: &[String]) -> bool {
    if urls.is_empty() {
        return false;
    }
    let mut joins = Vec::with_capacity(urls.len());
    for u in urls {
        let c = client.clone();
        let url = u.clone();
        joins.push(tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_millis(1450),
                c.get(&url).header("Range", "bytes=0-4095").send(),
            )
            .await
            .is_ok_and(|res| res.is_ok())
        }));
    }
    let mut any_ok = false;
    for j in joins {
        if j.await.unwrap_or(false) {
            any_ok = true;
        }
    }
    any_ok
}

async fn probe_tspu_ttl_distance(
    app: &AppHandle,
    engine: &Arc<EngineBridge>,
    bench_cfg: &AppConfig,
    targets: &[ProbeTarget],
) -> Option<(u8, u8)> {
    let client = build_probe_client(1350, 1000).ok()?;

    let mut probe_urls: Vec<String> = Vec::new();
    for id in ["probe-discord", "probe-youtube"] {
        if let Some(t) = targets.iter().find(|t| t.id == id) {
            probe_urls.push(t.url.clone());
        }
    }
    if probe_urls.is_empty() {
        if let Some(first) = targets.first() {
            probe_urls.push(first.url.clone());
        }
    }
    if probe_urls.is_empty() {
        return None;
    }

    let mut step = 0usize;
    let total_steps = 6usize;
    let detected = bisect_tspu_hop_ttl(|ttl| {
        step += 1;
        let cur_step = step.min(total_steps);
        let client_c = client.clone();
        let urls_c = probe_urls.clone();
        async move {
            let prof = build_ttl_probe_profile(ttl);
            if engine.hot_swap_strategy(bench_cfg, prof).is_err() {
                return false;
            }
            let item = StrategyBenchmarkItem {
                strategy_id: format!("ow-ttl-probe-{ttl}"),
                strategy_name: format!("TTL={ttl}"),
                score: 0,
                reachable_count: 0,
                total_count: urls_c.len(),
                avg_latency_ms: None,
                index: cur_step,
                total_strategies: total_steps,
                phase: "ttl_probe".to_string(),
            };
            let _ = app.emit("benchmark-progress", &item);
            tokio::time::sleep(Duration::from_millis(30)).await;
            fast_ttl_probe_urls(&client_c, &urls_c).await
        }
    })
    .await?;

    let typical_hops = engine.observed_typical_hops();
    let delta = typical_hops
        .map(|hops| hops.saturating_sub(detected).clamp(1, 8))
        .unwrap_or(2);

    engine.push_log(
        "info",
        match (is_english(), typical_hops) {
            (true, Some(hops)) => format!(
                "Route calibrated: optimal TTL={detected} (~{hops} hops to servers, offset={delta})"
            ),
            (true, None) => format!("Route calibrated: optimal TTL={detected} (offset={delta})"),
            (false, Some(hops)) => format!(
                "Калибровка маршрута: оптимальный TTL={detected} (до серверов ~{hops} узлов, сдвиг={delta})"
            ),
            (false, None) => format!("Калибровка маршрута: оптимальный TTL={detected} (сдвиг={delta})"),
        },
    );

    Some((detected, delta))
}

fn apply_calibrated_ttl(strat: &mut StrategyProfile, tspu_ttl: u8, delta: u8) {
    if strat.fooling.contains(&FoolingMode::AutoTtl) || strat.fooling.contains(&FoolingMode::LowTtl)
    {
        strat.tspu_hop_ttl = Some(tspu_ttl);
        strat.fake_ttl = tspu_ttl;
        strat.auto_ttl_delta = delta;
    }
}

fn build_sni_rotation_candidates(base: &StrategyProfile) -> Vec<StrategyProfile> {
    let mut out = Vec::with_capacity(ROTATION_FAKE_SNIS.len());
    for &sni in ROTATION_FAKE_SNIS {
        if base.fake_sni.eq_ignore_ascii_case(sni) {
            continue;
        }
        let mut cand = base.clone();
        cand.id = format!("ow-sni-{}", sni.replace('.', "-"));
        cand.name = format!("SNI: {sni}");
        cand.fake_sni = sni.to_string();
        if cand.fake_repeats == 0 {
            cand.fake_repeats = 6;
        }
        cand.builtin = false;
        cand.auto_generated = true;
        out.push(cand);
    }
    out
}

fn strategy_structural_key(s: &StrategyProfile) -> String {
    format!(
        "{:?}|{}|{:?}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        s.tcp_method,
        s.split_positions.join(","),
        s.fooling,
        s.fake_ttl,
        s.seqovl_len,
        s.fake_repeats,
        s.send_precursor_stun,
        s.fake_sni.to_ascii_lowercase(),
        s.dupsid,
        s.syndata_enabled,
        s.clone_client_hello,
        s.fake_stutter,
        s.tcpseg_repeats,
    )
}

fn strategy_supports_splits(method: TcpDesyncMethod) -> bool {
    !matches!(method, TcpDesyncMethod::FakeOnly)
}

fn strategy_emits_decoys(method: TcpDesyncMethod) -> bool {
    matches!(
        method,
        TcpDesyncMethod::FakeSplit
            | TcpDesyncMethod::FakeMultiSplit
            | TcpDesyncMethod::FakeDisorder
            | TcpDesyncMethod::FakeMultiDisorder
            | TcpDesyncMethod::FakeSeqOvl
            | TcpDesyncMethod::FakedSplit
            | TcpDesyncMethod::FakedDisorder
            | TcpDesyncMethod::HostFakeSplit
            | TcpDesyncMethod::FakeOnly
            | TcpDesyncMethod::FakeTlsRecSplit
    )
}

fn build_targeted_mutations(
    parents: &[StrategyProfile],
    already_tested: &std::collections::HashSet<String>,
    max_candidates: usize,
) -> Vec<StrategyProfile> {
    const SPLIT_VARIANTS: &[&[&str]] = &[
        &["sniext+1"],
        &["1", "sniext+1"],
        &["host+1"],
        &["1", "midsld"],
        &["2", "midsld-1"],
        &["1", "host", "host+2", "midsld", "endhost-1"],
    ];
    const FOOLING_VARIANTS: &[&[FoolingMode]] = &[
        &[FoolingMode::DataNoAck],
        &[FoolingMode::BadTs, FoolingMode::BadSeq],
        &[FoolingMode::BadSeq],
        &[FoolingMode::Md5Sig],
        &[FoolingMode::AutoTtl],
    ];

    let en = is_english();
    let mut seen = already_tested.clone();
    let mut out = Vec::new();
    let mut seq = 1usize;

    let mut try_push = |mut cand: StrategyProfile| -> bool {
        if out.len() >= max_candidates {
            return false;
        }
        let key = strategy_structural_key(&cand);
        if !seen.insert(key) {
            return true;
        }
        cand.id = format!("ow-mut-{seq}");
        cand.name = if en {
            format!("Tuning Variant #{seq}")
        } else {
            format!("Вариант настройки #{seq}")
        };
        cand.builtin = false;
        cand.auto_generated = true;
        seq += 1;
        out.push(cand);
        out.len() < max_candidates
    };

    for parent in parents.iter().take(2) {
        if strategy_supports_splits(parent.tcp_method) {
            for &splits in SPLIT_VARIANTS {
                let mut cand = parent.clone();
                cand.split_positions = splits.iter().map(|s| (*s).to_string()).collect();
                if cand.tcp_method == TcpDesyncMethod::FakedDisorder
                    && cand.seqovl_len > 0
                    && cand.split_positions.iter().any(|p| p == "1")
                {
                    cand.seqovl_len = 0;
                }
                if !try_push(cand) {
                    return out;
                }
            }
        }

        if strategy_emits_decoys(parent.tcp_method) {
            for &fooling in FOOLING_VARIANTS {
                let mut cand = parent.clone();
                cand.fooling = fooling.to_vec();
                if cand.fake_repeats == 0 {
                    cand.fake_repeats = 6;
                }
                if !try_push(cand) {
                    return out;
                }
            }

            if !parent.clone_client_hello {
                let mut cand = parent.clone();
                cand.clone_client_hello = true;
                if !try_push(cand) {
                    return out;
                }
            }

            if !parent.send_precursor_stun {
                let mut cand = parent.clone();
                cand.send_precursor_stun = true;
                if !try_push(cand) {
                    return out;
                }
            }

            let next_repeats = if parent.fake_repeats < 6 { 6 } else { 8 };
            if next_repeats != parent.fake_repeats {
                let mut cand = parent.clone();
                cand.fake_repeats = next_repeats;
                if !try_push(cand) {
                    return out;
                }
            }
        }

        match parent.tcp_method {
            TcpDesyncMethod::FakedSplit
            | TcpDesyncMethod::FakeSeqOvl
            | TcpDesyncMethod::SeqOvlSplit
            | TcpDesyncMethod::MultiSplit
            | TcpDesyncMethod::FakeMultiSplit => {
                for ovl in [681u16, 654, 0] {
                    let mut cand = parent.clone();
                    cand.seqovl_len = ovl;
                    if !try_push(cand) {
                        return out;
                    }
                }
            }
            TcpDesyncMethod::FakedDisorder => {
                let target_ovl = if parent.seqovl_len == 0
                    && !parent.split_positions.iter().any(|p| p == "1")
                {
                    40
                } else {
                    0
                };
                if target_ovl != parent.seqovl_len {
                    let mut cand = parent.clone();
                    cand.seqovl_len = target_ovl;
                    if !try_push(cand) {
                        return out;
                    }
                }
            }
            _ => {}
        }
    }

    out
}

fn strategy_uses_ttl_fooling(s: &StrategyProfile) -> bool {
    s.fooling.contains(&FoolingMode::AutoTtl) || s.fooling.contains(&FoolingMode::LowTtl)
}

fn probe_saw_youtube_cdn_only_failure(probes: &[ServiceProbeResult]) -> bool {
    probes.iter().any(|p| {
        p.id == "probe-youtube"
            && !p.reachable
            && p.error.as_deref().is_some_and(|e| e.starts_with("cdn:"))
    })
}

async fn maybe_discover_ggc_on_hit(
    has_youtube_target: bool,
    probes: &[ServiceProbeResult],
) -> bool {
    if !has_youtube_target || get_cached_youtube_ggc_url().is_some() {
        return false;
    }
    let yt_main_ok = probes.iter().any(|p| {
        p.id == "probe-youtube"
            && (p.reachable || p.error.as_deref().is_some_and(|e| e.starts_with("cdn:")))
    });
    if !yt_main_ok {
        return false;
    }
    let _ = discover_youtube_ggc_url(true).await;
    get_cached_youtube_ggc_url().is_some()
}

fn upsert_finalist(pool: &mut Vec<BestCandidate>, entry: BestCandidate) {
    if let Some(existing) = pool
        .iter_mut()
        .find(|f| f.strategy.id == entry.strategy.id)
    {
        if is_better(
            &entry.strategy,
            entry.score,
            entry.priority,
            entry.avg_latency,
            &Some(existing.clone()),
        ) {
            *existing = entry;
        }
    } else {
        pool.push(entry);
    }
}

fn average_opt_u64(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some((x + y) / 2),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn combine_confirmation_metrics(
    first: &BestCandidate,
    p2_score: u8,
    p2_priority: PriorityMetrics,
    p2_avg_latency: Option<u64>,
    p2_display_ping: Option<u64>,
) -> (u8, PriorityMetrics, Option<u64>, Option<u64>) {
    let combined_score = ((u16::from(first.score) + u16::from(p2_score)) / 2) as u8;
    let combined_weighted =
        ((u32::from(first.priority.weighted_score) + u32::from(p2_priority.weighted_score)) / 2)
            as u16;
    let combined_core_ok = first.priority.core_ok_count.min(p2_priority.core_ok_count);
    let combined_core_lat = match (
        first.priority.core_latency_ms < u64::MAX,
        p2_priority.core_latency_ms < u64::MAX,
    ) {
        (true, true) => (first.priority.core_latency_ms + p2_priority.core_latency_ms) / 2,
        (true, false) => first.priority.core_latency_ms,
        (false, true) => p2_priority.core_latency_ms,
        (false, false) => u64::MAX,
    };
    let combined_priority = PriorityMetrics {
        weighted_score: combined_weighted,
        core_ok_count: combined_core_ok,
        core_latency_ms: combined_core_lat,
    };
    let combined_avg = average_opt_u64(first.avg_latency, p2_avg_latency);
    let combined_ping = average_opt_u64(first.display_ping_ms, p2_display_ping);
    (combined_score, combined_priority, combined_avg, combined_ping)
}

pub async fn run_strategy_benchmark(
    app: &AppHandle,
    engine: Arc<EngineBridge>,
    cfg: &mut AppConfig,
) -> Result<BenchmarkSummary, String> {
    let _busy = StrategyTestBusyGuard::acquire().ok_or_else(|| {
        loc(
            "Проверка стратегии уже выполняется – дождитесь завершения",
            "A strategy test is already in progress – please wait",
        )
        .to_string()
    })?;

    let mut targets: Vec<ProbeTarget> = cfg
        .probe_targets
        .iter()
        .filter(|t| t.enabled && cfg.is_probe_target_in_lists(t))
        .cloned()
        .collect();
    if targets.is_empty() {
        targets = cfg
            .probe_targets
            .iter()
            .filter(|t| t.enabled)
            .cloned()
            .collect();
    }
    if targets.is_empty() {
        return Err(loc(
            "Нет активных целей для проверки",
            "No enabled probe targets to test",
        )
        .to_string());
    }

    let mut bench_cfg = cfg.clone();
    bench_cfg.user_include_enabled = true;
    for target in &targets {
        for (u_idx, raw_url) in std::iter::once(&target.url)
            .chain(target.extra_urls.iter())
            .enumerate()
        {
            if let Ok(info) = parse_site_input(raw_url) {
                bench_cfg.user_sites.push(UserSiteEntry {
                    id: format!("bench-{}-{u_idx}", target.id),
                    label: info.label,
                    domain: info.domain,
                    original_url: None,
                    related_domains: info.related_domains,
                    enabled: true,
                    list_kind: SiteListKind::Include,
                    group_id: None,
                    tags: Vec::new(),
                    note: String::new(),
                });
            }
        }
    }

    let mut base_strategies: Vec<StrategyProfile> = cfg
        .strategies
        .iter()
        .filter(|s| !s.auto_generated)
        .cloned()
        .collect();

    let was_running = engine.is_running();

    if let Some(first_strat) = base_strategies.first() {
        engine.hot_swap_strategy(&bench_cfg, first_strat.clone())?;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    clear_youtube_ggc_cache();
    let _ = tokio::task::spawn_blocking(flush_windows_dns_quiet).await;
    let bench_client = build_probe_client(2500, 2000).ok();
    let has_youtube_target = targets.iter().any(|t| t.id == "probe-youtube");
    if has_youtube_target {
        tokio::join!(
            warmup_probe_dns(&targets),
            try_warm_youtube_ggc_cache(&engine, &bench_cfg, &base_strategies),
        );
    } else {
        warmup_probe_dns(&targets).await;
    }
    let ggc_known_before_phase1 = get_cached_youtube_ggc_url().is_some();

    let mut synth_candidates = build_isp_synthesis_candidates();
    let mut ttl_probe_attempted = false;

    let mut results = Vec::new();
    let mut best_profile: Option<BestCandidate> = None;
    let mut best_fake_profile: Option<BestCandidate> = None;
    let mut winner_yt_lat: Option<u64> = None;
    let mut winner_dc_lat: Option<u64> = None;
    let mut winner_cf_lat: Option<u64> = None;
    let mut winner_sp_lat: Option<u64> = None;
    let mut winner_service_results: BTreeMap<String, ServiceStrategyCheck> = BTreeMap::new();
    let mut best_youtube: Option<ServiceOverrideCandidate> = None;
    let mut best_discord: Option<ServiceOverrideCandidate> = None;
    let mut best_cloudflare: Option<ServiceOverrideCandidate> = None;
    let mut best_spotify: Option<ServiceOverrideCandidate> = None;
    let mut yt_verified_pool: Vec<(BestCandidate, bool, bool, bool)> = Vec::new();
    let mut finalist_pool: Vec<BestCandidate> = Vec::new();
    let mut saw_yt_cdn_only_fail = false;

    engine.push_log(
        "info",
        if is_english() {
            format!(
                "ISP auto-tuning started: phase 1 ({} built-in strategies)...",
                base_strategies.len()
            )
        } else {
            format!(
                "Запущен автоподбор под провайдера: этап 1 ({} базовых стратегий)...",
                base_strategies.len()
            )
        },
    );

    let phase1_total = base_strategies.len();
    for idx in 0..phase1_total {
        // Lazy TTL calibration: run TSPU hop bisection only when reaching a TTL-based strategy
        // and no rock-solid 100% non-TTL winner has been found yet (saves 5-8s on most ISPs).
        if !ttl_probe_attempted
            && strategy_uses_ttl_fooling(&base_strategies[idx])
            && !best_profile
                .as_ref()
                .is_some_and(|b| b.score == 100 && strategy_stability_tier(&b.strategy) >= 4)
        {
            ttl_probe_attempted = true;
            if let Some((tspu_ttl, cal_delta)) =
                probe_tspu_ttl_distance(app, &engine, &bench_cfg, &targets).await
            {
                for s in &mut base_strategies[idx..] {
                    apply_calibrated_ttl(s, tspu_ttl, cal_delta);
                }
                for s in &mut synth_candidates {
                    apply_calibrated_ttl(s, tspu_ttl, cal_delta);
                }
                if let Some(auto_slot) = cfg.strategies.iter_mut().find(|s| s.id == "ow-autottl") {
                    apply_calibrated_ttl(auto_slot, tspu_ttl, cal_delta);
                }
            }
        }

        let strat = &base_strategies[idx];
        let (score, reachable_count, total_count, avg_latency, display_ping, probes) =
            evaluate_strategy(&engine, &bench_cfg, strat, &targets, bench_client.as_ref())
                .await
                .inspect_err(|_| {
                    let _ = engine.stop();
                })?;

        if probe_saw_youtube_cdn_only_failure(&probes) {
            saw_yt_cdn_only_fail = true;
        }
        let _ = maybe_discover_ggc_on_hit(has_youtube_target, &probes).await;

        let svc_results = extract_service_results_from_probes(&probes);
        if let Some(slot) = cfg.strategies.iter_mut().find(|s| s.id == strat.id) {
            slot.last_score = Some(score);
            slot.last_latency_ms = display_ping;
            slot.service_results.extend(svc_results.clone());
        }

        let yt_eval = evaluate_service_subset(&probes, &["probe-youtube"]);
        let dc_eval = evaluate_service_subset(&probes, &["probe-discord"]);
        let cf_eval = evaluate_service_subset(&probes, &["probe-cloudflare"]);
        let sp_eval = evaluate_service_subset(&probes, &["probe-spotify"]);
        let priority_key = compute_priority_metrics_from_probes(&probes);
        let dc_ok = dc_eval.is_some_and(|(ok, _)| ok);
        let cf_ok = cf_eval.is_some_and(|(ok, _)| ok);
        let sp_ok = sp_eval.is_some_and(|(ok, _)| ok);

        if score > 0 {
            upsert_finalist(
                &mut finalist_pool,
                BestCandidate {
                    strategy: strat.clone(),
                    score,
                    priority: priority_key,
                    avg_latency,
                    display_ping_ms: display_ping,
                },
            );
        }

        if let Some((true, lat)) = yt_eval {
            if !strat.syndata_enabled {
                let tier = strategy_stability_tier(strat);
                if is_better_service_override(tier, lat, &best_youtube) {
                    best_youtube = Some(ServiceOverrideCandidate {
                        id: strat.id.clone(),
                        name: strat.name.clone(),
                        tier,
                        latency_ms: lat,
                    });
                }
            }
            yt_verified_pool.push((
                BestCandidate {
                    strategy: strat.clone(),
                    score,
                    priority: priority_key,
                    avg_latency,
                    display_ping_ms: display_ping,
                },
                dc_ok,
                cf_ok,
                sp_ok,
            ));
        }
        if !strat.syndata_enabled
            && strat.tcp_method != TcpDesyncMethod::SeqOvlSplit
            && !strat.tcp_method.uses_tlsrec()
        {
            if let Some((true, lat)) = dc_eval {
                let tier = strategy_stability_tier(strat);
                if is_better_service_override(tier, lat, &best_discord) {
                    best_discord = Some(ServiceOverrideCandidate {
                        id: strat.id.clone(),
                        name: strat.name.clone(),
                        tier,
                        latency_ms: lat,
                    });
                }
            }
        }
        if !strat.syndata_enabled {
            if let Some((true, lat)) = cf_eval {
                let tier = strategy_stability_tier(strat);
                if is_better_service_override(tier, lat, &best_cloudflare) {
                    best_cloudflare = Some(ServiceOverrideCandidate {
                        id: strat.id.clone(),
                        name: strat.name.clone(),
                        tier,
                        latency_ms: lat,
                    });
                }
            }
            if let Some((true, lat)) = sp_eval {
                let tier = strategy_stability_tier(strat);
                if is_better_service_override(tier, lat, &best_spotify) {
                    best_spotify = Some(ServiceOverrideCandidate {
                        id: strat.id.clone(),
                        name: strat.name.clone(),
                        tier,
                        latency_ms: lat,
                    });
                }
            }
        }

        let item = StrategyBenchmarkItem {
            strategy_id: strat.id.clone(),
            strategy_name: strat.name.clone(),
            score,
            reachable_count,
            total_count,
            avg_latency_ms: display_ping,
            index: idx + 1,
            total_strategies: phase1_total,
            phase: "base".to_string(),
        };
        let _ = app.emit("benchmark-progress", &item);
        results.push(item);

        if is_better(strat, score, priority_key, avg_latency, &best_profile) {
            best_profile = Some(BestCandidate {
                strategy: strat.clone(),
                score,
                priority: priority_key,
                avg_latency,
                display_ping_ms: display_ping,
            });
            winner_yt_lat = yt_eval.and_then(|(ok, lat)| ok.then_some(lat));
            winner_dc_lat = dc_eval.and_then(|(ok, lat)| ok.then_some(lat));
            winner_cf_lat = cf_eval.and_then(|(ok, lat)| ok.then_some(lat));
            winner_sp_lat = sp_eval.and_then(|(ok, lat)| ok.then_some(lat));
            winner_service_results = svc_results;
        }
        if strategy_uses_fake_sni(strat)
            && is_better(strat, score, priority_key, avg_latency, &best_fake_profile)
        {
            best_fake_profile = Some(BestCandidate {
                strategy: strat.clone(),
                score,
                priority: priority_key,
                avg_latency,
                display_ping_ms: display_ping,
            });
        }
    }

    let best_base_score = best_profile.as_ref().map(|b| b.score).unwrap_or(0);
    if best_base_score < 100 {
        if !ttl_probe_attempted {
            if let Some((tspu_ttl, cal_delta)) =
                probe_tspu_ttl_distance(app, &engine, &bench_cfg, &targets).await
            {
                for s in &mut synth_candidates {
                    apply_calibrated_ttl(s, tspu_ttl, cal_delta);
                }
                if let Some(auto_slot) = cfg.strategies.iter_mut().find(|s| s.id == "ow-autottl") {
                    apply_calibrated_ttl(auto_slot, tspu_ttl, cal_delta);
                }
            }
        }

        engine.push_log(
            "info",
            if is_english() {
                format!(
                    "Phase 2: fine-tuning ({} ISP-specific variants)...",
                    synth_candidates.len()
                )
            } else {
                format!(
                    "Этап 2: точная настройка ({} вариантов под вашего провайдера)...",
                    synth_candidates.len()
                )
            },
        );

        let phase2_total = synth_candidates.len();
        for (idx, cand) in synth_candidates.iter().enumerate() {
            let (score, reachable_count, total_count, avg_latency, display_ping, probes) =
                evaluate_strategy(&engine, &bench_cfg, cand, &targets, bench_client.as_ref())
                    .await
                    .inspect_err(|_| {
                        let _ = engine.stop();
                    })?;

            if probe_saw_youtube_cdn_only_failure(&probes) {
                saw_yt_cdn_only_fail = true;
            }
            let _ = maybe_discover_ggc_on_hit(has_youtube_target, &probes).await;

            let yt_eval = evaluate_service_subset(&probes, &["probe-youtube"]);
            let dc_eval = evaluate_service_subset(&probes, &["probe-discord"]);
            let cf_eval = evaluate_service_subset(&probes, &["probe-cloudflare"]);
            let sp_eval = evaluate_service_subset(&probes, &["probe-spotify"]);
            let yt_ok = yt_eval.is_some_and(|(ok, _)| ok);
            let dc_ok = dc_eval.is_some_and(|(ok, _)| ok);
            let cf_ok = cf_eval.is_some_and(|(ok, _)| ok);
            let sp_ok = sp_eval.is_some_and(|(ok, _)| ok);

            let item = StrategyBenchmarkItem {
                strategy_id: cand.id.clone(),
                strategy_name: cand.name.clone(),
                score,
                reachable_count,
                total_count,
                avg_latency_ms: display_ping,
                index: idx + 1,
                total_strategies: phase2_total,
                phase: "synth".to_string(),
            };
            let _ = app.emit("benchmark-progress", &item);
            results.push(item);

            let priority_key = compute_priority_metrics_from_probes(&probes);
            if score > 0 {
                upsert_finalist(
                    &mut finalist_pool,
                    BestCandidate {
                        strategy: cand.clone(),
                        score,
                        priority: priority_key,
                        avg_latency,
                        display_ping_ms: display_ping,
                    },
                );
            }
            if yt_ok {
                yt_verified_pool.push((
                    BestCandidate {
                        strategy: cand.clone(),
                        score,
                        priority: priority_key,
                        avg_latency,
                        display_ping_ms: display_ping,
                    },
                    dc_ok,
                    cf_ok,
                    sp_ok,
                ));
            }
            if is_better(cand, score, priority_key, avg_latency, &best_profile) {
                best_profile = Some(BestCandidate {
                    strategy: cand.clone(),
                    score,
                    priority: priority_key,
                    avg_latency,
                    display_ping_ms: display_ping,
                });
                winner_yt_lat = yt_eval.and_then(|(ok, lat)| ok.then_some(lat));
                winner_dc_lat = dc_eval.and_then(|(ok, lat)| ok.then_some(lat));
                winner_cf_lat = cf_eval.and_then(|(ok, lat)| ok.then_some(lat));
                winner_sp_lat = sp_eval.and_then(|(ok, lat)| ok.then_some(lat));
                winner_service_results = extract_service_results_from_probes(&probes);
            }
            if strategy_uses_fake_sni(cand)
                && is_better(cand, score, priority_key, avg_latency, &best_fake_profile)
            {
                best_fake_profile = Some(BestCandidate {
                    strategy: cand.clone(),
                    score,
                    priority: priority_key,
                    avg_latency,
                    display_ping_ms: display_ping,
                });
            }
            if score == 100 {
                break;
            }
        }
    }

    let best_after_phase2 = best_profile.as_ref().map(|b| b.score).unwrap_or(0);
    if best_after_phase2 < 100 {
        let sni_base = best_fake_profile
            .as_ref()
            .map(|b| b.strategy.clone())
            .or_else(|| base_strategies.first().cloned());
        if let Some(base_cand) = sni_base {
            let sni_candidates = build_sni_rotation_candidates(&base_cand);
            if !sni_candidates.is_empty() {
                engine.push_log(
                    "info",
                    if is_english() {
                        format!(
                            "Phase 3: trying alternate masking domains ({})...",
                            ROTATION_FAKE_SNIS.join(", ")
                        )
                    } else {
                        format!(
                            "Этап 3: подбор маскировочного домена ({})...",
                            ROTATION_FAKE_SNIS.join(", ")
                        )
                    },
                );
                let phase3_total = sni_candidates.len();
                for (idx, cand) in sni_candidates.iter().enumerate() {
                    let (score, reachable_count, total_count, avg_latency, display_ping, probes) =
                        evaluate_strategy(
                            &engine,
                            &bench_cfg,
                            cand,
                            &targets,
                            bench_client.as_ref(),
                        )
                        .await
                        .inspect_err(|_| {
                            let _ = engine.stop();
                        })?;

                    if probe_saw_youtube_cdn_only_failure(&probes) {
                        saw_yt_cdn_only_fail = true;
                    }
                    let _ = maybe_discover_ggc_on_hit(has_youtube_target, &probes).await;

                    let yt_eval = evaluate_service_subset(&probes, &["probe-youtube"]);
                    let dc_eval = evaluate_service_subset(&probes, &["probe-discord"]);
                    let cf_eval = evaluate_service_subset(&probes, &["probe-cloudflare"]);
                    let sp_eval = evaluate_service_subset(&probes, &["probe-spotify"]);
                    let yt_ok = yt_eval.is_some_and(|(ok, _)| ok);
                    let dc_ok = dc_eval.is_some_and(|(ok, _)| ok);
                    let cf_ok = cf_eval.is_some_and(|(ok, _)| ok);
                    let sp_ok = sp_eval.is_some_and(|(ok, _)| ok);

                    let item = StrategyBenchmarkItem {
                        strategy_id: cand.id.clone(),
                        strategy_name: cand.name.clone(),
                        score,
                        reachable_count,
                        total_count,
                        avg_latency_ms: display_ping,
                        index: idx + 1,
                        total_strategies: phase3_total,
                        phase: "sni_rotate".to_string(),
                    };
                    let _ = app.emit("benchmark-progress", &item);
                    results.push(item);

                    let priority_key = compute_priority_metrics_from_probes(&probes);
                    if score > 0 {
                        upsert_finalist(
                            &mut finalist_pool,
                            BestCandidate {
                                strategy: cand.clone(),
                                score,
                                priority: priority_key,
                                avg_latency,
                                display_ping_ms: display_ping,
                            },
                        );
                    }
                    if yt_ok {
                        yt_verified_pool.push((
                            BestCandidate {
                                strategy: cand.clone(),
                                score,
                                priority: priority_key,
                                avg_latency,
                                display_ping_ms: display_ping,
                            },
                            dc_ok,
                            cf_ok,
                            sp_ok,
                        ));
                    }
                    if is_better(cand, score, priority_key, avg_latency, &best_profile) {
                        engine.push_log(
                            "success",
                            if is_english() {
                                format!(
                                    "Masking domain \"{}\" improved reachability to {}% ({} ms)",
                                    cand.fake_sni,
                                    score,
                                    display_ping.unwrap_or(0)
                                )
                            } else {
                                format!(
                                    "Маскировочный домен «{}» улучшил результат до {}% ({} мс)",
                                    cand.fake_sni,
                                    score,
                                    display_ping.unwrap_or(0)
                                )
                            },
                        );
                        best_profile = Some(BestCandidate {
                            strategy: cand.clone(),
                            score,
                            priority: priority_key,
                            avg_latency,
                            display_ping_ms: display_ping,
                        });
                        winner_yt_lat = yt_eval.and_then(|(ok, lat)| ok.then_some(lat));
                        winner_dc_lat = dc_eval.and_then(|(ok, lat)| ok.then_some(lat));
                        winner_cf_lat = cf_eval.and_then(|(ok, lat)| ok.then_some(lat));
                        winner_sp_lat = sp_eval.and_then(|(ok, lat)| ok.then_some(lat));
                        winner_service_results = extract_service_results_from_probes(&probes);
                    }
                    if score == 100 {
                        break;
                    }
                }
            }
        }
    }

    let mut tested_keys: std::collections::HashSet<String> = base_strategies
        .iter()
        .map(strategy_structural_key)
        .collect();
    for c in &synth_candidates {
        tested_keys.insert(strategy_structural_key(c));
    }
    for f in &finalist_pool {
        tested_keys.insert(strategy_structural_key(&f.strategy));
    }

    let best_after_phase3 = best_profile.as_ref().map(|b| b.score).unwrap_or(0);
    if best_after_phase3 < 100 {
        let mut sorted_parents = finalist_pool.clone();
        sorted_parents.sort_by_key(candidate_sort_key);
        let parent_strategies: Vec<StrategyProfile> = if sorted_parents.is_empty() {
            best_profile
                .as_ref()
                .map(|b| vec![b.strategy.clone()])
                .unwrap_or_default()
        } else {
            select_diverse_finalists(&sorted_parents, best_after_phase3, 2)
                .into_iter()
                .map(|c| c.strategy)
                .collect()
        };
        let mutations = build_targeted_mutations(&parent_strategies, &tested_keys, 10);
        if !mutations.is_empty() {
            engine.push_log(
                "info",
                if is_english() {
                    format!(
                        "Phase 3b: targeted parameter refinement ({} variants)...",
                        mutations.len()
                    )
                } else {
                    format!(
                        "Этап 3б: точечный подбор параметров ({} вариантов)...",
                        mutations.len()
                    )
                },
            );
            let mut_total = mutations.len();
            for (idx, cand) in mutations.iter().enumerate() {
                let (score, reachable_count, total_count, avg_latency, display_ping, probes) =
                    evaluate_strategy(
                        &engine,
                        &bench_cfg,
                        cand,
                        &targets,
                        bench_client.as_ref(),
                    )
                    .await
                    .inspect_err(|_| {
                        let _ = engine.stop();
                    })?;

                if probe_saw_youtube_cdn_only_failure(&probes) {
                    saw_yt_cdn_only_fail = true;
                }
                let _ = maybe_discover_ggc_on_hit(has_youtube_target, &probes).await;

                let yt_eval = evaluate_service_subset(&probes, &["probe-youtube"]);
                let dc_eval = evaluate_service_subset(&probes, &["probe-discord"]);
                let cf_eval = evaluate_service_subset(&probes, &["probe-cloudflare"]);
                let sp_eval = evaluate_service_subset(&probes, &["probe-spotify"]);
                let yt_ok = yt_eval.is_some_and(|(ok, _)| ok);
                let dc_ok = dc_eval.is_some_and(|(ok, _)| ok);
                let cf_ok = cf_eval.is_some_and(|(ok, _)| ok);
                let sp_ok = sp_eval.is_some_and(|(ok, _)| ok);

                let item = StrategyBenchmarkItem {
                    strategy_id: cand.id.clone(),
                    strategy_name: cand.name.clone(),
                    score,
                    reachable_count,
                    total_count,
                    avg_latency_ms: display_ping,
                    index: idx + 1,
                    total_strategies: mut_total,
                    phase: "synth".to_string(),
                };
                let _ = app.emit("benchmark-progress", &item);
                results.push(item);

                let priority_key = compute_priority_metrics_from_probes(&probes);
                if score > 0 {
                    upsert_finalist(
                        &mut finalist_pool,
                        BestCandidate {
                            strategy: cand.clone(),
                            score,
                            priority: priority_key,
                            avg_latency,
                            display_ping_ms: display_ping,
                        },
                    );
                }
                if yt_ok {
                    yt_verified_pool.push((
                        BestCandidate {
                            strategy: cand.clone(),
                            score,
                            priority: priority_key,
                            avg_latency,
                            display_ping_ms: display_ping,
                        },
                        dc_ok,
                        cf_ok,
                        sp_ok,
                    ));
                }
                if is_better(cand, score, priority_key, avg_latency, &best_profile) {
                    best_profile = Some(BestCandidate {
                        strategy: cand.clone(),
                        score,
                        priority: priority_key,
                        avg_latency,
                        display_ping_ms: display_ping,
                    });
                    winner_yt_lat = yt_eval.and_then(|(ok, lat)| ok.then_some(lat));
                    winner_dc_lat = dc_eval.and_then(|(ok, lat)| ok.then_some(lat));
                    winner_cf_lat = cf_eval.and_then(|(ok, lat)| ok.then_some(lat));
                    winner_sp_lat = sp_eval.and_then(|(ok, lat)| ok.then_some(lat));
                    winner_service_results = extract_service_results_from_probes(&probes);
                }
                if score == 100 {
                    break;
                }
            }
        }
    }

    // Confirmation round: re-test top 2-3 finalists against all targets (including the real
    // discovered YouTube GGC) so flaky one-pass winners cannot beat genuinely stable profiles.
    let mut verified_winner_yt_ok = false;
    let ggc_discovered_late =
        has_youtube_target && !ggc_known_before_phase1 && get_cached_youtube_ggc_url().is_some();
    if let Some(best_raw_score) = best_profile.as_ref().map(|b| b.score).filter(|&s| s > 0) {
        finalist_pool.sort_by_key(candidate_sort_key);
        let top_finalists = select_diverse_finalists(&finalist_pool, best_raw_score, 3);

        if top_finalists.len() >= 2 || (top_finalists.len() == 1 && ggc_discovered_late) {
            let verify_client = build_probe_client(3000, 2200).ok();
            let verify_total = top_finalists.len();
            let mut confirmed_best: Option<BestCandidate> = None;
            let mut confirmed_yt_lat: Option<u64> = None;
            let mut confirmed_dc_lat: Option<u64> = None;
            let mut confirmed_cf_lat: Option<u64> = None;
            let mut confirmed_sp_lat: Option<u64> = None;
            let mut confirmed_svc_results: BTreeMap<String, ServiceStrategyCheck> = BTreeMap::new();

            for (v_idx, fin) in top_finalists.iter().enumerate() {
                let strat = &fin.strategy;
                let Ok((p2_score, p2_reach, p2_total, p2_avg, p2_ping, p2_probes)) =
                    evaluate_strategy(
                        &engine,
                        &bench_cfg,
                        strat,
                        &targets,
                        verify_client.as_ref().or(bench_client.as_ref()),
                    )
                    .await
                else {
                    continue;
                };

                if probe_saw_youtube_cdn_only_failure(&p2_probes) {
                    saw_yt_cdn_only_fail = true;
                }
                let p2_prio = compute_priority_metrics_from_probes(&p2_probes);
                let p2_yt = evaluate_service_subset(&p2_probes, &["probe-youtube"]);
                let p2_dc = evaluate_service_subset(&p2_probes, &["probe-discord"]);
                let p2_cf = evaluate_service_subset(&p2_probes, &["probe-cloudflare"]);
                let p2_sp = evaluate_service_subset(&p2_probes, &["probe-spotify"]);
                let p2_svc_results = extract_service_results_from_probes(&p2_probes);
                let (comb_score, comb_prio, comb_avg, comb_ping) = combine_confirmation_metrics(
                    fin,
                    p2_score,
                    p2_prio,
                    p2_avg,
                    p2_ping,
                );

                if let Some(slot) = cfg.strategies.iter_mut().find(|s| s.id == strat.id) {
                    slot.last_score = Some(comb_score);
                    slot.last_latency_ms = comb_ping;
                    slot.service_results.extend(p2_svc_results.clone());
                }

                let item = StrategyBenchmarkItem {
                    strategy_id: strat.id.clone(),
                    strategy_name: strat.name.clone(),
                    score: comb_score,
                    reachable_count: p2_reach,
                    total_count: p2_total,
                    avg_latency_ms: comb_ping,
                    index: v_idx + 1,
                    total_strategies: verify_total,
                    phase: "verify".to_string(),
                };
                let _ = app.emit("benchmark-progress", &item);

                if is_better(strat, comb_score, comb_prio, comb_avg, &confirmed_best) {
                    confirmed_best = Some(BestCandidate {
                        strategy: strat.clone(),
                        score: comb_score,
                        priority: comb_prio,
                        avg_latency: comb_avg,
                        display_ping_ms: comb_ping,
                    });
                    confirmed_yt_lat = p2_yt.and_then(|(ok, lat)| ok.then_some(lat));
                    confirmed_dc_lat = p2_dc.and_then(|(ok, lat)| ok.then_some(lat));
                    confirmed_cf_lat = p2_cf.and_then(|(ok, lat)| ok.then_some(lat));
                    confirmed_sp_lat = p2_sp.and_then(|(ok, lat)| ok.then_some(lat));
                    confirmed_svc_results = p2_svc_results;
                    verified_winner_yt_ok = p2_yt.is_some_and(|(ok, _)| ok);
                }
            }

            if let Some(cb) = confirmed_best.filter(|b| b.score > 0) {
                best_profile = Some(cb);
                winner_yt_lat = confirmed_yt_lat;
                winner_dc_lat = confirmed_dc_lat;
                winner_cf_lat = confirmed_cf_lat;
                winner_sp_lat = confirmed_sp_lat;
                winner_service_results = confirmed_svc_results;
            }
        }
    }

    let mut synthesized_profile = false;
    let (best_id, best_name, best_score) = if let Some(best) =
        best_profile.filter(|b| b.score > 0)
    {
        let mut winner = best.strategy;
        let mut score = best.score;
        let mut latency = best.display_ping_ms.or(best.avg_latency);
        synthesized_profile = true;
        let winner_orig_id = winner.id.clone();

        let route_overrides = build_rescue_route_overrides(
            &winner_orig_id,
            (winner_yt_lat.is_some(), best_youtube.as_ref()),
            (winner_dc_lat.is_some(), best_discord.as_ref()),
            (winner_cf_lat.is_some(), best_cloudflare.as_ref()),
            (winner_sp_lat.is_some(), best_spotify.as_ref()),
            &cfg.strategies,
        );
        winner.route_overrides = route_overrides;

        let mut final_yt_ok = verified_winner_yt_ok;
        let need_final_composite_verify =
            !winner.route_overrides.is_empty() || (has_youtube_target && !final_yt_ok);
        if need_final_composite_verify
            && engine.hot_swap_strategy(&bench_cfg, winner.clone()).is_ok()
        {
            tokio::time::sleep(Duration::from_millis(40)).await;
            let verify_client = build_probe_client(3200, 2400).ok();
            if has_youtube_target && get_cached_youtube_ggc_url().is_none() {
                let _ = discover_youtube_ggc_url(true).await;
            }
            let final_probes =
                probe_services_inner(&targets, true, verify_client.as_ref()).await;
            if has_youtube_target {
                if probe_saw_youtube_cdn_only_failure(&final_probes) {
                    saw_yt_cdn_only_fail = true;
                }
                final_yt_ok = final_probes
                    .iter()
                    .find(|p| p.id == "probe-youtube")
                    .is_some_and(|p| p.reachable);
            }
            if !has_youtube_target || final_yt_ok {
                let (final_score, final_ttfb, final_ping) =
                    summarize_probe_batch(&final_probes);
                score = final_score;
                if let Some(lat) = final_ping.or(final_ttfb) {
                    latency = Some(lat);
                }
                winner_service_results = extract_service_results_from_probes(&final_probes);
            }
            if has_youtube_target && !final_yt_ok {
                if let Some(yt_target) =
                    targets.iter().find(|t| t.id == "probe-youtube").cloned()
                {
                    yt_verified_pool.sort_by_key(|(c, _, _, _)| {
                        (
                            std::cmp::Reverse(c.priority.weighted_score),
                            std::cmp::Reverse(c.score),
                            std::cmp::Reverse(c.priority.core_ok_count),
                            std::cmp::Reverse(strategy_stability_tier(&c.strategy)),
                            c.priority.core_latency_ms,
                        )
                    });
                    let mut seen_niches = std::collections::HashSet::new();
                    let mut fallback_order: Vec<usize> = Vec::with_capacity(4);
                    for (i, (c, _, _, _)) in yt_verified_pool.iter().enumerate() {
                        if c.strategy.id == winner_orig_id {
                            continue;
                        }
                        if seen_niches.insert(classify_strategy_niche(&c.strategy)) {
                            fallback_order.push(i);
                            if fallback_order.len() == 4 {
                                break;
                            }
                        }
                    }
                    if fallback_order.len() < 4 {
                        for (i, (c, _, _, _)) in yt_verified_pool.iter().enumerate() {
                            if c.strategy.id == winner_orig_id || fallback_order.contains(&i) {
                                continue;
                            }
                            fallback_order.push(i);
                            if fallback_order.len() == 4 {
                                break;
                            }
                        }
                    }
                    for idx in fallback_order {
                        let (alt, alt_dc_ok, alt_cf_ok, alt_sp_ok) = &yt_verified_pool[idx];
                        if engine
                            .hot_swap_strategy(&bench_cfg, alt.strategy.clone())
                            .is_err()
                        {
                            continue;
                        }
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        let alt_yt = probe_services_inner(
                            std::slice::from_ref(&yt_target),
                            false,
                            verify_client.as_ref(),
                        )
                        .await;
                        if alt_yt.first().is_some_and(|p| p.reachable) {
                            winner = alt.strategy.clone();
                            winner.route_overrides = build_rescue_route_overrides(
                                &winner.id,
                                (true, None),
                                (*alt_dc_ok, best_discord.as_ref()),
                                (*alt_cf_ok, best_cloudflare.as_ref()),
                                (*alt_sp_ok, best_spotify.as_ref()),
                                &cfg.strategies,
                            );
                            score = alt.score;
                            latency = alt.display_ping_ms.or(alt.avg_latency);
                            winner_service_results = extract_service_results_from_probes(&alt_yt);
                            if !winner.route_overrides.is_empty()
                                && engine.hot_swap_strategy(&bench_cfg, winner.clone()).is_ok()
                            {
                                tokio::time::sleep(Duration::from_millis(40)).await;
                                let alt_final_probes = probe_services_inner(
                                    &targets,
                                    true,
                                    verify_client.as_ref(),
                                )
                                .await;
                                let (alt_score, alt_ttfb, alt_ping) =
                                    summarize_probe_batch(&alt_final_probes);
                                score = alt_score;
                                if let Some(lat) = alt_ping.or(alt_ttfb) {
                                    latency = Some(lat);
                                }
                                winner_service_results =
                                    extract_service_results_from_probes(&alt_final_probes);
                            }
                            final_yt_ok = true;
                            break;
                        }
                    }
                }
            }
        }

        if has_youtube_target && !final_yt_ok && saw_yt_cdn_only_fail && !cfg.youtube_ws_enabled {
            engine.push_log(
                "info",
                loc(
                    "Подсказка: страница YouTube открывается, но серверы видео отвечают нестабильно – попробуйте включить «Ускорение загрузки YouTube» в Настройках",
                    "Tip: YouTube pages open, but video CDN servers are unstable – try enabling \"YouTube playback boost\" in Settings",
                ),
            );
        }

        engine.stop();
        cfg.first_run_tuned = true;
        cfg.benchmark_targets_snapshot = cfg.effective_benchmark_target_ids();

        winner.id = "ow-auto-isp".to_string();
        winner.name = loc("Авто-профиль (мой провайдер)", "Auto-profile (my ISP)").to_string();
        winner.description = loc(
            "Автоматически подобран для вашего провайдера",
            "Automatically tuned for your ISP",
        )
        .to_string();
        winner.auto_generated = true;
        winner.builtin = false;
        winner.last_score = Some(score);
        winner.last_latency_ms = latency;
        winner.service_results = winner_service_results;

        cfg.strategies.retain(|s| s.id != "ow-auto-isp");
        cfg.strategies.insert(0, winner.clone());
        cfg.active_strategy_id = winner.id.clone();

        engine.push_log(
            "success",
            if is_english() {
                format!(
                    "Auto-tuning complete: created \"{}\" ({}%, {} ms)",
                    winner.name,
                    score,
                    latency.unwrap_or(0)
                )
            } else {
                format!(
                    "Автоподбор завершён: создан «{}» ({}%, {} мс)",
                    winner.name,
                    score,
                    latency.unwrap_or(0)
                )
            },
        );
        let _ = engine.start(cfg, None);
        (Some(winner.id), Some(winner.name), score)
    } else {
        engine.stop();
        cfg.benchmark_targets_snapshot = cfg.effective_benchmark_target_ids();
        engine.push_log(
            "warn",
            loc(
                "Автоподбор завершён: доступ к проверяемым сервисам не восстановлен – проверьте настройки DNS во вкладке «Диагностика»",
                "Auto-tuning finished: target services remain unreachable – check DNS settings in the Diagnostics tab",
            ),
        );
        if was_running && !cfg.needs_mandatory_retune() {
            let _ = engine.start(cfg, None);
        }
        (None, None, 0)
    };

    Ok(BenchmarkSummary {
        results,
        best_strategy_id: best_id,
        best_strategy_name: best_name,
        best_score,
        synthesized_profile,
    })
}

pub async fn test_single_strategy(
    engine: Arc<EngineBridge>,
    cfg: &AppConfig,
    strategy_id: &str,
) -> Result<SingleStrategyTestResult, String> {
    let _busy = StrategyTestBusyGuard::acquire().ok_or_else(|| {
        loc(
            "Проверка стратегии уже выполняется – дождитесь завершения",
            "A strategy test is already in progress – please wait",
        )
        .to_string()
    })?;

    let target_strat = cfg
        .strategies
        .iter()
        .find(|s| s.id == strategy_id)
        .cloned()
        .ok_or_else(|| {
            loc("Стратегия не найдена", "Strategy not found").to_string()
        })?;

    let mut targets: Vec<ProbeTarget> = cfg
        .probe_targets
        .iter()
        .filter(|t| t.enabled && cfg.is_probe_target_in_lists(t))
        .cloned()
        .collect();
    if targets.is_empty() {
        targets = cfg
            .probe_targets
            .iter()
            .filter(|t| t.enabled)
            .cloned()
            .collect();
    }
    if targets.is_empty() {
        return Err(loc(
            "Нет активных целей для проверки",
            "No enabled probe targets to test",
        )
        .to_string());
    }

    let was_running = engine.is_running();
    let is_active = cfg.active_strategy_id == target_strat.id;

    let probes = if was_running && is_active {
        probe_services_inner(&targets, true, None).await
    } else {
        let mut bench_cfg = cfg.clone();
        bench_cfg.user_include_enabled = true;
        for target in &targets {
            for (u_idx, raw_url) in std::iter::once(&target.url)
                .chain(target.extra_urls.iter())
                .enumerate()
            {
                if let Ok(info) = parse_site_input(raw_url) {
                    bench_cfg.user_sites.push(UserSiteEntry {
                        id: format!("single-test-{}-{u_idx}", target.id),
                        label: info.label,
                        domain: info.domain,
                        original_url: None,
                        related_domains: info.related_domains,
                        enabled: true,
                        list_kind: SiteListKind::Include,
                        group_id: None,
                        tags: Vec::new(),
                        note: String::new(),
                    });
                }
            }
        }

        if let Err(err) = engine.hot_swap_strategy(&bench_cfg, target_strat.clone()) {
            if was_running {
                let _ = engine.start(cfg, None);
            } else {
                let _ = engine.stop();
            }
            return Err(err);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        let res = probe_services_inner(&targets, true, None).await;

        if was_running {
            if let Some(orig) = cfg
                .strategies
                .iter()
                .find(|s| s.id == cfg.active_strategy_id)
                .cloned()
            {
                if engine.hot_swap_strategy(cfg, orig).is_err() {
                    let _ = engine.start(cfg, None);
                }
            } else {
                let _ = engine.start(cfg, None);
            }
        } else {
            let _ = engine.stop();
        }
        res
    };

    let total_count = probes.len().max(1);
    let reachable_count = probes.iter().filter(|p| p.reachable).count();
    let score = ((reachable_count * 100) / total_count) as u8;

    let mut ttfb_vals: Vec<u64> = probes.iter().filter_map(|p| p.latency_ms).collect();
    let avg_ttfb = trimmed_mean(&mut ttfb_vals);
    let mut tcp_vals: Vec<u64> = probes.iter().filter_map(|p| p.tcp_rtt_ms).collect();
    let avg_latency_ms = trimmed_mean(&mut tcp_vals).or(avg_ttfb);

    engine.push_log(
        if score >= 70 { "success" } else { "info" },
        if is_english() {
            format!(
                "Quick test \"{}\": {}% ({}/{}){}",
                target_strat.name,
                score,
                reachable_count,
                total_count,
                avg_latency_ms
                    .map(|ms| format!(", {} ms", ms))
                    .unwrap_or_default()
            )
        } else {
            format!(
                "Быстрый тест «{}»: {}% ({}/{}){}",
                target_strat.name,
                score,
                reachable_count,
                total_count,
                avg_latency_ms
                    .map(|ms| format!(", {} мс", ms))
                    .unwrap_or_default()
            )
        },
    );

    Ok(SingleStrategyTestResult {
        strategy_id: target_strat.id,
        strategy_name: target_strat.name,
        score,
        reachable_count,
        total_count,
        avg_latency_ms,
        probes,
    })
}

fn service_tune_candidate_rank(
    s: &StrategyProfile,
    service_key: &str,
    current_override_id: Option<&str>,
) -> (u8, u8, usize) {
    // If the user is re-tuning away from a failing current override, test fresh candidates first.
    if current_override_id == Some(s.id.as_str()) {
        return (4, 0, 0);
    }
    if s.tcp_method.uses_tlsrec() {
        let tls_ord = if s.id == "ow-tlsrec" { 0 } else { 1 };
        return (3, 0, tls_ord);
    }
    if strategy_has_risky_gcp_fooling(s) {
        let risky_ord = if s.id == "ow-turbo-disorder" { 0 } else { 1 };
        return (2, 0, risky_ord);
    }
    if service_key == "discord" && s.tcp_method == TcpDesyncMethod::SeqOvlSplit {
        return (2, 1, 0);
    }

    const FAST_ORDER_DEFAULT: &[&str] = &[
        "ow-disorder2",
        "ow-fakedsplit-tcp",
        "ow-fakedsplit-ts",
        "ow-fakeddisorder-ts",
        "ow-multisplit",
        "ow-disorder",
        "ow-seqovl",
        "ow-fake-only-ts",
    ];
    const FAST_ORDER_DISCORD: &[&str] = &[
        "ow-fakedsplit-tcp",
        "ow-fakedsplit-ts",
        "ow-fakeddisorder-ts",
        "ow-disorder2",
        "ow-multisplit",
        "ow-disorder",
        "ow-fake-only-ts",
    ];

    let fast_order = if service_key == "discord" {
        FAST_ORDER_DISCORD
    } else {
        FAST_ORDER_DEFAULT
    };
    if let Some(pos) = fast_order.iter().position(|&id| id == s.id.as_str()) {
        return (0, 0, pos);
    }

    let tier_inv = 5u8.saturating_sub(strategy_stability_tier(s));
    (1, tier_inv, 0)
}

pub(crate) fn build_service_tune_candidates(
    strategies: &[StrategyProfile],
    active_id: &str,
    service_key: &str,
) -> Vec<StrategyProfile> {
    let current_override_id = strategies
        .iter()
        .find(|s| s.id == active_id)
        .and_then(|s| {
            s.route_overrides
                .iter()
                .find(|ov| ov.service_key == service_key)
                .map(|ov| ov.strategy_id.as_str())
        });

    let mut cands: Vec<StrategyProfile> = strategies
        .iter()
        .filter(|s| s.builtin && s.id != active_id && !s.syndata_enabled)
        .cloned()
        .collect();

    cands.sort_by_key(|s| service_tune_candidate_rank(s, service_key, current_override_id));
    cands
}

fn restore_engine_after_tune(
    engine: &Arc<EngineBridge>,
    cfg: &AppConfig,
    orig_active: &StrategyProfile,
    was_running: bool,
) {
    if was_running {
        if engine.hot_swap_strategy(cfg, orig_active.clone()).is_err() {
            let _ = engine.start(cfg, None);
        }
    } else {
        let _ = engine.stop();
    }
}

pub async fn tune_service_strategy(
    app: &AppHandle,
    engine: Arc<EngineBridge>,
    cfg: &AppConfig,
    service_key: &str,
) -> Result<(ServiceTuneResult, bool), String> {
    let probe_id = service_key_to_probe_id(service_key).ok_or_else(|| {
        loc(
            "Неподдерживаемый сервис для подбора маршрута",
            "Unsupported service for route tuning",
        )
        .to_string()
    })?;

    let _busy = StrategyTestBusyGuard::acquire().ok_or_else(|| {
        loc(
            "Проверка стратегии уже выполняется – дождитесь завершения",
            "A strategy test is already in progress – please wait",
        )
        .to_string()
    })?;

    SERVICE_TUNE_CANCEL.store(false, std::sync::atomic::Ordering::SeqCst);

    let active_strat = cfg
        .strategies
        .iter()
        .find(|s| s.id == cfg.active_strategy_id)
        .cloned()
        .ok_or_else(|| {
            loc(
                "Активная стратегия не найдена",
                "Active strategy was not found",
            )
            .to_string()
        })?;

    let mut probe_target = cfg
        .probe_targets
        .iter()
        .find(|t| t.id == probe_id)
        .cloned()
        .or_else(|| {
            default_probe_targets()
                .into_iter()
                .find(|t| t.id == probe_id)
        })
        .ok_or_else(|| {
            loc(
                "Цель проверки сервиса не найдена",
                "Service probe target was not found",
            )
            .to_string()
        })?;
    probe_target.enabled = true;

    let candidates = build_service_tune_candidates(&cfg.strategies, &active_strat.id, service_key);
    let was_running = engine.is_running();
    if candidates.is_empty() {
        return Ok((
            ServiceTuneResult {
                applied: false,
                cancelled: false,
                service_key: service_key.to_string(),
                active_strategy_id: active_strat.id,
                override_strategy_id: None,
                override_strategy_name: None,
                latency_ms: None,
                used_real_ggc: false,
                tested_count: 0,
                probe_result: None,
                tested_results: BTreeMap::new(),
            },
            was_running,
        ));
    }

    let mut bench_cfg = cfg.clone();
    bench_cfg.user_include_enabled = true;
    for (u_idx, raw_url) in std::iter::once(&probe_target.url)
        .chain(probe_target.extra_urls.iter())
        .enumerate()
    {
        if let Ok(info) = parse_site_input(raw_url) {
            bench_cfg.user_sites.push(UserSiteEntry {
                id: format!("svc-tune-{service_key}-{u_idx}"),
                label: info.label,
                domain: info.domain,
                original_url: None,
                related_domains: info.related_domains,
                enabled: true,
                list_kind: SiteListKind::Include,
                group_id: None,
                tags: Vec::new(),
                note: String::new(),
            });
        }
    }

    let total = candidates.len();
    let (pinned_ggc, used_real_ggc) = if service_key == "youtube" {
        let _ = app.emit(
            "service-tune-progress",
            &ServiceTuneProgress {
                service_key: service_key.to_string(),
                strategy_id: active_strat.id.clone(),
                strategy_name: active_strat.name.clone(),
                index: 0,
                total,
                phase: "discovering".to_string(),
            },
        );
        if SERVICE_TUNE_CANCEL.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok((
                ServiceTuneResult {
                    applied: false,
                    cancelled: true,
                    service_key: service_key.to_string(),
                    active_strategy_id: active_strat.id,
                    override_strategy_id: None,
                    override_strategy_name: None,
                    latency_ms: None,
                    used_real_ggc: false,
                    tested_count: 0,
                    probe_result: None,
                    tested_results: BTreeMap::new(),
                },
                was_running,
            ));
        }
        if !was_running {
            if let Err(err) = engine.hot_swap_strategy(&bench_cfg, active_strat.clone()) {
                let _ = engine.stop();
                return Err(err);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (ggc_url, is_real) = discover_youtube_ggc_url_detailed(true).await;
        if let Ok(info) = parse_site_input(&ggc_url) {
            bench_cfg.user_sites.push(UserSiteEntry {
                id: "svc-tune-youtube-ggc".to_string(),
                label: info.label,
                domain: info.domain,
                original_url: None,
                related_domains: info.related_domains,
                enabled: true,
                list_kind: SiteListKind::Include,
                group_id: None,
                tags: Vec::new(),
                note: String::new(),
            });
        }
        (Some(ggc_url), is_real)
    } else {
        (None, false)
    };

    let probe_client = build_probe_client(2800, 2200).ok();
    let single_target_slice = [probe_target];
    let mut best_confirmed: Option<(StrategyProfile, ServiceOverrideCandidate, ServiceProbeResult)> =
        None;
    let mut tested_results: BTreeMap<String, ServiceStrategyCheck> = BTreeMap::new();
    let mut tested_count = 0usize;
    let mut cancelled = false;

    for (idx, cand) in candidates.iter().enumerate() {
        if SERVICE_TUNE_CANCEL.load(std::sync::atomic::Ordering::SeqCst) {
            cancelled = true;
            break;
        }

        let _ = app.emit(
            "service-tune-progress",
            &ServiceTuneProgress {
                service_key: service_key.to_string(),
                strategy_id: cand.id.clone(),
                strategy_name: cand.name.clone(),
                index: idx + 1,
                total,
                phase: "testing".to_string(),
            },
        );

        let mut probe_strat = active_strat.clone();
        probe_strat
            .route_overrides
            .retain(|ov| ov.service_key != service_key);
        probe_strat.route_overrides.push(ServiceRouteOverride {
            service_key: service_key.to_string(),
            strategy_id: cand.id.clone(),
            strategy_name: cand.name.clone(),
        });

        if engine.hot_swap_strategy(&bench_cfg, probe_strat).is_err() {
            continue;
        }
        tested_count += 1;
        tokio::time::sleep(Duration::from_millis(30)).await;

        let pass1 = probe_services_inner_pinned(
            &single_target_slice,
            true,
            probe_client.as_ref(),
            pinned_ggc.clone(),
        )
        .await;
        let Some(p1) = pass1.into_iter().next() else {
            continue;
        };
        if !p1.reachable {
            tested_results.insert(
                cand.id.clone(),
                ServiceStrategyCheck {
                    reachable: false,
                    latency_ms: None,
                },
            );
            continue;
        }

        if SERVICE_TUNE_CANCEL.load(std::sync::atomic::Ordering::SeqCst) {
            cancelled = true;
            break;
        }

        let _ = app.emit(
            "service-tune-progress",
            &ServiceTuneProgress {
                service_key: service_key.to_string(),
                strategy_id: cand.id.clone(),
                strategy_name: cand.name.clone(),
                index: idx + 1,
                total,
                phase: "confirming".to_string(),
            },
        );
        tokio::time::sleep(Duration::from_millis(50)).await;

        let pass2 = probe_services_inner_pinned(
            &single_target_slice,
            true,
            probe_client.as_ref(),
            pinned_ggc.clone(),
        )
        .await;
        let Some(p2) = pass2.into_iter().next() else {
            continue;
        };
        if !p2.reachable {
            tested_results.insert(
                cand.id.clone(),
                ServiceStrategyCheck {
                    reachable: false,
                    latency_ms: None,
                },
            );
            continue;
        }

        let lat_opt = p2
            .tcp_rtt_ms
            .or(p2.latency_ms)
            .or(p1.tcp_rtt_ms)
            .or(p1.latency_ms);
        tested_results.insert(
            cand.id.clone(),
            ServiceStrategyCheck {
                reachable: true,
                latency_ms: lat_opt,
            },
        );

        let tier = strategy_stability_tier(cand);
        let lat = lat_opt.unwrap_or(u64::MAX);
        let current_ref = best_confirmed.as_ref().map(|(_, ov, _)| ov.clone());
        if is_better_service_override(tier, lat, &current_ref) {
            best_confirmed = Some((
                cand.clone(),
                ServiceOverrideCandidate {
                    id: cand.id.clone(),
                    name: cand.name.clone(),
                    tier,
                    latency_ms: lat,
                },
                p2,
            ));
        }

        if tier >= 4 && !cand.tcp_method.uses_tlsrec() && !strategy_has_risky_gcp_fooling(cand) {
            break;
        }
    }

    if cancelled {
        restore_engine_after_tune(&engine, cfg, &active_strat, was_running);
        return Ok((
            ServiceTuneResult {
                applied: false,
                cancelled: true,
                service_key: service_key.to_string(),
                active_strategy_id: active_strat.id,
                override_strategy_id: None,
                override_strategy_name: None,
                latency_ms: None,
                used_real_ggc,
                tested_count,
                probe_result: None,
                tested_results,
            },
            was_running,
        ));
    }

    if let Some((winner, _ov, probe_res)) = best_confirmed {
        let _ = app.emit(
            "service-tune-progress",
            &ServiceTuneProgress {
                service_key: service_key.to_string(),
                strategy_id: winner.id.clone(),
                strategy_name: winner.name.clone(),
                index: tested_count,
                total,
                phase: "applying".to_string(),
            },
        );
        if !was_running {
            let _ = engine.stop();
        }
        Ok((
            ServiceTuneResult {
                applied: true,
                cancelled: false,
                service_key: service_key.to_string(),
                active_strategy_id: active_strat.id,
                override_strategy_id: Some(winner.id),
                override_strategy_name: Some(winner.name),
                latency_ms: probe_res.tcp_rtt_ms.or(probe_res.latency_ms),
                used_real_ggc,
                tested_count,
                probe_result: Some(probe_res),
                tested_results,
            },
            was_running,
        ))
    } else {
        restore_engine_after_tune(&engine, cfg, &active_strat, was_running);
        Ok((
            ServiceTuneResult {
                applied: false,
                cancelled: false,
                service_key: service_key.to_string(),
                active_strategy_id: active_strat.id,
                override_strategy_id: None,
                override_strategy_name: None,
                latency_ms: None,
                used_real_ggc,
                tested_count,
                probe_result: None,
                tested_results,
            },
            was_running,
        ))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PriorityMetrics {
    weighted_score: u16,
    core_ok_count: u8,
    core_latency_ms: u64,
}

#[derive(Debug, Clone)]
struct ServiceOverrideCandidate {
    id: String,
    name: String,
    tier: u8,
    latency_ms: u64,
}

fn is_better_service_override(
    tier: u8,
    latency_ms: u64,
    current: &Option<ServiceOverrideCandidate>,
) -> bool {
    match current {
        None => true,
        Some(best) => {
            if tier != best.tier {
                if tier > best.tier {
                    latency_ms <= best.latency_ms.saturating_add(STABILITY_LATENCY_MARGIN_MS)
                } else {
                    latency_ms.saturating_add(STABILITY_LATENCY_MARGIN_MS) < best.latency_ms
                }
            } else {
                latency_ms < best.latency_ms
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NicheTechnique {
    Inject,
    Segment,
    DecoySegment,
    Overlap,
    Relocate,
    TlsRecord,
    Oob,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NicheReach {
    Adaptive,
    ShortTtl,
    MediumTtl,
    LongTtl,
    Unbounded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum NicheDeniability {
    Malformed,
    OutOfOrder,
    Mixed,
    TtlOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct StrategyNiche {
    technique: NicheTechnique,
    reach: NicheReach,
    deniability: NicheDeniability,
}

fn classify_strategy_niche(s: &StrategyProfile) -> StrategyNiche {
    let technique = if s.syndata_enabled || s.tcp_method == TcpDesyncMethod::HostFakeSplit {
        NicheTechnique::Relocate
    } else if s.tcp_method == TcpDesyncMethod::OobSplit {
        NicheTechnique::Oob
    } else if s.tcp_method.uses_tlsrec() {
        NicheTechnique::TlsRecord
    } else {
        match s.tcp_method {
            TcpDesyncMethod::FakeOnly => NicheTechnique::Inject,
            TcpDesyncMethod::SeqOvlSplit | TcpDesyncMethod::FakeSeqOvl => NicheTechnique::Overlap,
            TcpDesyncMethod::FakedSplit | TcpDesyncMethod::FakedDisorder => {
                NicheTechnique::DecoySegment
            }
            TcpDesyncMethod::Split
            | TcpDesyncMethod::MultiSplit
            | TcpDesyncMethod::Disorder
            | TcpDesyncMethod::Disorder2
            | TcpDesyncMethod::MultiDisorder
            | TcpDesyncMethod::FakeSplit
            | TcpDesyncMethod::FakeMultiSplit
            | TcpDesyncMethod::FakeDisorder
            | TcpDesyncMethod::FakeMultiDisorder => NicheTechnique::Segment,
            TcpDesyncMethod::HostFakeSplit => NicheTechnique::Relocate,
            TcpDesyncMethod::TlsRecSplit | TcpDesyncMethod::FakeTlsRecSplit => {
                NicheTechnique::TlsRecord
            }
            TcpDesyncMethod::OobSplit => NicheTechnique::Oob,
        }
    };

    let reach = if s.fooling.contains(&FoolingMode::AutoTtl) {
        NicheReach::Adaptive
    } else if s.fooling.contains(&FoolingMode::LowTtl) {
        if s.fake_ttl <= 4 {
            NicheReach::ShortTtl
        } else if s.fake_ttl <= 8 {
            NicheReach::MediumTtl
        } else {
            NicheReach::LongTtl
        }
    } else {
        NicheReach::Unbounded
    };

    let malformed =
        s.fooling.contains(&FoolingMode::BadSum) || s.fooling.contains(&FoolingMode::Md5Sig);
    let out_of_order = s.fooling.contains(&FoolingMode::BadSeq)
        || s.fooling.contains(&FoolingMode::BadAck)
        || s.fooling.contains(&FoolingMode::BadTs)
        || s.fooling.contains(&FoolingMode::DataNoAck);
    let deniability = match (malformed, out_of_order) {
        (true, true) => NicheDeniability::Mixed,
        (true, false) => NicheDeniability::Malformed,
        (false, true) => NicheDeniability::OutOfOrder,
        (false, false) => NicheDeniability::TtlOnly,
    };

    StrategyNiche {
        technique,
        reach,
        deniability,
    }
}

fn select_diverse_finalists(
    sorted_pool: &[BestCandidate],
    best_raw_score: u8,
    limit: usize,
) -> Vec<BestCandidate> {
    let min_score = best_raw_score.saturating_sub(25);
    let eligible: Vec<&BestCandidate> = sorted_pool
        .iter()
        .filter(|f| f.score >= min_score)
        .collect();

    let mut chosen = Vec::with_capacity(limit);
    let mut seen_niches = std::collections::HashSet::with_capacity(limit);
    let mut chosen_ids = std::collections::HashSet::with_capacity(limit);

    for cand in &eligible {
        if chosen.len() >= limit {
            break;
        }
        if seen_niches.insert(classify_strategy_niche(&cand.strategy)) {
            chosen_ids.insert(cand.strategy.id.as_str());
            chosen.push((*cand).clone());
        }
    }

    if chosen.len() < limit {
        for cand in &eligible {
            if chosen.len() >= limit {
                break;
            }
            if chosen_ids.insert(cand.strategy.id.as_str()) {
                chosen.push((*cand).clone());
            }
        }
    }

    chosen
}

fn build_rescue_route_overrides(
    winner_orig_id: &str,
    youtube: (bool, Option<&ServiceOverrideCandidate>),
    discord: (bool, Option<&ServiceOverrideCandidate>),
    cloudflare: (bool, Option<&ServiceOverrideCandidate>),
    spotify: (bool, Option<&ServiceOverrideCandidate>),
    strategies: &[StrategyProfile],
) -> Vec<ServiceRouteOverride> {
    let (winner_yt_ok, best_youtube) = youtube;
    let (winner_dc_ok, best_discord) = discord;
    let (winner_cf_ok, best_cloudflare) = cloudflare;
    let (winner_sp_ok, best_spotify) = spotify;
    let mut route_overrides = Vec::new();
    if !winner_yt_ok {
        if let Some(yt) = best_youtube {
            if yt.id != winner_orig_id && strategies.iter().any(|s| s.id == yt.id) {
                route_overrides.push(ServiceRouteOverride {
                    service_key: "youtube".to_string(),
                    strategy_id: yt.id.clone(),
                    strategy_name: yt.name.clone(),
                });
            }
        }
    }
    if !winner_dc_ok {
        if let Some(dc) = best_discord {
            if dc.id != winner_orig_id && strategies.iter().any(|s| s.id == dc.id) {
                route_overrides.push(ServiceRouteOverride {
                    service_key: "discord".to_string(),
                    strategy_id: dc.id.clone(),
                    strategy_name: dc.name.clone(),
                });
            }
        }
    }
    if !winner_cf_ok {
        if let Some(cf) = best_cloudflare {
            if cf.id != winner_orig_id && strategies.iter().any(|s| s.id == cf.id) {
                route_overrides.push(ServiceRouteOverride {
                    service_key: "cloudflare".to_string(),
                    strategy_id: cf.id.clone(),
                    strategy_name: cf.name.clone(),
                });
            }
        }
    }
    if !winner_sp_ok {
        if let Some(sp) = best_spotify {
            if sp.id != winner_orig_id && strategies.iter().any(|s| s.id == sp.id) {
                route_overrides.push(ServiceRouteOverride {
                    service_key: "spotify".to_string(),
                    strategy_id: sp.id.clone(),
                    strategy_name: sp.name.clone(),
                });
            }
        }
    }
    route_overrides
}

#[derive(Debug, Clone)]
struct BestCandidate {
    strategy: StrategyProfile,
    score: u8,
    priority: PriorityMetrics,
    avg_latency: Option<u64>,
    display_ping_ms: Option<u64>,
}

fn target_priority_weight(probe_id: &str) -> (u16, bool) {
    match probe_id {
        "probe-youtube" | "probe-discord" => (3, true),
        "probe-google" | "probe-cloudflare" => (2, true),
        _ => (1, false),
    }
}

fn compute_priority_metrics_from_probes(probes: &[ServiceProbeResult]) -> PriorityMetrics {
    let mut total_weight = 0u32;
    let mut ok_weight = 0u32;
    let mut core_ok_count = 0u8;
    let mut core_lat_sum = 0u64;
    let mut core_lat_count = 0u64;

    for p in probes {
        let (w, is_core) = target_priority_weight(&p.id);
        total_weight += u32::from(w);
        if p.reachable {
            ok_weight += u32::from(w);
            if is_core {
                core_ok_count = core_ok_count.saturating_add(1);
                if let Some(lat) = p.latency_ms {
                    core_lat_sum = core_lat_sum.saturating_add(lat);
                    core_lat_count += 1;
                }
            }
        }
    }

    let weighted_score = if total_weight > 0 {
        ((ok_weight * 1000) / total_weight) as u16
    } else {
        0
    };
    let core_latency_ms = if core_lat_count > 0 {
        core_lat_sum / core_lat_count
    } else {
        u64::MAX
    };

    PriorityMetrics {
        weighted_score,
        core_ok_count,
        core_latency_ms,
    }
}

fn strategy_has_risky_gcp_fooling(s: &StrategyProfile) -> bool {
    if !strategy_emits_decoys(s.tcp_method) || s.fake_repeats == 0 {
        return false;
    }
    let bad_ack_only =
        !s.fooling.is_empty() && s.fooling.iter().all(|f| *f == FoolingMode::BadAck);
    let positive_bad_seq = s.bad_seq_delta > 0
        && s.fooling.contains(&FoolingMode::BadSeq)
        && !s.fooling.iter().any(|f| {
            matches!(
                f,
                FoolingMode::BadTs
                    | FoolingMode::BadSum
                    | FoolingMode::Md5Sig
                    | FoolingMode::LowTtl
                    | FoolingMode::AutoTtl
                    | FoolingMode::DataNoAck
            )
        });
    bad_ack_only || positive_bad_seq
}

fn strategy_stability_tier(strategy: &StrategyProfile) -> u8 {
    if strategy.syndata_enabled || strategy_has_risky_gcp_fooling(strategy) {
        return 1;
    }
    match strategy.tcp_method {
        TcpDesyncMethod::FakedSplit
            if strategy.seqovl_len == 0
                && !strategy.send_precursor_zero
                && !strategy.send_precursor_stun =>
        {
            5
        }
        TcpDesyncMethod::Split
        | TcpDesyncMethod::MultiSplit
        | TcpDesyncMethod::Disorder
        | TcpDesyncMethod::Disorder2
        | TcpDesyncMethod::MultiDisorder => 5,
        TcpDesyncMethod::FakedSplit
        | TcpDesyncMethod::FakeSplit
        | TcpDesyncMethod::FakeMultiSplit
        | TcpDesyncMethod::FakeDisorder
        | TcpDesyncMethod::SeqOvlSplit => 4,
        TcpDesyncMethod::FakeMultiDisorder if strategy.fake_repeats <= 4 => 4,
        TcpDesyncMethod::FakedDisorder
        | TcpDesyncMethod::FakeSeqOvl
        | TcpDesyncMethod::FakeMultiDisorder
        | TcpDesyncMethod::FakeOnly
        | TcpDesyncMethod::TlsRecSplit
        | TcpDesyncMethod::FakeTlsRecSplit => 3,
        TcpDesyncMethod::OobSplit => 2,
        TcpDesyncMethod::HostFakeSplit => 1,
    }
}

const STABILITY_LATENCY_MARGIN_MS: u64 = 60;

fn candidate_sort_key(
    c: &BestCandidate,
) -> (
    std::cmp::Reverse<u16>,
    std::cmp::Reverse<u8>,
    std::cmp::Reverse<u8>,
    u64,
    u64,
    u64,
) {
    let tier = strategy_stability_tier(&c.strategy);
    let tier_penalty = u64::from(5u8.saturating_sub(tier)) * (STABILITY_LATENCY_MARGIN_MS / 2);
    (
        std::cmp::Reverse(c.priority.weighted_score),
        std::cmp::Reverse(c.score),
        std::cmp::Reverse(c.priority.core_ok_count),
        c.priority.core_latency_ms.saturating_add(tier_penalty),
        c.priority.core_latency_ms,
        c.avg_latency.unwrap_or(u64::MAX),
    )
}

fn is_better(
    candidate: &StrategyProfile,
    score: u8,
    priority: PriorityMetrics,
    latency: Option<u64>,
    current_best: &Option<BestCandidate>,
) -> bool {
    match current_best {
        None => true,
        Some(best) => {
            if priority.weighted_score != best.priority.weighted_score {
                return priority.weighted_score > best.priority.weighted_score;
            }
            if score != best.score {
                return score > best.score;
            }
            if priority.core_ok_count != best.priority.core_ok_count {
                return priority.core_ok_count > best.priority.core_ok_count;
            }
            let cand_tier = strategy_stability_tier(candidate);
            let best_tier = strategy_stability_tier(&best.strategy);
            if cand_tier != best_tier {
                if cand_tier > best_tier {
                    return priority.core_latency_ms
                        <= best
                            .priority
                            .core_latency_ms
                            .saturating_add(STABILITY_LATENCY_MARGIN_MS);
                } else {
                    return priority
                        .core_latency_ms
                        .saturating_add(STABILITY_LATENCY_MARGIN_MS)
                        < best.priority.core_latency_ms;
                }
            }
            if priority.core_latency_ms != best.priority.core_latency_ms {
                return priority.core_latency_ms < best.priority.core_latency_ms;
            }
            latency.unwrap_or(u64::MAX) < best.avg_latency.unwrap_or(u64::MAX)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_strategies;

    #[tokio::test]
    async fn bisect_tspu_hop_ttl_pinpoints_every_hop_and_edge_case() {
        for true_hop in 2u8..=12u8 {
            let found = bisect_tspu_hop_ttl(|ttl| async move { ttl >= true_hop && ttl < 14 }).await;
            assert_eq!(found, Some(true_hop), "failed to pinpoint TSPU hop {true_hop}");
        }

        let close = bisect_tspu_hop_ttl(|ttl| async move { (2..4).contains(&ttl) }).await;
        assert_eq!(close, Some(2));

        let unblocked = bisect_tspu_hop_ttl(|_ttl| async move { true }).await;
        assert_eq!(unblocked, None);

        let none_ok = bisect_tspu_hop_ttl(|_ttl| async move { false }).await;
        assert_eq!(none_ok, None);
    }

    #[test]
    fn sni_rotation_builds_neutral_ru_candidates_skipping_current_sni() {
        let mut base = default_strategies().into_iter().next().unwrap();
        base.fake_sni = "www.google.com".to_string();
        let cands = build_sni_rotation_candidates(&base);
        let snis: Vec<&str> = cands.iter().map(|c| c.fake_sni.as_str()).collect();
        assert_eq!(
            snis,
            vec![
                "yastatic.net",
                "st.max.ru",
                "st.ozone.ru",
                "static.rutube.ru",
                "avatars.mds.yandex.net"
            ]
        );

        base.fake_sni = "st.ozone.ru".to_string();
        let cands2 = build_sni_rotation_candidates(&base);
        let snis2: Vec<&str> = cands2.iter().map(|c| c.fake_sni.as_str()).collect();
        assert_eq!(
            snis2,
            vec![
                "yastatic.net",
                "st.max.ru",
                "static.rutube.ru",
                "avatars.mds.yandex.net"
            ]
        );
    }

    fn make_probe(id: &str, ok: bool, ms: u64) -> ServiceProbeResult {
        ServiceProbeResult {
            id: id.to_string(),
            name: id.to_string(),
            url: format!("https://{id}.test/"),
            reachable: ok,
            status_code: ok.then_some(200),
            latency_ms: ok.then_some(ms),
            tcp_rtt_ms: None,
            error: (!ok).then_some("timeout".to_string()),
        }
    }

    #[test]
    fn tie_breaker_prioritizes_core_services_and_lightweight_stable_strategies() {
        let all = default_strategies();
        let hybrid = all.iter().find(|s| s.id == "ow-fakedsplit-ts").unwrap().clone();
        let stable_tcp = all.iter().find(|s| s.id == "ow-fakedsplit-tcp").unwrap().clone();
        let host_fake = all.iter().find(|s| s.id == "ow-hostfakesplit").unwrap().clone();

        let probes_core_ok = vec![
            make_probe("probe-youtube", true, 60),
            make_probe("probe-google", true, 40),
            make_probe("probe-discord", true, 70),
            make_probe("probe-cloudflare", true, 30),
            make_probe("probe-steam", false, 0),
            make_probe("probe-epic", false, 0),
        ];
        let probes_yt_broken = vec![
            make_probe("probe-youtube", false, 0),
            make_probe("probe-google", true, 40),
            make_probe("probe-discord", true, 70),
            make_probe("probe-cloudflare", true, 30),
            make_probe("probe-steam", true, 50),
            make_probe("probe-epic", true, 50),
        ];
        let prio_core = compute_priority_metrics_from_probes(&probes_core_ok);
        let prio_broken_yt = compute_priority_metrics_from_probes(&probes_yt_broken);
        assert!(prio_core.weighted_score > prio_broken_yt.weighted_score);

        let best_broken_yt = Some(BestCandidate {
            strategy: hybrid.clone(),
            score: 83,
            priority: prio_broken_yt,
            avg_latency: Some(48),
            display_ping_ms: Some(48),
        });
        assert!(is_better(&hybrid, 66, prio_core, Some(50), &best_broken_yt));

        let prio_fast = PriorityMetrics {
            weighted_score: 1000,
            core_ok_count: 4,
            core_latency_ms: 40,
        };
        let prio_slightly_slower = PriorityMetrics {
            weighted_score: 1000,
            core_ok_count: 4,
            core_latency_ms: 65,
        };
        let best_hybrid = Some(BestCandidate {
            strategy: hybrid.clone(),
            score: 100,
            priority: prio_fast,
            avg_latency: Some(40),
            display_ping_ms: Some(40),
        });
        assert!(is_better(
            &stable_tcp,
            100,
            prio_slightly_slower,
            Some(65),
            &best_hybrid
        ));

        let prio_26 = PriorityMetrics {
            weighted_score: 1000,
            core_ok_count: 4,
            core_latency_ms: 26,
        };
        let prio_27 = PriorityMetrics {
            weighted_score: 1000,
            core_ok_count: 4,
            core_latency_ms: 27,
        };
        let best_hybrid_27 = Some(BestCandidate {
            strategy: hybrid,
            score: 100,
            priority: prio_27,
            avg_latency: Some(27),
            display_ping_ms: Some(27),
        });
        assert!(!is_better(&host_fake, 100, prio_26, Some(26), &best_hybrid_27));
    }

    #[test]
    fn rescue_route_overrides_skip_working_services_and_prefer_stable_tiers() {
        let all = default_strategies();
        let stable_yt = ServiceOverrideCandidate {
            id: "ow-fakedsplit-tcp".to_string(),
            name: "OpenWay Стабильный TCP".to_string(),
            tier: 5,
            latency_ms: 80,
        };
        let fragile_yt = ServiceOverrideCandidate {
            id: "ow-hostfakesplit".to_string(),
            name: "OpenWay Подмена хоста".to_string(),
            tier: 1,
            latency_ms: 45,
        };

        assert!(!is_better_service_override(
            fragile_yt.tier,
            fragile_yt.latency_ms,
            &Some(stable_yt.clone())
        ));
        assert!(is_better_service_override(
            stable_yt.tier,
            stable_yt.latency_ms,
            &Some(fragile_yt)
        ));

        let none_needed = build_rescue_route_overrides(
            "ow-fakedsplit-ts",
            (true, Some(&stable_yt)),
            (true, None),
            (true, None),
            (true, None),
            &all,
        );
        assert!(none_needed.is_empty());

        let rescue_yt = build_rescue_route_overrides(
            "ow-fakedsplit-ts",
            (false, Some(&stable_yt)),
            (true, None),
            (true, None),
            (true, None),
            &all,
        );
        assert_eq!(rescue_yt.len(), 1);
        assert_eq!(rescue_yt[0].service_key, "youtube");
        assert_eq!(rescue_yt[0].strategy_id, "ow-fakedsplit-tcp");

        let stable_cf = ServiceOverrideCandidate {
            id: "ow-md5sig".to_string(),
            name: "OpenWay Защищённый".to_string(),
            tier: 4,
            latency_ms: 60,
        };
        let rescue_cf = build_rescue_route_overrides(
            "ow-fakedsplit-ts",
            (true, None),
            (true, None),
            (false, Some(&stable_cf)),
            (true, None),
            &all,
        );
        assert_eq!(rescue_cf.len(), 1);
        assert_eq!(rescue_cf[0].service_key, "cloudflare");
        assert_eq!(rescue_cf[0].strategy_id, "ow-md5sig");

        let stable_sp = ServiceOverrideCandidate {
            id: "ow-fakedsplit-tcp".to_string(),
            name: "OpenWay Стабильный TCP".to_string(),
            tier: 5,
            latency_ms: 75,
        };
        let rescue_sp = build_rescue_route_overrides(
            "ow-fakedsplit-ts",
            (true, None),
            (true, None),
            (true, None),
            (false, Some(&stable_sp)),
            &all,
        );
        assert_eq!(rescue_sp.len(), 1);
        assert_eq!(rescue_sp[0].service_key, "spotify");
        assert_eq!(rescue_sp[0].strategy_id, "ow-fakedsplit-tcp");
    }

    #[test]
    fn gcp_risky_strategies_are_demoted_and_service_tune_order_is_safe() {
        let all = default_strategies();
        let turbo = all.iter().find(|s| s.id == "ow-turbo-disorder").unwrap();
        let seq2 = all.iter().find(|s| s.id == "ow-fakedsplit-seq2").unwrap();
        let tcp = all.iter().find(|s| s.id == "ow-fakedsplit-tcp").unwrap();
        let d2 = all.iter().find(|s| s.id == "ow-disorder2").unwrap();

        assert!(strategy_has_risky_gcp_fooling(turbo));
        assert!(strategy_has_risky_gcp_fooling(seq2));
        assert!(!strategy_has_risky_gcp_fooling(tcp));
        assert!(!strategy_has_risky_gcp_fooling(d2));
        assert_eq!(strategy_stability_tier(turbo), 1);
        assert_eq!(strategy_stability_tier(seq2), 1);
        assert_eq!(strategy_stability_tier(tcp), 5);
        assert_eq!(strategy_stability_tier(d2), 5);

        let yt_cands = build_service_tune_candidates(&all, "ow-fakedsplit-ts", "youtube");
        assert!(!yt_cands.iter().any(|s| s.id == "ow-fakedsplit-ts"));
        assert!(!yt_cands.iter().any(|s| s.syndata_enabled));
        assert_eq!(yt_cands[0].id, "ow-disorder2");
        assert_eq!(yt_cands[1].id, "ow-fakedsplit-tcp");

        let pos = |id: &str| yt_cands.iter().position(|s| s.id == id).unwrap();
        assert!(pos("ow-fakedsplit-tcp") < pos("ow-turbo-disorder"));
        assert!(pos("ow-fakedsplit-tcp") < pos("ow-fakedsplit-seq2"));
        assert!(pos("ow-turbo-disorder") < pos("ow-tlsrec"));
        assert!(pos("ow-fakedsplit-seq2") < pos("ow-oob"));
    }

    #[test]
    fn extract_service_results_maps_supported_probes_and_clears_failed_latency() {
        let mut yt = make_probe("probe-youtube", true, 120);
        yt.tcp_rtt_ms = Some(24);
        let mut failed_sp = make_probe("probe-spotify", false, 99);
        failed_sp.latency_ms = Some(99);
        let probes = vec![
            yt,
            make_probe("probe-discord", true, 31),
            make_probe("probe-cloudflare", false, 0),
            failed_sp,
            make_probe("probe-google", true, 15),
            make_probe("probe-roblox", true, 80),
        ];

        let map = extract_service_results_from_probes(&probes);
        assert_eq!(map.len(), 4);
        assert_eq!(
            map.get("youtube"),
            Some(&ServiceStrategyCheck {
                reachable: true,
                latency_ms: Some(24),
            })
        );
        assert_eq!(
            map.get("discord"),
            Some(&ServiceStrategyCheck {
                reachable: true,
                latency_ms: Some(31),
            })
        );
        assert_eq!(
            map.get("cloudflare"),
            Some(&ServiceStrategyCheck {
                reachable: false,
                latency_ms: None,
            })
        );
        assert_eq!(
            map.get("spotify"),
            Some(&ServiceStrategyCheck {
                reachable: false,
                latency_ms: None,
            })
        );
        assert!(!map.contains_key("google"));
        assert!(!map.contains_key("roblox"));
    }

    #[test]
    fn diverse_finalists_prefer_distinct_niches_before_same_niche_clones() {
        let all = default_strategies();
        let fs1 = all.iter().find(|s| s.id == "ow-fakedsplit-ts").unwrap().clone();
        let fs2 = all.iter().find(|s| s.id == "ow-fakedsplit-tcp").unwrap().clone();
        let fs3 = all.iter().find(|s| s.id == "ow-fakeddisorder-ts").unwrap().clone();
        let seqovl = all.iter().find(|s| s.id == "ow-fake-seqovl-ts").unwrap().clone();
        let md5 = all.iter().find(|s| s.id == "ow-md5sig").unwrap().clone();

        let prio = PriorityMetrics {
            weighted_score: 1000,
            core_ok_count: 4,
            core_latency_ms: 40,
        };
        let mk = |s: StrategyProfile, lat: u64| BestCandidate {
            strategy: s,
            score: 100,
            priority: prio,
            avg_latency: Some(lat),
            display_ping_ms: Some(lat),
        };
        let pool = vec![
            mk(fs1, 30),
            mk(fs2, 32),
            mk(fs3, 34),
            mk(seqovl, 40),
            mk(md5, 45),
        ];

        let finalists = select_diverse_finalists(&pool, 100, 3);
        let ids: Vec<&str> = finalists.iter().map(|f| f.strategy.id.as_str()).collect();
        assert_eq!(ids, vec!["ow-fakedsplit-ts", "ow-fake-seqovl-ts", "ow-md5sig"]);
    }

    #[test]
    fn confirmation_round_penalizes_flaky_strategy_and_keeps_consistent_winner() {
        let all = default_strategies();
        let stable = all.iter().find(|s| s.id == "ow-fakedsplit-tcp").unwrap().clone();
        let flaky = all.iter().find(|s| s.id == "ow-fakedsplit-ts").unwrap().clone();

        let p1_ok = PriorityMetrics {
            weighted_score: 1000,
            core_ok_count: 4,
            core_latency_ms: 45,
        };
        let p2_flaky = PriorityMetrics {
            weighted_score: 600,
            core_ok_count: 2,
            core_latency_ms: 70,
        };

        let first_flaky = BestCandidate {
            strategy: flaky.clone(),
            score: 100,
            priority: p1_ok,
            avg_latency: Some(45),
            display_ping_ms: Some(45),
        };
        let first_stable = BestCandidate {
            strategy: stable.clone(),
            score: 100,
            priority: p1_ok,
            avg_latency: Some(55),
            display_ping_ms: Some(55),
        };

        let (f_score, f_prio, f_lat, _) =
            combine_confirmation_metrics(&first_flaky, 60, p2_flaky, Some(70), Some(70));
        let (s_score, s_prio, s_lat, _) =
            combine_confirmation_metrics(&first_stable, 100, p1_ok, Some(50), Some(50));

        assert_eq!(f_score, 80);
        assert_eq!(s_score, 100);
        let flaky_confirmed = Some(BestCandidate {
            strategy: flaky,
            score: f_score,
            priority: f_prio,
            avg_latency: f_lat,
            display_ping_ms: f_lat,
        });
        assert!(is_better(&stable, s_score, s_prio, s_lat, &flaky_confirmed));
    }

    #[test]
    fn synth_candidates_include_valid_fakeddisorder_seqovl_and_mobile_variants() {
        let cands = build_isp_synthesis_candidates();
        let fd13 = cands
            .iter()
            .find(|s| s.tcp_method == TcpDesyncMethod::FakedDisorder && s.seqovl_len > 0)
            .expect("valid FakedDisorder seqovl candidate expected");
        assert!(fd13.seqovl_len <= 64);
        assert!(!fd13.split_positions.iter().any(|p| p == "1"));
        assert!(cands.iter().any(|s| s.nofake4 && s.udp_len_pad == 32 && s.quic_upgrade));
    }

    #[test]
    fn classify_stream_stall_detects_16_to_40kb_freeze_window() {
        assert_eq!(classify_stream_stall(0), "stream_interrupted");
        assert_eq!(classify_stream_stall(8_192), "stream_interrupted");
        assert_eq!(classify_stream_stall(15_701), "stream_stalled_16kb");
        assert_eq!(classify_stream_stall(16_384), "stream_stalled_16kb");
        assert_eq!(classify_stream_stall(25_468), "stream_stalled_16kb");
        assert_eq!(classify_stream_stall(40_960), "stream_stalled_16kb");
    }

    #[test]
    fn targeted_mutations_emit_valid_novel_single_knob_variants() {
        let all = default_strategies();
        let parent = all
            .iter()
            .find(|s| s.id == "ow-fakedsplit-ts")
            .unwrap()
            .clone();
        let mut tested = std::collections::HashSet::new();
        tested.insert(strategy_structural_key(&parent));

        let muts = build_targeted_mutations(std::slice::from_ref(&parent), &tested, 10);
        assert!(!muts.is_empty());
        assert!(muts.len() <= 10);

        let mut unique_keys = std::collections::HashSet::new();
        for m in &muts {
            let k = strategy_structural_key(m);
            assert!(!tested.contains(&k));
            assert!(unique_keys.insert(k));
            assert!(m.auto_generated);
            assert!(!m.builtin);
        }

        let fake_only = all.iter().find(|s| s.id == "ow-fake-only-ts").unwrap().clone();
        let mut fo_tested = std::collections::HashSet::new();
        fo_tested.insert(strategy_structural_key(&fake_only));
        let fo_muts = build_targeted_mutations(std::slice::from_ref(&fake_only), &fo_tested, 8);
        assert!(fo_muts.iter().all(|m| m.split_positions == fake_only.split_positions));
    }

    #[test]
    fn extract_ggc_host_handles_multibyte_utf8_prefix() {
        let html = "Привет — «rr3---sn-example.googlevideo.com» тест";
        assert_eq!(
            extract_ggc_host_from_html(html).as_deref(),
            Some("rr3---sn-example.googlevideo.com")
        );
        assert_eq!(extract_ggc_host_from_html("Доступ ограничен — .googlevideo.com"), None);
    }

    #[test]
    fn summarize_probe_batch_computes_exact_score_and_latency_for_active_targets() {
        let probes = vec![
            make_probe("probe-youtube", true, 23),
            make_probe("probe-google", true, 16),
            make_probe("probe-cloudflare", true, 18),
            make_probe("probe-spotify", true, 109),
            make_probe("probe-roblox", true, 108),
        ];
        let (score, avg_ttfb, ping) = summarize_probe_batch(&probes);
        assert_eq!(score, 100);
        assert!(avg_ttfb.is_some());
        assert_eq!(ping, avg_ttfb);

        let mut partial = probes.clone();
        partial[0].reachable = false;
        partial[0].latency_ms = None;
        let (p_score, _, _) = summarize_probe_batch(&partial);
        assert_eq!(p_score, 80);
    }
}
