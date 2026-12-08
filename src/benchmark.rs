use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const FALLBACK_YOUTUBE_GGC_URL: &str = "https://rr2---sn-4g5ednsz.googlevideo.com/generate_204";
const ROTATION_FAKE_SNIS: &[&str] = &["max.ru", "sferum.ru", "ozon.ru", "gosuslugi.ru"];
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
            .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
            .map(|i| i + 1)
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

async fn discover_youtube_ggc_url(client: &reqwest::Client) -> String {
    let cache = YOUTUBE_GGC_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, url)) = guard.as_ref() {
            if ts.elapsed() < Duration::from_secs(600) {
                return url.clone();
            }
        }
    }

    let fetched = tokio::time::timeout(
        Duration::from_millis(2500),
        client
            .get("https://www.youtube.com/watch?v=jNQXAC9IVRw")
            .send(),
    )
    .await;

    if let Ok(Ok(resp)) = fetched {
        if let Ok(Ok(body)) = tokio::time::timeout(Duration::from_millis(2000), resp.text()).await {
            if let Some(host) = extract_ggc_host_from_html(&body) {
                let url = format!("https://{host}/generate_204");
                if let Ok(mut guard) = cache.lock() {
                    *guard = Some((Instant::now(), url.clone()));
                }
                return url;
            }
        }
    }

    FALLBACK_YOUTUBE_GGC_URL.to_string()
}

#[cfg(windows)]
fn flush_windows_dns_quiet() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new("ipconfig")
        .args(["/flushdns"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(not(windows))]
fn flush_windows_dns_quiet() {}

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tokio::net::TcpStream;

use crate::config::{
    parse_site_input, AppConfig, FoolingMode, ProbeTarget, QuicMode, ServiceRouteOverride,
    SiteListKind, StrategyProfile, TcpDesyncMethod, UserSiteEntry,
};
use crate::ecosystem::{is_english, loc};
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

async fn measure_tcp_rtt(url: &str) -> Option<u64> {
    let host = extract_url_host(url)?;
    let port = if url.starts_with("http://") { 80u16 } else { 443u16 };
    let addrs = tokio::time::timeout(
        Duration::from_millis(800),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .ok()?
    .ok()?;

    let target_addr: SocketAddr = addrs
        .into_iter()
        .find(|a| a.is_ipv4())?;

    let started = Instant::now();
    match tokio::time::timeout(Duration::from_millis(1500), TcpStream::connect(target_addr)).await {
        Ok(Ok(_stream)) => Some((started.elapsed().as_millis() as u64).max(1)),
        _ => None,
    }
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

async fn probe_single_url(
    client: &reqwest::Client,
    url: &str,
) -> Result<(u16, u64), String> {
    let started = Instant::now();
    let first = client
        .get(url)
        .header("Range", "bytes=0-24575")
        .send()
        .await;
    let resp_res = match first {
        Ok(resp) => Ok(resp),
        Err(_) => {
            tokio::time::sleep(Duration::from_millis(50)).await;
            client.get(url).send().await
        }
    };

    match resp_res {
        Ok(mut resp) => {
            let code = resp.status().as_u16();
            let ttfb_ms = (started.elapsed().as_millis() as u64).max(1);
            let mut stream_ok = true;
            let mut read_bytes = 0usize;
            while read_bytes < 24_576 {
                match tokio::time::timeout(Duration::from_millis(2500), resp.chunk()).await {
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
                Err("stream_interrupted".to_string())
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

pub async fn probe_services(targets: &[ProbeTarget]) -> Vec<ServiceProbeResult> {
    probe_services_inner(targets, true).await
}

async fn probe_services_inner(
    targets: &[ProbeTarget],
    use_true_rtt: bool,
) -> Vec<ServiceProbeResult> {
    let client = match reqwest::Client::builder()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .http1_only()
        .timeout(Duration::from_secs(4))
        .connect_timeout(Duration::from_secs(3))
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
    {
        Ok(c) => c,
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
    };

    let active_targets: Vec<ProbeTarget> = targets.iter().filter(|t| t.enabled).cloned().collect();
    let yt_ggc_url = if active_targets.iter().any(|t| t.id == "probe-youtube") {
        Some(discover_youtube_ggc_url(&client).await)
    } else {
        None
    };
    let mut handles = Vec::with_capacity(active_targets.len());

    for target in active_targets {
        let client_c = client.clone();
        let extra_ggc = if target.id == "probe-youtube" {
            yt_ggc_url.clone()
        } else {
            None
        };
        handles.push(tokio::spawn(async move {
            let mut urls = Vec::with_capacity(1 + target.extra_urls.len() + 1);
            urls.push(target.url.clone());
            urls.extend(target.extra_urls.iter().cloned());
            if let Some(ggc) = extra_ggc {
                if !urls.iter().any(|u| u == &ggc) {
                    urls.push(ggc);
                }
            }

            let mut sub_handles = Vec::with_capacity(urls.len());
            for u in urls {
                let cc = client_c.clone();
                sub_handles.push(tokio::spawn(async move { probe_single_url(&cc, &u).await }));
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
                let tcp_rtt = measure_tcp_rtt(&target.url).await;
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
    repeats: u8,
    sni: &'a str,
    bad_seq_delta: i32,
    zero4: bool,
    seqovl_len: u16,
    dupsid: bool,
    ip_id_zero: bool,
    quic: QuicMode,
}

fn build_isp_synthesis_candidates() -> Vec<StrategyProfile> {
    let specs: &[SynthSpec<'_>] = &[
        SynthSpec {
            name: "1",
            method: TcpDesyncMethod::HostFakeSplit,
            splits: &[],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            repeats: 4,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 0,
            dupsid: false,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "2",
            method: TcpDesyncMethod::HostFakeSplit,
            splits: &[],
            fooling: &[FoolingMode::BadTs, FoolingMode::Md5Sig],
            ttl: 5,
            repeats: 4,
            sni: "ozon.ru",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 0,
            dupsid: false,
            ip_id_zero: true,
            quic: QuicMode::Desync,
        },
        SynthSpec {
            name: "3",
            method: TcpDesyncMethod::HostFakeSplit,
            splits: &["midsld-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            repeats: 4,
            sni: "www.google.com",
            bad_seq_delta: 2,
            zero4: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "4",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            repeats: 8,
            sni: "www.google.com",
            bad_seq_delta: 10_000_000,
            zero4: false,
            seqovl_len: 681,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "5",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["1", "sld", "sld+3", "endhost-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 1000,
            zero4: true,
            seqovl_len: 600,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "6",
            method: TcpDesyncMethod::FakeSeqOvl,
            splits: &["sld", "sld+3", "endhost-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: -10_000,
            zero4: true,
            seqovl_len: 600,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "7",
            method: TcpDesyncMethod::FakeOnly,
            splits: &[],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 2,
            zero4: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "8",
            method: TcpDesyncMethod::SeqOvlSplit,
            splits: &["2", "sld+2", "midsld+2", "endhost-3"],
            fooling: &[],
            ttl: 5,
            repeats: 0,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 600,
            dupsid: false,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "9",
            method: TcpDesyncMethod::FakedSplit,
            splits: &["1", "midsld"],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "10",
            method: TcpDesyncMethod::FakeTlsRecSplit,
            splits: &["midsld"],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            repeats: 4,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "11",
            method: TcpDesyncMethod::FakeMultiSplit,
            splits: &["1", "sniext", "midsld"],
            fooling: &[FoolingMode::BadSum],
            ttl: 6,
            repeats: 2,
            sni: "www.gosuslugi.ru",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 0,
            dupsid: false,
            ip_id_zero: false,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "12",
            method: TcpDesyncMethod::FakeMultiDisorder,
            splits: &["1", "midsld"],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 4,
            repeats: 3,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: false,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "13",
            method: TcpDesyncMethod::FakedDisorder,
            splits: &["1", "sld+1", "midsld+1"],
            fooling: &[FoolingMode::BadTs],
            ttl: 5,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 620,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::Desync,
        },
        SynthSpec {
            name: "14",
            method: TcpDesyncMethod::FakedDisorder,
            splits: &["1", "sld+2", "midsld-1"],
            fooling: &[FoolingMode::BadSeq, FoolingMode::BadAck],
            ttl: 5,
            repeats: 6,
            sni: "www.google.com",
            bad_seq_delta: 2,
            zero4: true,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "15",
            method: TcpDesyncMethod::FakedDisorder,
            splits: &["2", "midsld"],
            fooling: &[FoolingMode::AutoTtl],
            ttl: 4,
            repeats: 5,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 0,
            dupsid: true,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
        },
        SynthSpec {
            name: "16",
            method: TcpDesyncMethod::Disorder2,
            splits: &["1", "sld+1", "midsld+1"],
            fooling: &[],
            ttl: 5,
            repeats: 0,
            sni: "www.google.com",
            bad_seq_delta: 0,
            zero4: false,
            seqovl_len: 681,
            dupsid: false,
            ip_id_zero: true,
            quic: QuicMode::DropFallbackTcp,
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
            source_id: None,
            tcp_method: s.method,
            split_positions: s.splits.iter().map(|v| (*v).to_string()).collect(),
            fooling: s.fooling.to_vec(),
            fake_ttl: s.ttl,
            auto_ttl_delta: 2,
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
            seqovl_len: s.seqovl_len,
            dupsid: s.dupsid,
            syndata_enabled: false,
            quic_override: Some(s.quic),
            route_overrides: Vec::new(),
            last_score: None,
            last_latency_ms: None,
        })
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

async fn evaluate_strategy(
    engine: &Arc<EngineBridge>,
    cfg: &AppConfig,
    strat: &StrategyProfile,
    targets: &[ProbeTarget],
) -> Result<(u8, usize, usize, Option<u64>, Option<u64>, Vec<ServiceProbeResult>), String> {
    engine.hot_swap_strategy(cfg, strat.clone())?;
    tokio::time::sleep(Duration::from_millis(45)).await;

    let probes = probe_services_inner(targets, false).await;
    let total = probes.len().max(1);
    let reachable_count = probes.iter().filter(|p| p.reachable).count();
    let score = ((reachable_count * 100) / total) as u8;

    let mut ttfb_vals: Vec<u64> = probes.iter().filter_map(|p| p.latency_ms).collect();
    let avg_ttfb = trimmed_mean(&mut ttfb_vals);

    let mut tcp_vals: Vec<u64> = probes.iter().filter_map(|p| p.tcp_rtt_ms).collect();
    let display_tcp_ping = trimmed_mean(&mut tcp_vals).or(avg_ttfb);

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
        source_id: None,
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
        seqovl_len: 0,
        dupsid: true,
        syndata_enabled: false,
        quic_override: Some(QuicMode::DropFallbackTcp),
        route_overrides: Vec::new(),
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
                Duration::from_millis(900),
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
    let client = reqwest::Client::builder()
        .local_address(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        .http1_only()
        .timeout(Duration::from_millis(850))
        .connect_timeout(Duration::from_millis(750))
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
        .ok()?;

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
    let total_steps = 5usize;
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

pub async fn run_strategy_benchmark(
    app: &AppHandle,
    engine: Arc<EngineBridge>,
    cfg: &mut AppConfig,
) -> Result<BenchmarkSummary, String> {
    let targets: Vec<ProbeTarget> = cfg
        .probe_targets
        .iter()
        .filter(|t| t.enabled)
        .cloned()
        .collect();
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

    if let Some(first_strat) = base_strategies.first() {
        engine.hot_swap_strategy(&bench_cfg, first_strat.clone())?;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    clear_youtube_ggc_cache();
    let _ = tokio::task::spawn_blocking(flush_windows_dns_quiet).await;
    warmup_probe_dns(&targets).await;

    let mut synth_candidates = build_isp_synthesis_candidates();

    if let Some((tspu_ttl, cal_delta)) =
        probe_tspu_ttl_distance(app, &engine, &bench_cfg, &targets).await
    {
        for s in &mut base_strategies {
            apply_calibrated_ttl(s, tspu_ttl, cal_delta);
        }
        for s in &mut synth_candidates {
            apply_calibrated_ttl(s, tspu_ttl, cal_delta);
        }
        if let Some(auto_slot) = cfg.strategies.iter_mut().find(|s| s.id == "ow-autottl") {
            apply_calibrated_ttl(auto_slot, tspu_ttl, cal_delta);
        }
    }

    let was_running = engine.is_running();
    let mut results = Vec::new();
    let mut best_profile: Option<BestCandidate> = None;
    let mut best_fake_profile: Option<BestCandidate> = None;
    let mut winner_yt_lat: Option<u64> = None;
    let mut winner_dc_lat: Option<u64> = None;
    let mut best_youtube: Option<(String, String, u64)> = None; // (id, name, latency_ms)
    let mut best_discord: Option<(String, String, u64)> = None;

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
    for (idx, strat) in base_strategies.iter().enumerate() {
        let (score, reachable_count, total_count, avg_latency, display_ping, probes) =
            evaluate_strategy(&engine, &bench_cfg, strat, &targets)
                .await
                .inspect_err(|_| {
                    let _ = engine.stop();
                })?;

        if let Some(slot) = cfg.strategies.iter_mut().find(|s| s.id == strat.id) {
            slot.last_score = Some(score);
            slot.last_latency_ms = display_ping;
        }

        let yt_eval = evaluate_service_subset(&probes, &["probe-youtube", "probe-google"]);
        let dc_eval = evaluate_service_subset(&probes, &["probe-discord"]);

        if let Some((true, lat)) = yt_eval {
            if best_youtube.as_ref().is_none_or(|b| lat < b.2) {
                best_youtube = Some((strat.id.clone(), strat.name.clone(), lat));
            }
        }
        if strat.tcp_method != TcpDesyncMethod::SeqOvlSplit
            && !strat.tcp_method.uses_tlsrec()
        {
            if let Some((true, lat)) = dc_eval {
                if best_discord.as_ref().is_none_or(|b| lat < b.2) {
                    best_discord = Some((strat.id.clone(), strat.name.clone(), lat));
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

        let priority_key = compute_priority_metrics(yt_eval, dc_eval);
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
                evaluate_strategy(&engine, &bench_cfg, cand, &targets)
                    .await
                    .inspect_err(|_| {
                        let _ = engine.stop();
                    })?;

            let yt_eval = evaluate_service_subset(&probes, &["probe-youtube", "probe-google"]);
            let dc_eval = evaluate_service_subset(&probes, &["probe-discord"]);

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

            let priority_key = compute_priority_metrics(yt_eval, dc_eval);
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
                        evaluate_strategy(&engine, &bench_cfg, cand, &targets)
                            .await
                            .inspect_err(|_| {
                                let _ = engine.stop();
                            })?;

                    let yt_eval =
                        evaluate_service_subset(&probes, &["probe-youtube", "probe-google"]);
                    let dc_eval = evaluate_service_subset(&probes, &["probe-discord"]);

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

                    let priority_key = compute_priority_metrics(yt_eval, dc_eval);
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
                    }
                    if score == 100 {
                        break;
                    }
                }
            }
        }
    }

    engine.stop();
    cfg.first_run_tuned = true;

    let mut synthesized_profile = false;
    let (best_id, best_name, best_score) = if let Some(best) =
        best_profile.filter(|b| b.score > 0)
    {
        let mut winner = best.strategy;
        let score = best.score;
        let latency = best.display_ping_ms.or(best.avg_latency);
        synthesized_profile = true;
        let winner_orig_id = winner.id.clone();

        let mut route_overrides = Vec::new();
        if let Some((yt_id, yt_name, yt_lat)) = best_youtube {
            let worth_override = match winner_yt_lat {
                None => true,
                Some(w_lat) => yt_lat.saturating_add(30) < w_lat,
            };
            if worth_override
                && yt_id != winner_orig_id
                && cfg.strategies.iter().any(|s| s.id == yt_id)
            {
                route_overrides.push(ServiceRouteOverride {
                    service_key: "youtube".to_string(),
                    strategy_id: yt_id,
                    strategy_name: yt_name,
                });
            }
        }
        if let Some((dc_id, dc_name, dc_lat)) = best_discord {
            let worth_override = match winner_dc_lat {
                None => true,
                Some(w_lat) => dc_lat.saturating_add(30) < w_lat,
            };
            if worth_override
                && dc_id != winner_orig_id
                && cfg.strategies.iter().any(|s| s.id == dc_id)
            {
                route_overrides.push(ServiceRouteOverride {
                    service_key: "discord".to_string(),
                    strategy_id: dc_id,
                    strategy_name: dc_name,
                });
            }
        }

        winner.id = "ow-auto-isp".to_string();
        winner.name = loc("Авто-профиль (мой провайдер)", "Auto-profile (my ISP)").to_string();
        winner.description = loc(
            "Автоматически подобран для вашего провайдера",
            "Automatically tuned for your ISP",
        )
        .to_string();
        winner.auto_generated = true;
        winner.builtin = false;
        winner.source_id = None;
        winner.route_overrides = route_overrides;
        winner.last_score = Some(score);
        winner.last_latency_ms = latency;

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
        engine.push_log(
            "warn",
            loc(
                "Автоподбор завершён: доступ к проверяемым сервисам не восстановлен – проверьте настройки DNS во вкладке «Диагностика»",
                "Auto-tuning finished: target services remain unreachable – check DNS settings in the Diagnostics tab",
            ),
        );
        if was_running {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PriorityMetrics {
    core_ok_count: u8,
    core_latency_ms: u64,
}

#[derive(Debug, Clone)]
struct BestCandidate {
    strategy: StrategyProfile,
    score: u8,
    priority: PriorityMetrics,
    avg_latency: Option<u64>,
    display_ping_ms: Option<u64>,
}

fn compute_priority_metrics(
    yt_eval: Option<(bool, u64)>,
    dc_eval: Option<(bool, u64)>,
) -> PriorityMetrics {
    let mut ok_count = 0u8;
    let mut lat_sum = 0u64;
    let mut lat_count = 0u64;

    if let Some((ok, lat)) = dc_eval {
        if ok {
            ok_count += 1;
            if lat < u64::MAX {
                lat_sum = lat_sum.saturating_add(lat);
                lat_count += 1;
            }
        }
    }
    if let Some((ok, lat)) = yt_eval {
        if ok {
            ok_count += 1;
            if lat < u64::MAX {
                lat_sum = lat_sum.saturating_add(lat);
                lat_count += 1;
            }
        }
    }

    let core_latency_ms = if lat_count > 0 {
        lat_sum / lat_count
    } else {
        u64::MAX
    };

    PriorityMetrics {
        core_ok_count: ok_count,
        core_latency_ms,
    }
}

fn strategy_stability_tier(strategy: &StrategyProfile) -> u8 {
    if strategy.syndata_enabled {
        return 1;
    }
    match strategy.tcp_method {
        TcpDesyncMethod::FakedSplit => 4,
        TcpDesyncMethod::FakedDisorder
        | TcpDesyncMethod::FakeSeqOvl
        | TcpDesyncMethod::SeqOvlSplit
        | TcpDesyncMethod::FakeSplit
        | TcpDesyncMethod::FakeMultiSplit
        | TcpDesyncMethod::FakeDisorder
        | TcpDesyncMethod::FakeMultiDisorder => 3,
        TcpDesyncMethod::Split
        | TcpDesyncMethod::MultiSplit
        | TcpDesyncMethod::Disorder
        | TcpDesyncMethod::Disorder2
        | TcpDesyncMethod::MultiDisorder
        | TcpDesyncMethod::FakeOnly
        | TcpDesyncMethod::TlsRecSplit
        | TcpDesyncMethod::FakeTlsRecSplit => 2,
        TcpDesyncMethod::HostFakeSplit => 1,
    }
}

const STABILITY_LATENCY_MARGIN_MS: u64 = 60;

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
        for true_hop in 2u8..=8u8 {
            let found = bisect_tspu_hop_ttl(|ttl| async move { ttl >= true_hop && ttl < 10 }).await;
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
        assert_eq!(snis, vec!["max.ru", "sferum.ru", "ozon.ru", "gosuslugi.ru"]);

        base.fake_sni = "ozon.ru".to_string();
        let cands2 = build_sni_rotation_candidates(&base);
        let snis2: Vec<&str> = cands2.iter().map(|c| c.fake_sni.as_str()).collect();
        assert_eq!(snis2, vec!["max.ru", "sferum.ru", "gosuslugi.ru"]);
    }

    #[test]
    fn tie_breaker_prioritizes_discord_and_youtube_before_overall_latency() {
        let strat = default_strategies().into_iter().next().unwrap();
        let prio_a = compute_priority_metrics(Some((true, 200)), Some((true, 240)));
        let best_a = Some(BestCandidate {
            strategy: strat.clone(),
            score: 100,
            priority: prio_a,
            avg_latency: Some(110),
            display_ping_ms: Some(25),
        });

        let prio_b = compute_priority_metrics(Some((true, 90)), Some((true, 100)));
        assert!(is_better(&strat, 100, prio_b, Some(140), &best_a));

        let best_b = Some(BestCandidate {
            strategy: strat.clone(),
            score: 100,
            priority: prio_b,
            avg_latency: Some(140),
            display_ping_ms: Some(30),
        });
        assert!(is_better(&strat, 100, prio_b, Some(120), &best_b));
        assert!(!is_better(&strat, 100, prio_b, Some(160), &best_b));

        let mut host_fake = strat.clone();
        host_fake.id = "ow-hostfakesplit".to_string();
        host_fake.tcp_method = TcpDesyncMethod::HostFakeSplit;
        let prio_hybrid = compute_priority_metrics(Some((true, 27)), Some((true, 27)));
        let prio_hostfake = compute_priority_metrics(Some((true, 26)), Some((true, 26)));

        let best_hybrid = Some(BestCandidate {
            strategy: strat.clone(),
            score: 100,
            priority: prio_hybrid,
            avg_latency: Some(27),
            display_ping_ms: Some(27),
        });
        assert!(!is_better(
            &host_fake,
            100,
            prio_hostfake,
            Some(26),
            &best_hybrid
        ));

        let best_hostfake = Some(BestCandidate {
            strategy: host_fake.clone(),
            score: 100,
            priority: prio_hostfake,
            avg_latency: Some(26),
            display_ping_ms: Some(26),
        });
        assert!(is_better(
            &strat,
            100,
            prio_hybrid,
            Some(27),
            &best_hostfake
        ));

        let best_hybrid_90 = Some(BestCandidate {
            strategy: strat,
            score: 90,
            priority: prio_hybrid,
            avg_latency: Some(27),
            display_ping_ms: Some(27),
        });
        assert!(is_better(
            &host_fake,
            100,
            prio_hostfake,
            Some(26),
            &best_hybrid_90
        ));
    }
}
