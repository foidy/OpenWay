pub mod desync;
pub mod doh;
pub mod fast_hash;
pub mod hop_cache;
pub mod matcher;
pub mod packet;
pub mod proto;
pub mod quic;
pub mod windivert_ffi;
pub mod youtube_ws;

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use chrono::Local;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Semaphore};

use crate::config::{AppConfig, FilterMode, FoolingMode, QuicMode, SiteListKind, StrategyProfile};
use crate::diagnostics::{
    ensure_windows_tcp_timestamps_enabled, repair_stopped_windivert_service,
};
use crate::driver::{
    ensure_driver_migrated, get_driver_dll_path, verify_installed_driver_integrity,
};
use crate::ecosystem::{is_english, loc};
use crate::engine::desync::{
    apply_tcp_desync_into, apply_tcp_desync_reassembled_into, apply_tcp_syndata_into,
    apply_udp_desync_into, build_udplen_padded_into, DesyncArena, PrebuiltFakes, TlsRecShift,
    UdpDesyncKind,
};
use crate::engine::doh::{
    build_adblock_dns_reply_into, build_dns_query, build_doh_client, build_empty_dns_reply_into,
    build_telegram_smart_dns_reply_into, extract_dns_ips_and_min_ttl, parse_dns_query_into,
    patch_dns_txid_in_place, query_doh_upstream_with_provider, DohCache, DohCircuitBreaker,
    DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_HTTPS, PREWARM_DOH_DOMAINS,
};
use crate::engine::fast_hash::{FastHashMap, FastHashSet};
use crate::engine::hop_cache::{HopCache, HopLookup};
use crate::engine::matcher::{parse_port_ranges, AdBlockMatcher, TrafficMatcher};
use crate::engine::packet::{
    build_icmp_port_unreachable_into, build_tcp_rst_into, build_udp_packet_into,
    build_udp_reply_packet, build_udp_reply_packet_into, parse_packet, parse_tcp_mss_option,
    rewrite_tcp_ack_and_sack_in_place_opts, rewrite_tcp_seq_in_place_opts, ParsedPacket,
    TransportKind, TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use crate::engine::youtube_ws::{is_googlevideo_domain, ClientHelloWsAction, YoutubeWsManager};
use crate::engine::proto::{
    is_discord_or_stun_udp, is_quic_initial, is_tls_client_hello_start, parse_http_request,
    parse_tls_client_hello, scan_sni_extension_bytes, tls_client_hello_expected_len,
};
use crate::engine::quic::{
    parse_quic_initial_sni, split_quic_initial_crypto_frames, QuicSniResult,
};
use crate::engine::windivert_ffi::{
    ip_packet_wire_len, WinDivertAddress, WinDivertApi, WINDIVERT_FLAG_SNIFF,
    WINDIVERT_LAYER_NETWORK, WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE,
    WINDIVERT_PARAM_QUEUE_TIME,
};

const TCP_FLAG_FIN: u8 = 0x01;
const MAX_LOG_ENTRIES: usize = 400;
const MAX_RECENT_DOMAINS: usize = 250;
const PQ_PENDING_TTL: Duration = Duration::from_millis(35);
const PQ_MAX_SEGMENTS: usize = 3;
const TLSREC_FLOW_IDLE_TTL: Duration = Duration::from_secs(120);
const RECV_BATCH_MIN: usize = 8;
const RECV_BATCH_MAX: usize = 64;
const RECV_BATCH_BUF_SIZE: usize = 256 * 1024;
const UDP_RECV_BATCH_MAX: usize = 8;
const UDP_RECV_BUF_SIZE: usize = 32 * 1024;
const CLEAN_RU_IP_TTL: Duration = Duration::from_secs(15 * 60);
const CLEAN_RU_IP_MAX_ENTRIES: usize = 4096;
const CLEAN_RU_IP_MAX_TAINTED: usize = 2048;
const MAX_CONCURRENT_DOH: usize = 32;
const SEND_WARN_LOG_COOLDOWN: Duration = Duration::from_secs(10);

const YOUTUBE_SUFFIXES: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "yt.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "googleapis.com",
    "google.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "youtube-nocookie.com",
    "youtubekids.com",
    "withyoutube.com",
];

const DISCORD_SUFFIXES: &[&str] = &[
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordcdn.com",
    "discord.app",
    "discord.co",
    "discord-attachments-uploads-prd.storage.googleapis.com",
    "cloudflare-ech.com",
    "encryptedsni.com",
];

const SPOTIFY_SUFFIXES: &[&str] = &[
    "spotify.com",
    "scdn.co",
    "spotifycdn.com",
    "spotifycdn.net",
    "audio-ak-spotify-com.akamaized.net",
];

const CLOUDFLARE_SUFFIXES: &[&str] = &[
    "cloudflare.com",
    "cloudflare-dns.com",
    "cloudflareclient.com",
    "cloudflareaccess.com",
    "cloudflareapps.com",
    "cloudflarebolt.com",
    "cloudflareinsights.com",
    "cloudflareok.com",
    "cloudflarepartners.com",
    "cloudflareportal.com",
    "cloudflarepreview.com",
    "cloudflareresolve.com",
    "cloudflaressl.com",
    "cloudflarestatus.com",
    "cloudflarestorage.com",
    "cloudflarestream.com",
    "cloudflaretest.com",
    "workers.dev",
    "pages.dev",
    "1.1.1.1",
    "1.0.0.1",
];

#[inline]
fn is_cloudflare_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            (a == 104 && (16..=31).contains(&b))
                || (a == 172 && (64..=71).contains(&b))
                || (a == 162 && (b == 158 || b == 159))
                || (a == 188 && b == 114 && (96..=111).contains(&c))
                || (a == 198 && b == 41 && c >= 128)
                || (a == 1 && b == 1 && c == 1)
                || (a == 1 && b == 0 && c == 0)
        }
        IpAddr::V6(_) => false,
    }
}

#[inline]
fn matches_any_suffix(domain: &str, suffixes: &[&str]) -> bool {
    for &suf in suffixes {
        if domain == suf
            || (domain.len() > suf.len()
                && domain.ends_with(suf)
                && domain.as_bytes()[domain.len() - suf.len() - 1] == b'.')
        {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub time: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecentDomainEntry {
    pub domain: String,
    pub protocol: String,
    pub desynced: bool,
    pub last_seen: String,
    pub hits: u64,
    #[serde(default)]
    pub dst_ip: String,
    #[serde(default)]
    pub dst_port: u16,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineSnapshot {
    pub running: bool,
    pub active_strategy_id: Option<String>,
    pub active_strategy_name: Option<String>,
    pub uptime_secs: u64,
    pub packets_inspected: u64,
    pub packets_desynced: u64,
    pub active_include_domains: usize,
    pub active_exclude_domains: usize,
    pub adblock_blocked: u64,
    pub adblock_active_rules: usize,
    pub last_error: Option<String>,
}

#[derive(Clone)]
struct CompiledStrategy {
    strategy: StrategyProfile,
    fakes: PrebuiltFakes,
    uses_autottl: bool,
}

impl CompiledStrategy {
    fn compile(strategy: StrategyProfile) -> Self {
        let fakes = PrebuiltFakes::from_strategy(&strategy);
        let uses_autottl = strategy.fooling.contains(&FoolingMode::AutoTtl);
        Self {
            strategy,
            fakes,
            uses_autottl,
        }
    }
}

#[derive(Clone)]
struct ActiveRuntime {
    default_strat: Arc<CompiledStrategy>,
    youtube_strat: Option<Arc<CompiledStrategy>>,
    discord_strat: Option<Arc<CompiledStrategy>>,
    cloudflare_strat: Option<Arc<CompiledStrategy>>,
    spotify_strat: Option<Arc<CompiledStrategy>>,
    matcher: TrafficMatcher,
    adblock: Arc<AdBlockMatcher>,
    effective_quic_mode: QuicMode,
    auto_hostlist_enabled: bool,
    youtube_ws_enabled: bool,
    game_filter_enabled: bool,
    roblox_udp_enabled: bool,
    doh_enabled: bool,
    doh_provider: String,
    syndata_enabled: bool,
}

impl ActiveRuntime {
    fn build(cfg: &AppConfig, strategy: StrategyProfile) -> Self {
        let matcher = TrafficMatcher::from_config(cfg);
        let adblock = Arc::new(AdBlockMatcher::from_config(cfg));
        let effective_quic_mode = cfg.quic_mode;

        let mut youtube_strat = None;
        let mut discord_strat = None;
        let mut cloudflare_strat = None;
        let mut spotify_strat = None;
        for ov in &strategy.route_overrides {
            if let Some(target) = cfg.strategies.iter().find(|s| s.id == ov.strategy_id) {
                match ov.service_key.as_str() {
                    "youtube" => {
                        youtube_strat = Some(Arc::new(CompiledStrategy::compile(target.clone())));
                    }
                    "discord" => {
                        discord_strat = Some(Arc::new(CompiledStrategy::compile(target.clone())));
                    }
                    "cloudflare" => {
                        cloudflare_strat =
                            Some(Arc::new(CompiledStrategy::compile(target.clone())));
                    }
                    "spotify" => {
                        spotify_strat = Some(Arc::new(CompiledStrategy::compile(target.clone())));
                    }
                    _ => {}
                }
            }
        }

        let syndata_enabled = strategy.syndata_enabled
            || youtube_strat
                .as_ref()
                .is_some_and(|s| s.strategy.syndata_enabled)
            || discord_strat
                .as_ref()
                .is_some_and(|s| s.strategy.syndata_enabled)
            || cloudflare_strat
                .as_ref()
                .is_some_and(|s| s.strategy.syndata_enabled)
            || spotify_strat
                .as_ref()
                .is_some_and(|s| s.strategy.syndata_enabled);

        Self {
            default_strat: Arc::new(CompiledStrategy::compile(strategy)),
            youtube_strat,
            discord_strat,
            cloudflare_strat,
            spotify_strat,
            matcher,
            adblock,
            effective_quic_mode,
            auto_hostlist_enabled: cfg.auto_hostlist_enabled,
            youtube_ws_enabled: cfg.youtube_ws_enabled,
            game_filter_enabled: cfg.game_filter_enabled,
            roblox_udp_enabled: config_needs_roblox_udp(cfg),
            doh_enabled: cfg.doh_enabled,
            doh_provider: cfg.doh_provider.clone(),
            syndata_enabled,
        }
    }

    #[inline]
    fn uses_tlsrec(&self) -> bool {
        self.default_strat.strategy.tcp_method.uses_tlsrec()
            || self
                .youtube_strat
                .as_ref()
                .is_some_and(|s| s.strategy.tcp_method.uses_tlsrec())
            || self
                .discord_strat
                .as_ref()
                .is_some_and(|s| s.strategy.tcp_method.uses_tlsrec())
            || self
                .cloudflare_strat
                .as_ref()
                .is_some_and(|s| s.strategy.tcp_method.uses_tlsrec())
            || self
                .spotify_strat
                .as_ref()
                .is_some_and(|s| s.strategy.tcp_method.uses_tlsrec())
    }

    #[inline]
    fn select_for_domain(&self, domain: &str, dst_ip: IpAddr) -> &CompiledStrategy {
        if let Some(ref dc) = self.discord_strat {
            if matches_any_suffix(domain, DISCORD_SUFFIXES) {
                return dc;
            }
        }
        if let Some(ref yt) = self.youtube_strat {
            if matches_any_suffix(domain, YOUTUBE_SUFFIXES) {
                return yt;
            }
        }
        if let Some(ref sp) = self.spotify_strat {
            if matches_any_suffix(domain, SPOTIFY_SUFFIXES) {
                return sp;
            }
        }
        if let Some(ref cf) = self.cloudflare_strat {
            if matches_any_suffix(domain, CLOUDFLARE_SUFFIXES) || is_cloudflare_ip(dst_ip) {
                return cf;
            }
        }
        &self.default_strat
    }

    #[inline]
    fn select_for_voice(&self) -> &CompiledStrategy {
        self.discord_strat
            .as_deref()
            .unwrap_or(&self.default_strat)
    }
}

#[derive(Clone, Copy)]
struct TlsRecFlowEntry {
    shift: TlsRecShift,
    updated_at: Instant,
}

struct BufferedPqPacket {
    bytes: Vec<u8>,
    addr: WinDivertAddress,
    parsed: ParsedPacket,
}

struct PendingPqAssembly {
    segments: Vec<BufferedPqPacket>,
    expected_total_len: usize,
    accumulated_payload_len: usize,
    expected_next_seq: u32,
    tlsrec_already_shifted: bool,
    created_at: Instant,
}

#[inline]
fn pq_needs_more_segments(
    buffered_segments: usize,
    accumulated_payload_len: usize,
    expected_total_len: usize,
) -> bool {
    buffered_segments < PQ_MAX_SEGMENTS && accumulated_payload_len < expected_total_len
}

struct PqBufferPool {
    free: Vec<Vec<u8>>,
}

impl PqBufferPool {
    const MAX_POOLED: usize = 16;
    const BUF_CAP: usize = 1600;

    fn new() -> Self {
        Self {
            free: Vec::with_capacity(Self::MAX_POOLED),
        }
    }

    #[inline]
    fn alloc_from(&mut self, data: &[u8]) -> Vec<u8> {
        let mut buf = self
            .free
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(Self::BUF_CAP.max(data.len())));
        buf.clear();
        buf.extend_from_slice(data);
        buf
    }

    #[inline]
    fn recycle_assembly(&mut self, mut assembly: PendingPqAssembly) {
        for seg in assembly.segments.drain(..) {
            if self.free.len() < Self::MAX_POOLED && seg.bytes.capacity() <= 4096 {
                self.free.push(seg.bytes);
            }
        }
    }
}

#[inline]
fn format_ip_into(ip: IpAddr, buf: &mut String) -> &str {
    buf.clear();
    let _ = write!(buf, "{ip}");
    buf.as_str()
}

struct DohJob {
    orig_pkt: Vec<u8>,
    orig_addr: WinDivertAddress,
    parsed: ParsedPacket,
    qname: String,
    qtype: u16,
    txid: [u8; 2],
    doh_provider: String,
}

struct TimeCache {
    last_epoch_sec: i64,
    formatted: String,
}

impl TimeCache {
    fn new() -> Self {
        Self {
            last_epoch_sec: -1,
            formatted: String::with_capacity(8),
        }
    }

    fn now_hms(&mut self) -> &str {
        let now = Local::now();
        let sec = now.timestamp();
        if sec != self.last_epoch_sec {
            self.last_epoch_sec = sec;
            self.formatted = now.format("%H:%M:%S").to_string();
        }
        &self.formatted
    }
}

#[derive(Debug, Clone)]
struct AdaptiveBatchController {
    current_limit: usize,
    low_load_streak: u8,
    last_burst_at: Instant,
}

impl AdaptiveBatchController {
    fn new() -> Self {
        Self {
            current_limit: RECV_BATCH_MIN,
            low_load_streak: 0,
            last_burst_at: Instant::now(),
        }
    }

    #[inline]
    fn batch_limit(&self) -> usize {
        self.current_limit
    }

    #[inline]
    fn record_batch(&mut self, pkt_count: usize) {
        self.record_batch_at(pkt_count, Instant::now());
    }

    fn record_batch_at(&mut self, pkt_count: usize, now: Instant) {
        let high_water = ((self.current_limit * 3) / 4).max(RECV_BATCH_MIN);
        let low_water = (self.current_limit / 4).max(2);

        if pkt_count >= high_water {
            self.current_limit = (self.current_limit * 2).min(RECV_BATCH_MAX);
            self.low_load_streak = 0;
            self.last_burst_at = now;
        } else if pkt_count <= low_water && self.current_limit > RECV_BATCH_MIN {
            self.low_load_streak = self.low_load_streak.saturating_add(1);
            if self.low_load_streak >= 8
                || now.duration_since(self.last_burst_at) >= Duration::from_millis(250)
            {
                self.current_limit = (self.current_limit / 2).max(RECV_BATCH_MIN);
                self.low_load_streak = 0;
            }
        } else {
            self.low_load_streak = 0;
        }
    }
}

struct CleanRuIpCache {
    clean: FastHashMap<IpAddr, Instant>,
    tainted: FastHashSet<IpAddr>,
}

impl CleanRuIpCache {
    fn new() -> Self {
        Self {
            clean: FastHashMap::default(),
            tainted: FastHashSet::default(),
        }
    }

    #[inline]
    fn contains(&mut self, ip: IpAddr) -> bool {
        if let Some(&ts) = self.clean.get(&ip) {
            if Instant::now().duration_since(ts) < CLEAN_RU_IP_TTL {
                return true;
            }
            self.clean.remove(&ip);
        }
        false
    }

    #[cfg(test)]
    fn contains_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(&ts) = self.clean.get(&ip) {
            if now.duration_since(ts) < CLEAN_RU_IP_TTL {
                return true;
            }
            self.clean.remove(&ip);
        }
        false
    }

    #[inline]
    fn insert(&mut self, ip: IpAddr) {
        self.insert_at(ip, Instant::now());
    }

    fn insert_at(&mut self, ip: IpAddr, now: Instant) {
        if self.tainted.contains(&ip) {
            return;
        }
        if self.clean.len() >= CLEAN_RU_IP_MAX_ENTRIES {
            self.clean
                .retain(|_, ts| now.duration_since(*ts) < CLEAN_RU_IP_TTL);
            if self.clean.len() >= CLEAN_RU_IP_MAX_ENTRIES {
                self.clean.clear();
            }
        }
        self.clean.insert(ip, now);
    }

    #[inline]
    fn taint_and_remove(&mut self, ip: IpAddr) {
        self.clean.remove(&ip);
        if self.tainted.len() >= CLEAN_RU_IP_MAX_TAINTED {
            self.tainted.clear();
        }
        self.tainted.insert(ip);
    }

    fn clear(&mut self) {
        self.clean.clear();
        self.tainted.clear();
    }
}

type TlsRecFlowMap = Arc<RwLock<FastHashMap<(IpAddr, u16, u16), TlsRecFlowEntry>>>;
type RecentFlowSniMap = Arc<Mutex<FastHashMap<(IpAddr, u16, u16), (String, Instant)>>>;

const AUTO_HOSTLIST_FAIL_THRESHOLD: usize = 3;
const AUTO_HOSTLIST_FAIL_WINDOW: Duration = Duration::from_secs(60);
const AUTO_HOSTLIST_EARLY_RST_WINDOW: Duration = Duration::from_secs(8);
const RECENT_FLOW_SNI_TTL: Duration = Duration::from_secs(20);

pub struct EngineManager {
    running: Arc<AtomicBool>,
    packets_inspected: Arc<AtomicU64>,
    packets_desynced: Arc<AtomicU64>,
    adblock_blocked: Arc<AtomicU64>,
    outbound_handle: Arc<AtomicIsize>,
    udp_handle: Arc<AtomicIsize>,
    sniff_handle: Arc<AtomicIsize>,
    tlsrec_handle: Arc<AtomicIsize>,
    tlsrec_handles_active: Arc<AtomicBool>,
    active_filter_sig: Arc<Mutex<Option<String>>>,
    last_filter_summary: Arc<Mutex<String>>,
    dns_handle: Arc<AtomicIsize>,
    tg_web_nat_handle: Arc<AtomicIsize>,
    dns_send_guard: Arc<RwLock<isize>>,
    runtime: Arc<RwLock<Option<Arc<ActiveRuntime>>>>,
    runtime_gen: Arc<AtomicU64>,
    started_at: Arc<Mutex<Option<Instant>>>,
    last_error: Arc<Mutex<Option<String>>>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    recent_domains: Arc<Mutex<VecDeque<RecentDomainEntry>>>,
    hop_cache: Arc<Mutex<HopCache>>,
    recent_sni_by_ip: Arc<Mutex<FastHashMap<IpAddr, String>>>,
    recent_flow_sni: RecentFlowSniMap,
    youtube_ws: Arc<Mutex<YoutubeWsManager>>,
    closed_flows: Arc<Mutex<Vec<(IpAddr, u16, u16)>>>,
    tlsrec_flows: TlsRecFlowMap,
    tlsrec_active_count: Arc<AtomicUsize>,
    doh_cache: Arc<Mutex<DohCache>>,
    doh_breaker: Arc<Mutex<DohCircuitBreaker>>,
    workers: Mutex<Vec<JoinHandle<()>>>,
    api: Mutex<Option<Arc<WinDivertApi>>>,
    lifecycle_lock: Mutex<()>,
}

impl EngineManager {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            packets_inspected: Arc::new(AtomicU64::new(0)),
            packets_desynced: Arc::new(AtomicU64::new(0)),
            adblock_blocked: Arc::new(AtomicU64::new(0)),
            outbound_handle: Arc::new(AtomicIsize::new(0)),
            udp_handle: Arc::new(AtomicIsize::new(0)),
            sniff_handle: Arc::new(AtomicIsize::new(0)),
            tlsrec_handle: Arc::new(AtomicIsize::new(0)),
            tlsrec_handles_active: Arc::new(AtomicBool::new(false)),
            active_filter_sig: Arc::new(Mutex::new(None)),
            last_filter_summary: Arc::new(Mutex::new(String::new())),
            dns_handle: Arc::new(AtomicIsize::new(0)),
            tg_web_nat_handle: Arc::new(AtomicIsize::new(0)),
            dns_send_guard: Arc::new(RwLock::new(0)),
            runtime: Arc::new(RwLock::new(None)),
            runtime_gen: Arc::new(AtomicU64::new(0)),
            started_at: Arc::new(Mutex::new(None)),
            last_error: Arc::new(Mutex::new(None)),
            logs: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
            recent_domains: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_RECENT_DOMAINS))),
            hop_cache: Arc::new(Mutex::new(HopCache::new())),
            recent_sni_by_ip: Arc::new(Mutex::new(FastHashMap::default())),
            recent_flow_sni: Arc::new(Mutex::new(FastHashMap::default())),
            youtube_ws: Arc::new(Mutex::new(YoutubeWsManager::new())),
            closed_flows: Arc::new(Mutex::new(Vec::with_capacity(256))),
            tlsrec_flows: Arc::new(RwLock::new(FastHashMap::default())),
            tlsrec_active_count: Arc::new(AtomicUsize::new(0)),
            doh_cache: Arc::new(Mutex::new(DohCache::new())),
            doh_breaker: Arc::new(Mutex::new(DohCircuitBreaker::new())),
            workers: Mutex::new(Vec::new()),
            api: Mutex::new(None),
            lifecycle_lock: Mutex::new(()),
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn observed_typical_hops(&self) -> Option<u8> {
        self.hop_cache
            .lock()
            .ok()
            .and_then(|c| c.observed_typical_hops())
    }

    pub fn push_log(&self, level: &str, message: impl Into<String>) {
        push_log_locked(&self.logs, level, message.into());
    }

    pub fn snapshot(&self) -> EngineSnapshot {
        let running = self.running.load(Ordering::SeqCst);
        let uptime_secs = if running {
            self.started_at
                .lock()
                .ok()
                .and_then(|g| g.map(|t| t.elapsed().as_secs()))
                .unwrap_or(0)
        } else {
            0
        };

        let (strat_id, strat_name, inc_count, exc_count, ab_rules) = self
            .runtime
            .read()
            .ok()
            .and_then(|g| {
                g.as_ref().map(|rt| {
                    let (inc, exc) = rt.matcher.stats();
                    (
                        Some(rt.default_strat.strategy.id.clone()),
                        Some(rt.default_strat.strategy.name.clone()),
                        inc,
                        exc,
                        rt.adblock.active_rule_count(),
                    )
                })
            })
            .unwrap_or((None, None, 0, 0, 0));

        let last_error = self.last_error.lock().ok().and_then(|g| g.clone());

        EngineSnapshot {
            running,
            active_strategy_id: strat_id,
            active_strategy_name: strat_name,
            uptime_secs,
            packets_inspected: self.packets_inspected.load(Ordering::Relaxed),
            packets_desynced: self.packets_desynced.load(Ordering::Relaxed),
            active_include_domains: inc_count,
            active_exclude_domains: exc_count,
            adblock_blocked: self.adblock_blocked.load(Ordering::Relaxed),
            adblock_active_rules: ab_rules,
            last_error,
        }
    }

    pub fn get_filter_summary(&self) -> String {
        self.last_filter_summary
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.logs
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_logs(&self) {
        if let Ok(mut g) = self.logs.lock() {
            g.clear();
        }
    }

    pub fn get_recent_domains(&self) -> Vec<RecentDomainEntry> {
        self.recent_domains
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn clear_recent_domains(&self) {
        if let Ok(mut g) = self.recent_domains.lock() {
            g.clear();
        }
    }

    pub fn hot_reload_config(&self, cfg: &AppConfig) {
        let _life = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_running() {
            return;
        }
        let Some(strategy) = cfg
            .strategies
            .iter()
            .find(|s| s.id == cfg.active_strategy_id)
            .cloned()
        else {
            return;
        };
        let next_rt = Arc::new(ActiveRuntime::build(cfg, strategy.clone()));
        let next_sig = compute_filter_signature(
            cfg,
            next_rt.effective_quic_mode,
            next_rt.uses_tlsrec(),
            next_rt.syndata_enabled,
            next_rt.youtube_ws_enabled,
        );
        let filter_changed = self
            .active_filter_sig
            .lock()
            .ok()
            .is_none_or(|g| g.as_deref() != Some(next_sig.as_str()));
        if next_rt.uses_tlsrec() != self.tlsrec_handles_active.load(Ordering::Relaxed)
            || filter_changed
        {
            let _ = self.start_locked(cfg, Some(strategy));
            return;
        }
        let strat_name = strategy.name.clone();
        let route_summary = format_route_summary(&next_rt);
        let prev_doh_provider = self
            .runtime
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|r| r.doh_provider.clone()));
        if let Ok(mut dc) = self.doh_cache.lock() {
            dc.clear();
        }
        if prev_doh_provider.as_deref() != Some(next_rt.doh_provider.as_str()) {
            if let Ok(mut b) = self.doh_breaker.lock() {
                b.record_success();
            }
        }
        if let Ok(mut guard) = self.runtime.write() {
            *guard = Some(next_rt);
            self.runtime_gen.fetch_add(1, Ordering::Release);
        }
        self.push_log(
            "info",
            if is_english() {
                format!("Configuration updated (strategy: {strat_name}{route_summary})")
            } else {
                format!("Конфигурация обновлена (стратегия: {strat_name}{route_summary})")
            },
        );
    }

    pub fn hot_swap_strategy(
        &self,
        cfg: &AppConfig,
        strategy: StrategyProfile,
    ) -> Result<(), String> {
        let _life = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
        if !self.is_running() {
            self.start_locked(cfg, Some(strategy))?;
            return Ok(());
        }
        let next_rt = Arc::new(ActiveRuntime::build(cfg, strategy.clone()));
        let next_sig = compute_filter_signature(
            cfg,
            next_rt.effective_quic_mode,
            next_rt.uses_tlsrec(),
            next_rt.syndata_enabled,
            next_rt.youtube_ws_enabled,
        );
        let filter_changed = self
            .active_filter_sig
            .lock()
            .ok()
            .is_none_or(|g| g.as_deref() != Some(next_sig.as_str()));
        if next_rt.uses_tlsrec() != self.tlsrec_handles_active.load(Ordering::Relaxed)
            || filter_changed
        {
            self.start_locked(cfg, Some(strategy))?;
            return Ok(());
        }
        if let Ok(mut guard) = self.runtime.write() {
            *guard = Some(next_rt);
            self.runtime_gen.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub fn start(
        &self,
        cfg: &AppConfig,
        override_strategy: Option<StrategyProfile>,
    ) -> Result<EngineSnapshot, String> {
        let _life = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.start_locked(cfg, override_strategy)
    }

    fn start_locked(
        &self,
        cfg: &AppConfig,
        override_strategy: Option<StrategyProfile>,
    ) -> Result<EngineSnapshot, String> {
        if self.is_running() {
            self.stop_locked();
        }

        let strategy = override_strategy
            .or_else(|| {
                cfg.strategies
                    .iter()
                    .find(|s| s.id == cfg.active_strategy_id)
                    .cloned()
            })
            .ok_or_else(|| {
                loc(
                    "Выбранная стратегия не найдена",
                    "Selected strategy was not found",
                )
                .to_string()
            })?;

        let driver_verified = ensure_driver_migrated();
        let dll_path = get_driver_dll_path();
        if !dll_path.exists() {
            let msg = loc(
                "Сетевой драйвер ещё устанавливается. Подождите пару секунд.",
                "Network driver is still installing. Please wait a few seconds.",
            );
            if let Ok(mut err) = self.last_error.lock() {
                *err = Some(msg.to_string());
            }
            return Err(msg.to_string());
        }
        if !driver_verified {
            if let Err(msg) = verify_installed_driver_integrity() {
                if let Ok(mut err) = self.last_error.lock() {
                    *err = Some(msg.clone());
                }
                return Err(msg);
            }
        }

        repair_stopped_windivert_service(false);

        let api = {
            let mut guard = self.api.lock().map_err(|_| {
                loc(
                    "Внутренняя ошибка блокировки драйвера",
                    "Internal driver lock error",
                )
                .to_string()
            })?;
            if let Some(existing) = guard.as_ref() {
                Arc::clone(existing)
            } else {
                let loaded = Arc::new(WinDivertApi::load(&dll_path)?);
                *guard = Some(Arc::clone(&loaded));
                loaded
            }
        };

        let strat_name = strategy.name.clone();
        let next_rt = Arc::new(ActiveRuntime::build(cfg, strategy));
        let needs_tlsrec = next_rt.uses_tlsrec();
        let needs_syndata = next_rt.syndata_enabled;
        let needs_youtube_ws = next_rt.youtube_ws_enabled;
        let filter_plan = DynamicFilterPlan::from_config(cfg, next_rt.effective_quic_mode);

        let open_tcp_outbound = || -> Result<isize, String> {
            if needs_tlsrec {
                let tlsrec_filter = build_tcp_outbound_filter_tlsrec(&filter_plan);
                api.open_handle(&tlsrec_filter, WINDIVERT_LAYER_NETWORK, 0, 0)
            } else {
                let opt_filter = build_tcp_outbound_filter_with_syn(
                    &filter_plan,
                    true,
                    needs_syndata,
                    needs_youtube_ws,
                );
                match api.open_handle(&opt_filter, WINDIVERT_LAYER_NETWORK, 0, 0) {
                    Ok(h) => Ok(h),
                    Err(opt_err) => {
                        self.push_log(
                            "warn",
                            if is_english() {
                                format!("Falling back to standard TCP packet filter ({opt_err})")
                            } else {
                                format!("Переключение на базовый TCP-фильтр ({opt_err})")
                            },
                        );
                        let basic_filter = build_tcp_outbound_filter_with_syn(
                            &filter_plan,
                            false,
                            needs_syndata,
                            needs_youtube_ws,
                        );
                        api.open_handle(&basic_filter, WINDIVERT_LAYER_NETWORK, 0, 0)
                    }
                }
            }
        };

        ensure_windows_tcp_timestamps_enabled();

        let out_handle = match open_tcp_outbound() {
            Ok(h) => h,
            Err(first_err) => {
                let recoverable_svc_err = first_err.contains("os error 2")
                    || first_err.contains("не удается найти")
                    || first_err.contains("os error 1072")
                    || first_err.contains("os error 1058")
                    || first_err.contains("marked for deletion")
                    || first_err.contains("помечена для удаления");
                if recoverable_svc_err {
                    repair_stopped_windivert_service(true);
                    std::thread::sleep(Duration::from_millis(250));
                    open_tcp_outbound()?
                } else {
                    return Err(first_err);
                }
            }
        };

        api.set_param(out_handle, WINDIVERT_PARAM_QUEUE_LENGTH, 16_384);
        api.set_param(out_handle, WINDIVERT_PARAM_QUEUE_SIZE, 32 * 1024 * 1024);
        api.set_param(out_handle, WINDIVERT_PARAM_QUEUE_TIME, 4_000);

        let udp_handle = if let Some(opt_udp_filter) = build_udp_outbound_filter(&filter_plan, true) {
            let h = match api.open_handle(&opt_udp_filter, WINDIVERT_LAYER_NETWORK, 20, 0) {
                Ok(h) => h,
                Err(opt_err) => {
                    self.push_log(
                        "warn",
                        if is_english() {
                            format!("Falling back to standard UDP packet filter ({opt_err})")
                        } else {
                            format!("Переключение на базовый UDP-фильтр ({opt_err})")
                        },
                    );
                    if let Some(basic_udp) = build_udp_outbound_filter(&filter_plan, false) {
                        api.open_handle(&basic_udp, WINDIVERT_LAYER_NETWORK, 20, 0).unwrap_or(0)
                    } else {
                        0
                    }
                }
            };
            if h != 0 {
                api.set_param(h, WINDIVERT_PARAM_QUEUE_LENGTH, 4_096);
                api.set_param(h, WINDIVERT_PARAM_QUEUE_SIZE, 8 * 1024 * 1024);
                api.set_param(h, WINDIVERT_PARAM_QUEUE_TIME, 2_000);
            }
            h
        } else {
            0
        };

        let sniff_filter =
            "!impostor and inbound and !loopback and tcp and ((tcp.Syn and tcp.Ack) or tcp.Rst or tcp.Fin)";
        let sniff_handle = api
            .open_handle(
                sniff_filter,
                WINDIVERT_LAYER_NETWORK,
                -100,
                WINDIVERT_FLAG_SNIFF,
            )
            .unwrap_or(0);
        if sniff_handle != 0 {
            api.set_param(sniff_handle, WINDIVERT_PARAM_QUEUE_LENGTH, 4_096);
            api.set_param(sniff_handle, WINDIVERT_PARAM_QUEUE_TIME, 2_000);
        }
        // Only enable YouTube WS window shrinking when inbound SYN-ACK sniffing is active;
        // otherwise window scaling confirmation would never arrive and flows would stay capped.
        let youtube_ws_ready = needs_youtube_ws && sniff_handle != 0;

        let tlsrec_handle = if needs_tlsrec {
            let h = api
                .open_handle(
                    "inbound and !loopback and tcp and tcp.SrcPort == 443",
                    WINDIVERT_LAYER_NETWORK,
                    10,
                    0,
                )
                .unwrap_or(0);
            if h != 0 {
                api.set_param(h, WINDIVERT_PARAM_QUEUE_LENGTH, 16_384);
                api.set_param(h, WINDIVERT_PARAM_QUEUE_SIZE, 32 * 1024 * 1024);
                api.set_param(h, WINDIVERT_PARAM_QUEUE_TIME, 4_000);
            }
            h
        } else {
            0
        };
        let tlsrec_ready = needs_tlsrec && tlsrec_handle != 0;

        let dns_needed = config_needs_dns_handle(cfg, next_rt.effective_quic_mode);
        let dns_handle = if dns_needed {
            let h = api
                .open_handle(
                    "!impostor and outbound and !loopback and udp and udp.DstPort == 53 and udp.PayloadLength >= 17",
                    WINDIVERT_LAYER_NETWORK,
                    -50,
                    0,
                )
                .unwrap_or(0);
            if h != 0 {
                api.set_param(h, WINDIVERT_PARAM_QUEUE_LENGTH, 2_048);
                api.set_param(h, WINDIVERT_PARAM_QUEUE_TIME, 2_000);
            }
            h
        } else {
            0
        };
        let filter_sig = compute_filter_signature(
            cfg,
            next_rt.effective_quic_mode,
            tlsrec_ready,
            needs_syndata,
            youtube_ws_ready,
        );

        let tg_web_enabled = config_needs_tg_web_nat(cfg);
        let tg_web_nat_handle = if tg_web_enabled {
            let h = api
                .open_handle(
                    "!impostor and !loopback and ip and tcp and ((outbound and (tcp.DstPort == 443 or tcp.DstPort == 80) and (ip.DstAddr == 149.154.167.99 or ip.DstAddr == 149.154.167.91 or ip.DstAddr == 149.154.167.51 or ip.DstAddr == 149.154.164.24 or ip.DstAddr == 149.154.164.25 or ip.DstAddr == 149.154.165.133 or ip.DstAddr == 149.154.165.137 or ip.DstAddr == 149.154.175.204 or ip.DstAddr == 149.154.175.205 or ip.DstAddr == 149.154.171.236 or ip.DstAddr == 149.154.171.237)) or (inbound and (tcp.SrcPort == 443 or tcp.SrcPort == 80) and ip.SrcAddr == 149.154.167.220))",
                    WINDIVERT_LAYER_NETWORK,
                    35,
                    0,
                )
                .unwrap_or(0);
            if h != 0 {
                api.set_param(h, WINDIVERT_PARAM_QUEUE_LENGTH, 2_048);
                api.set_param(h, WINDIVERT_PARAM_QUEUE_TIME, 2_000);
            }
            h
        } else {
            0
        };

        if let Ok(mut f) = self.tlsrec_flows.write() {
            f.clear();
        }
        self.tlsrec_active_count.store(0, Ordering::Relaxed);
        if let Ok(mut f) = self.recent_flow_sni.lock() {
            f.clear();
        }
        if let Ok(mut ws) = self.youtube_ws.lock() {
            ws.clear();
        }
        if let Ok(mut c) = self.doh_cache.lock() {
            c.clear();
        }
        if let Ok(mut b) = self.doh_breaker.lock() {
            b.record_success();
        }

        let route_summary = format_route_summary(&next_rt);
        if let Ok(mut rt) = self.runtime.write() {
            *rt = Some(next_rt);
            self.runtime_gen.fetch_add(1, Ordering::Release);
        }

        self.packets_inspected.store(0, Ordering::Relaxed);
        self.packets_desynced.store(0, Ordering::Relaxed);
        self.adblock_blocked.store(0, Ordering::Relaxed);
        self.outbound_handle.store(out_handle, Ordering::SeqCst);
        self.udp_handle.store(udp_handle, Ordering::SeqCst);
        self.sniff_handle.store(sniff_handle, Ordering::SeqCst);
        self.tlsrec_handle.store(tlsrec_handle, Ordering::SeqCst);
        self.tlsrec_handles_active
            .store(tlsrec_ready, Ordering::SeqCst);
        if let Ok(mut sig) = self.active_filter_sig.lock() {
            *sig = Some(filter_sig);
        }
        self.dns_handle.store(dns_handle, Ordering::SeqCst);
        self.tg_web_nat_handle
            .store(tg_web_nat_handle, Ordering::SeqCst);
        if let Ok(mut g) = self.dns_send_guard.write() {
            *g = dns_handle;
        }
        self.running.store(true, Ordering::SeqCst);
        if let Ok(mut ts) = self.started_at.lock() {
            *ts = Some(Instant::now());
        }
        if let Ok(mut err) = self.last_error.lock() {
            *err = None;
        }

        let core_plan = select_worker_cores();

        let filter_summary_en = filter_plan.summary_localized(true);
        if let Ok(mut fs) = self.last_filter_summary.lock() {
            *fs = filter_summary_en.clone();
        }
        let en = is_english();
        self.push_log(
            "success",
            if en {
                format!(
                    "Bypass active – \"{}\"{}{}{}{}",
                    strat_name,
                    route_summary,
                    if dns_handle != 0 && cfg.doh_enabled {
                        " + DNS Protection"
                    } else {
                        ""
                    },
                    if dns_handle != 0 && cfg.adblock_enabled {
                        " + AdBlock"
                    } else {
                        ""
                    },
                    if cfg.game_filter_enabled {
                        " + Game Filter"
                    } else {
                        ""
                    }
                )
            } else {
                format!(
                    "Обход запущен – «{}»{}{}{}{}",
                    strat_name,
                    route_summary,
                    if dns_handle != 0 && cfg.doh_enabled {
                        " + Защита DNS"
                    } else {
                        ""
                    },
                    if dns_handle != 0 && cfg.adblock_enabled {
                        " + Антиреклама"
                    } else {
                        ""
                    },
                    if cfg.game_filter_enabled {
                        " + Игровой фильтр"
                    } else {
                        ""
                    }
                )
            },
        );
        self.push_log(
            "info",
            if en {
                format!("Active filters: {filter_summary_en}")
            } else {
                format!("Активные фильтры: {}", filter_plan.summary_localized(false))
            },
        );

        let mut handles = Vec::new();

        {
            let api_c = Arc::clone(&api);
            let running_c = Arc::clone(&self.running);
            let runtime_c = Arc::clone(&self.runtime);
            let runtime_gen_c = Arc::clone(&self.runtime_gen);
            let inspected_c = Arc::clone(&self.packets_inspected);
            let desynced_c = Arc::clone(&self.packets_desynced);
            let logs_c = Arc::clone(&self.logs);
            let recent_c = Arc::clone(&self.recent_domains);
            let hop_cache_c = Arc::clone(&self.hop_cache);
            let sni_map_c = Arc::clone(&self.recent_sni_by_ip);
            let flow_sni_c = Arc::clone(&self.recent_flow_sni);
            let youtube_ws_c = Arc::clone(&self.youtube_ws);
            let closed_c = Arc::clone(&self.closed_flows);
            let tlsrec_flows_c = Arc::clone(&self.tlsrec_flows);
            let tlsrec_cnt_c = Arc::clone(&self.tlsrec_active_count);
            let tcp_affinity_mask = core_plan.non_cpu0_mask;
            let tcp_ideal_core = core_plan.tcp_core;

            handles.push(thread::spawn(move || {
                pin_worker_thread_priority_and_core(
                    WorkerThreadClass::Tcp,
                    tcp_affinity_mask,
                    tcp_ideal_core,
                );
                outbound_tcp_loop(
                    api_c,
                    out_handle,
                    tlsrec_ready,
                    youtube_ws_ready,
                    sniff_handle != 0,
                    running_c,
                    runtime_c,
                    runtime_gen_c,
                    inspected_c,
                    desynced_c,
                    logs_c,
                    recent_c,
                    hop_cache_c,
                    sni_map_c,
                    flow_sni_c,
                    youtube_ws_c,
                    closed_c,
                    tlsrec_flows_c,
                    tlsrec_cnt_c,
                );
            }));
        }

        if udp_handle != 0 {
            let api_c = Arc::clone(&api);
            let running_c = Arc::clone(&self.running);
            let runtime_c = Arc::clone(&self.runtime);
            let runtime_gen_c = Arc::clone(&self.runtime_gen);
            let inspected_c = Arc::clone(&self.packets_inspected);
            let desynced_c = Arc::clone(&self.packets_desynced);
            let logs_c = Arc::clone(&self.logs);
            let recent_c = Arc::clone(&self.recent_domains);
            let sni_map_c = Arc::clone(&self.recent_sni_by_ip);
            let udp_affinity_mask = core_plan.non_cpu0_mask;
            let udp_ideal_core = core_plan.udp_core;

            handles.push(thread::spawn(move || {
                pin_worker_thread_priority_and_core(
                    WorkerThreadClass::UdpVoiceTimeCritical,
                    udp_affinity_mask,
                    udp_ideal_core,
                );
                outbound_udp_loop(
                    api_c,
                    udp_handle,
                    running_c,
                    runtime_c,
                    runtime_gen_c,
                    inspected_c,
                    desynced_c,
                    logs_c,
                    recent_c,
                    sni_map_c,
                );
            }));
        }

        if sniff_handle != 0 {
            let api_c = Arc::clone(&api);
            let running_c = Arc::clone(&self.running);
            let runtime_c = Arc::clone(&self.runtime);
            let hop_cache_c = Arc::clone(&self.hop_cache);
            let sni_map_c = Arc::clone(&self.recent_sni_by_ip);
            let flow_sni_c = Arc::clone(&self.recent_flow_sni);
            let youtube_ws_c = Arc::clone(&self.youtube_ws);
            let closed_c = Arc::clone(&self.closed_flows);
            let tlsrec_flows_c = Arc::clone(&self.tlsrec_flows);
            let tlsrec_cnt_c = Arc::clone(&self.tlsrec_active_count);
            let logs_c = Arc::clone(&self.logs);
            let recent_c = Arc::clone(&self.recent_domains);

            let sniff_affinity_mask = core_plan.non_cpu0_mask;

            handles.push(thread::spawn(move || {
                pin_worker_thread_priority_and_core(
                    WorkerThreadClass::Tcp,
                    sniff_affinity_mask,
                    None,
                );
                inbound_sniff_loop(
                    api_c,
                    sniff_handle,
                    youtube_ws_ready,
                    running_c,
                    runtime_c,
                    hop_cache_c,
                    sni_map_c,
                    flow_sni_c,
                    youtube_ws_c,
                    closed_c,
                    tlsrec_flows_c,
                    tlsrec_cnt_c,
                    logs_c,
                    recent_c,
                );
            }));
        }

        if tlsrec_ready {
            let api_c = Arc::clone(&api);
            let running_c = Arc::clone(&self.running);
            let tlsrec_flows_c = Arc::clone(&self.tlsrec_flows);
            let tlsrec_cnt_c = Arc::clone(&self.tlsrec_active_count);
            let tlsrec_mask = core_plan.non_cpu0_mask;
            let tlsrec_core = core_plan.tcp_core;

            handles.push(thread::spawn(move || {
                pin_worker_thread_priority_and_core(
                    WorkerThreadClass::Tcp,
                    tlsrec_mask,
                    tlsrec_core,
                );
                inbound_tlsrec_loop(api_c, tlsrec_handle, running_c, tlsrec_flows_c, tlsrec_cnt_c);
            }));
        }

        if dns_handle != 0 {
            let (doh_tx, mut doh_rx) = mpsc::channel::<DohJob>(256);
            let prewarm_provider = cfg.doh_provider.clone();
            let prewarm_domains: Vec<String> = if cfg.doh_enabled {
                if let Ok(rt_guard) = self.runtime.read() {
                    if let Some(ref rt) = *rt_guard {
                        PREWARM_DOH_DOMAINS
                            .iter()
                            .filter(|d| rt.matcher.should_doh_domain(d))
                            .map(|d| (*d).to_string())
                            .collect()
                    } else {
                        Vec::new()
                    }
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            {
                let api_c = Arc::clone(&api);
                let running_c = Arc::clone(&self.running);
                let send_guard_c = Arc::clone(&self.dns_send_guard);
                let doh_cache_c = Arc::clone(&self.doh_cache);
                let doh_breaker_c = Arc::clone(&self.doh_breaker);
                let sni_map_c = Arc::clone(&self.recent_sni_by_ip);
                let youtube_ws_c = Arc::clone(&self.youtube_ws);
                let desynced_c = Arc::clone(&self.packets_desynced);
                let recent_c = Arc::clone(&self.recent_domains);
                let logs_c = Arc::clone(&self.logs);
                let doh_breaker_was_open = Arc::new(AtomicBool::new(false));

                tauri::async_runtime::spawn(async move {
                    let Ok(client) = build_doh_client() else {
                        while let Some(job) = doh_rx.recv().await {
                            reinject_dns_packet(&api_c, &send_guard_c, &job.orig_pkt, &job.orig_addr);
                        }
                        return;
                    };
                    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_DOH));

                    if !prewarm_domains.is_empty() {
                        let warm_client = client.clone();
                        let warm_provider = prewarm_provider.clone();
                        let warm_running = Arc::clone(&running_c);
                        let warm_cache = Arc::clone(&doh_cache_c);
                        let warm_breaker = Arc::clone(&doh_breaker_c);
                        let warm_sni = Arc::clone(&sni_map_c);
                        let warm_ws = Arc::clone(&youtube_ws_c);
                        tauri::async_runtime::spawn(async move {
                            let warm_sem = Arc::new(Semaphore::new(4));
                            for domain in prewarm_domains {
                                if !warm_running.load(Ordering::Relaxed) {
                                    break;
                                }
                                if warm_breaker.lock().ok().is_some_and(|b| b.is_open()) {
                                    break;
                                }
                                for qtype in [DNS_TYPE_A, DNS_TYPE_AAAA] {
                                    let Some(wire) = build_dns_query(&domain, qtype) else {
                                        continue;
                                    };
                                    let Ok(permit) = Arc::clone(&warm_sem).acquire_owned().await else {
                                        break;
                                    };
                                    let c = warm_client.clone();
                                    let prov_c = warm_provider.clone();
                                    let cache_ref = Arc::clone(&warm_cache);
                                    let breaker_ref = Arc::clone(&warm_breaker);
                                    let sni_ref = Arc::clone(&warm_sni);
                                    let ws_ref = Arc::clone(&warm_ws);
                                    let run_ref = Arc::clone(&warm_running);
                                    let dom_c = domain.clone();
                                    tauri::async_runtime::spawn(async move {
                                        let _permit = permit;
                                        if !run_ref.load(Ordering::Relaxed) {
                                            return;
                                        }
                                        if let Some(resp_bytes) =
                                            query_doh_upstream_with_provider(&c, &wire, &prov_c)
                                                .await
                                        {
                                            if let Ok(mut b) = breaker_ref.lock() {
                                                b.record_success();
                                            }
                                            let (ips, ttl_secs) =
                                                extract_dns_ips_and_min_ttl(&resp_bytes);
                                            let is_gv = is_googlevideo_domain(&dom_c);
                                            for ip in ips {
                                                record_ip_sni(&sni_ref, ip, &dom_c);
                                                if is_gv {
                                                    if let Ok(mut ws) = ws_ref.lock() {
                                                        ws.record_googlevideo_ip(ip);
                                                    }
                                                }
                                            }
                                            if let Ok(mut cache) = cache_ref.lock() {
                                                cache.insert(dom_c, qtype, resp_bytes, ttl_secs);
                                            }
                                        }
                                    });
                                }
                            }
                        });
                    }

                    while let Some(job) = doh_rx.recv().await {
                        if !running_c.load(Ordering::Relaxed) {
                            break;
                        }
                        let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                            break;
                        };
                        let client_c = client.clone();
                        let api_t = Arc::clone(&api_c);
                        let send_guard_t = Arc::clone(&send_guard_c);
                        let cache_t = Arc::clone(&doh_cache_c);
                        let breaker_t = Arc::clone(&doh_breaker_c);
                        let sni_t = Arc::clone(&sni_map_c);
                        let ws_t = Arc::clone(&youtube_ws_c);
                        let desync_t = Arc::clone(&desynced_c);
                        let recent_t = Arc::clone(&recent_c);
                        let logs_t = Arc::clone(&logs_c);
                        let breaker_was_open_t = Arc::clone(&doh_breaker_was_open);

                        tauri::async_runtime::spawn(async move {
                            let _permit = permit;
                            let now_hms = Local::now().format("%H:%M:%S").to_string();

                            let wire_query = &job.orig_pkt
                                [job.parsed.payload_offset..job.parsed.payload_offset + job.parsed.payload_len];
                            if let Some(mut resp_bytes) = query_doh_upstream_with_provider(
                                &client_c,
                                wire_query,
                                &job.doh_provider,
                            )
                            .await
                            {
                                if let Ok(mut b) = breaker_t.lock() {
                                    b.record_success();
                                }
                                if breaker_was_open_t.swap(false, Ordering::SeqCst) {
                                    push_log_locked(
                                        &logs_t,
                                        "info",
                                        loc(
                                            "Защита DNS (DoH) восстановлена",
                                            "DNS Protection (DoH) recovered",
                                        )
                                        .to_string(),
                                    );
                                }
                                let (ips, raw_ttl_secs) = extract_dns_ips_and_min_ttl(&resp_bytes);
                                let ttl_secs = if !ips.is_empty()
                                    && (job.qname == "rbxcdn.com"
                                        || job.qname.ends_with(".rbxcdn.com"))
                                {
                                    raw_ttl_secs.max(180)
                                } else {
                                    raw_ttl_secs
                                };
                                let first_ip =
                                    ips.first().map(|ip| ip.to_string()).unwrap_or_default();
                                let is_gv = is_googlevideo_domain(&job.qname);
                                for ip in ips {
                                    record_ip_sni(&sni_t, ip, &job.qname);
                                    if is_gv {
                                        if let Ok(mut ws) = ws_t.lock() {
                                            ws.record_googlevideo_ip(ip);
                                        }
                                    }
                                }
                                if let Ok(mut c) = cache_t.lock() {
                                    c.insert(
                                        job.qname.clone(),
                                        job.qtype,
                                        resp_bytes.clone(),
                                        ttl_secs,
                                    );
                                }
                                patch_dns_txid_in_place(&mut resp_bytes, job.txid);
                                if let Some(mut reply_pkt) =
                                    build_udp_reply_packet(&job.orig_pkt, &job.parsed, &resp_bytes)
                                {
                                    let mut reply_addr = job.orig_addr;
                                    reply_addr.set_outbound(false);
                                    reply_addr.set_impostor(true);
                                    reply_addr.clear_checksum_flags();
                                    api_t.calc_checksums(&mut reply_pkt, &mut reply_addr);
                                    if reinject_dns_packet(
                                        &api_t,
                                        &send_guard_t,
                                        &reply_pkt,
                                        &reply_addr,
                                    ) {
                                        desync_t.fetch_add(1, Ordering::Relaxed);
                                        if matches!(job.qtype, DNS_TYPE_A | DNS_TYPE_AAAA) {
                                            let detail = if first_ip.is_empty() {
                                                if job.qtype == DNS_TYPE_AAAA {
                                                    "aaaa_empty"
                                                } else {
                                                    "empty"
                                                }
                                            } else if job.qtype == DNS_TYPE_AAAA {
                                                "aaaa"
                                            } else {
                                                "resolved"
                                            };
                                            record_recent_domain_try(
                                                &recent_t,
                                                &job.qname,
                                                "DNS",
                                                true,
                                                &first_ip,
                                                53,
                                                "doh",
                                                detail,
                                                &now_hms,
                                            );
                                        }
                                        return;
                                    }
                                }
                            } else if let Ok(mut b) = breaker_t.lock() {
                                let was_open = b.is_open();
                                b.record_failure();
                                if !was_open
                                    && b.is_open()
                                    && !breaker_was_open_t.swap(true, Ordering::SeqCst)
                                {
                                    push_log_locked(
                                        &logs_t,
                                        "warn",
                                        loc(
                                            "Защита DNS (DoH) временно недоступна – переключение на системный DNS на 60 сек.",
                                            "DNS Protection (DoH) temporarily unavailable – falling back to system DNS for 60s",
                                        )
                                        .to_string(),
                                    );
                                }
                            }

                            reinject_dns_packet(&api_t, &send_guard_t, &job.orig_pkt, &job.orig_addr);
                        });
                    }
                });
            }

            let api_c = Arc::clone(&api);
            let running_c = Arc::clone(&self.running);
            let runtime_c = Arc::clone(&self.runtime);
            let runtime_gen_c = Arc::clone(&self.runtime_gen);
            let send_guard_c = Arc::clone(&self.dns_send_guard);
            let doh_cache_c = Arc::clone(&self.doh_cache);
            let doh_breaker_c = Arc::clone(&self.doh_breaker);
            let desynced_c = Arc::clone(&self.packets_desynced);
            let adblock_blocked_c = Arc::clone(&self.adblock_blocked);
            let recent_c = Arc::clone(&self.recent_domains);

            handles.push(thread::spawn(move || {
                dns_doh_loop(
                    api_c,
                    dns_handle,
                    send_guard_c,
                    running_c,
                    runtime_c,
                    runtime_gen_c,
                    doh_cache_c,
                    doh_breaker_c,
                    desynced_c,
                    adblock_blocked_c,
                    recent_c,
                    doh_tx,
                );
            }));
        }

        if tg_web_nat_handle != 0 {
            let api_c = Arc::clone(&api);
            let running_c = Arc::clone(&self.running);
            handles.push(thread::spawn(move || {
                tg_web_nat_loop(api_c, tg_web_nat_handle, running_c);
            }));
        }

        if let Ok(mut w) = self.workers.lock() {
            *w = handles;
        }

        Ok(self.snapshot())
    }

    pub fn stop(&self) -> EngineSnapshot {
        let _life = self.lifecycle_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.stop_locked()
    }

    fn stop_locked(&self) -> EngineSnapshot {
        let was_running = self.running.swap(false, Ordering::SeqCst);

        let api_opt = self.api.lock().ok().and_then(|g| g.clone());
        let out_h = self.outbound_handle.swap(0, Ordering::SeqCst);
        let udp_h = self.udp_handle.swap(0, Ordering::SeqCst);
        let sniff_h = self.sniff_handle.swap(0, Ordering::SeqCst);
        let tlsrec_h = self.tlsrec_handle.swap(0, Ordering::SeqCst);
        let dns_h = self.dns_handle.swap(0, Ordering::SeqCst);
        let tg_nat_h = self.tg_web_nat_handle.swap(0, Ordering::SeqCst);
        self.tlsrec_handles_active.store(false, Ordering::SeqCst);
        if let Ok(mut sig) = self.active_filter_sig.lock() {
            *sig = None;
        }

        if let Some(api) = api_opt.as_ref() {
            if out_h != 0 {
                api.shutdown_handle(out_h);
            }
            if udp_h != 0 {
                api.shutdown_handle(udp_h);
            }
            if sniff_h != 0 {
                api.shutdown_handle(sniff_h);
            }
            if tlsrec_h != 0 {
                api.shutdown_handle(tlsrec_h);
            }
            if dns_h != 0 {
                api.shutdown_handle(dns_h);
            }
            if tg_nat_h != 0 {
                api.shutdown_handle(tg_nat_h);
            }
        }

        if let Ok(mut w) = self.workers.lock() {
            for handle in w.drain(..) {
                let _ = handle.join();
            }
        }

        if let Ok(mut g) = self.dns_send_guard.write() {
            *g = 0;
        }

        if let Some(api) = api_opt.as_ref() {
            if out_h != 0 {
                api.close_handle(out_h);
            }
            if udp_h != 0 {
                api.close_handle(udp_h);
            }
            if sniff_h != 0 {
                api.close_handle(sniff_h);
            }
            if tlsrec_h != 0 {
                api.close_handle(tlsrec_h);
            }
            if dns_h != 0 {
                api.close_handle(dns_h);
            }
            if tg_nat_h != 0 {
                api.close_handle(tg_nat_h);
            }
        }

        if let Ok(mut f) = self.tlsrec_flows.write() {
            f.clear();
        }
        self.tlsrec_active_count.store(0, Ordering::Relaxed);

        if let Ok(mut ts) = self.started_at.lock() {
            *ts = None;
        }

        if was_running {
            self.push_log(
                "info",
                loc(
                    "Обход остановлен – интернет работает в обычном режиме",
                    "Bypass stopped – internet operates normally",
                ),
            );
        }

        self.snapshot()
    }
}

impl Drop for EngineManager {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[inline]
fn reinject_dns_packet(
    api: &WinDivertApi,
    send_guard: &RwLock<isize>,
    packet: &[u8],
    addr: &WinDivertAddress,
) -> bool {
    if let Ok(guard) = send_guard.read() {
        let h = *guard;
        if h != 0 {
            return api.send(h, packet, addr).is_ok();
        }
    }
    false
}

fn format_route_summary(rt: &ActiveRuntime) -> String {
    let mut parts = Vec::new();
    if let Some(ref yt) = rt.youtube_strat {
        parts.push(format!("YouTube: {}", yt.strategy.name));
    }
    if let Some(ref dc) = rt.discord_strat {
        parts.push(format!("Discord: {}", dc.strategy.name));
    }
    if let Some(ref cf) = rt.cloudflare_strat {
        parts.push(format!("Cloudflare: {}", cf.strategy.name));
    }
    if let Some(ref sp) = rt.spotify_strat {
        parts.push(format!("Spotify: {}", sp.strategy.name));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerThreadClass {
    Tcp,
    UdpVoiceTimeCritical,
}

#[derive(Debug, Clone, Copy)]
struct WorkerCorePlan {
    non_cpu0_mask: Option<usize>,
    tcp_core: Option<u32>,
    udp_core: Option<u32>,
}

#[cfg(windows)]
fn select_worker_cores() -> WorkerCorePlan {
    static CACHED_PLAN: OnceLock<WorkerCorePlan> = OnceLock::new();
    *CACHED_PLAN.get_or_init(compute_worker_cores)
}

#[cfg(windows)]
fn compute_worker_cores() -> WorkerCorePlan {
    use sysinfo::{CpuRefreshKind, RefreshKind, System};
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessAffinityMask};

    let mut proc_mask: usize = 0;
    let mut sys_mask: usize = 0;
    let ok = unsafe { GetProcessAffinityMask(GetCurrentProcess(), &mut proc_mask, &mut sys_mask) };
    if ok.is_err() || proc_mask == 0 {
        return WorkerCorePlan {
            non_cpu0_mask: None,
            tcp_core: None,
            udp_core: None,
        };
    }

    let non_cpu0_mask = proc_mask & !1usize;
    if non_cpu0_mask == 0 {
        return WorkerCorePlan {
            non_cpu0_mask: None,
            tcp_core: None,
            udp_core: None,
        };
    }

    let mut allowed_cores: Vec<u32> = (1..usize::BITS)
        .filter(|&bit| (non_cpu0_mask & (1usize << bit)) != 0)
        .collect();
    if allowed_cores.is_empty() {
        return WorkerCorePlan {
            non_cpu0_mask: None,
            tcp_core: None,
            udp_core: None,
        };
    }

    let mut sys = System::new_with_specifics(
        RefreshKind::new().with_cpu(CpuRefreshKind::new().with_cpu_usage()),
    );
    thread::sleep(Duration::from_millis(35));
    sys.refresh_cpu_usage();
    let cpus = sys.cpus();

    let preferred: Vec<u32> = if allowed_cores.len() >= 3 {
        let p: Vec<u32> = allowed_cores.iter().copied().filter(|&c| c >= 2).collect();
        if p.len() >= 2 {
            p
        } else {
            allowed_cores.clone()
        }
    } else {
        allowed_cores.clone()
    };

    allowed_cores = preferred;
    allowed_cores.sort_by(|&a, &b| {
        let load_a = cpus.get(a as usize).map(|c| c.cpu_usage()).unwrap_or(50.0);
        let load_b = cpus.get(b as usize).map(|c| c.cpu_usage()).unwrap_or(50.0);
        load_a
            .partial_cmp(&load_b)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.cmp(&b))
    });

    let tcp_core = allowed_cores.first().copied();
    let udp_core = allowed_cores.get(1).copied().or(tcp_core);

    WorkerCorePlan {
        non_cpu0_mask: Some(non_cpu0_mask),
        tcp_core,
        udp_core,
    }
}

#[cfg(not(windows))]
fn select_worker_cores() -> WorkerCorePlan {
    WorkerCorePlan {
        non_cpu0_mask: None,
        tcp_core: None,
        udp_core: None,
    }
}

#[cfg(windows)]
fn pin_worker_thread_priority_and_core(
    class: WorkerThreadClass,
    non_cpu0_mask: Option<usize>,
    ideal_core: Option<u32>,
) {
    use windows::Win32::System::Threading::{
        GetCurrentThread, SetThreadAffinityMask, SetThreadIdealProcessor, SetThreadPriority,
        THREAD_PRIORITY_ABOVE_NORMAL, THREAD_PRIORITY_TIME_CRITICAL,
    };
    unsafe {
        let h = GetCurrentThread();
        if let Some(mask) = non_cpu0_mask {
            let _ = SetThreadAffinityMask(h, mask);
        }
        if let Some(core) = ideal_core {
            let _ = SetThreadIdealProcessor(h, core);
        }
        let prio = match class {
            WorkerThreadClass::Tcp => THREAD_PRIORITY_ABOVE_NORMAL,
            WorkerThreadClass::UdpVoiceTimeCritical => THREAD_PRIORITY_TIME_CRITICAL,
        };
        let _ = SetThreadPriority(h, prio);
    }
}

#[cfg(not(windows))]
fn pin_worker_thread_priority_and_core(
    _class: WorkerThreadClass,
    _non_cpu0_mask: Option<usize>,
    _ideal_core: Option<u32>,
) {
}

#[inline]
fn is_photon_tcp_port(port: u16) -> bool {
    (4530..=4533).contains(&port) || (19090..=19093).contains(&port)
}

#[inline]
fn is_photon_udp_port(port: u16) -> bool {
    (5055..=5058).contains(&port) || (27000..=27003).contains(&port)
}

#[inline]
fn is_roblox_udp_port(port: u16) -> bool {
    port >= 1024
}

#[inline]
fn is_own_quic_decoy(payload: &[u8]) -> bool {
    if payload.len() != 1200 {
        return false;
    }
    const QUIC_DCID: [u8; 9] = [8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    const VOICE_DCID_PREFIX: [u8; 9] = [20, 0x56, 0x1F, 0x77, 0x0D, 0x18, 0x28, 0xD2, 0xED];
    payload[5..14] == QUIC_DCID || payload[5..14] == VOICE_DCID_PREFIX
}

#[inline]
fn is_quic_required_domain(domain: &str) -> bool {
    let b = domain.trim().trim_end_matches('.').as_bytes();
    b.eq_ignore_ascii_case(b"rbxcdn.com")
        || (b.len() > 11 && b[b.len() - 11..].eq_ignore_ascii_case(b".rbxcdn.com"))
        || b.eq_ignore_ascii_case(b"roblox.com")
        || (b.len() > 11 && b[b.len() - 11..].eq_ignore_ascii_case(b".roblox.com"))
}

#[inline]
fn quic_mode_for_domain(
    global_mode: QuicMode,
    domain: Option<&str>,
    youtube_ws_enabled: bool,
) -> QuicMode {
    if youtube_ws_enabled && domain.is_some_and(is_googlevideo_domain) {
        return QuicMode::DropFallbackTcp;
    }
    if global_mode == QuicMode::DropFallbackTcp
        && domain.is_some_and(is_quic_required_domain)
    {
        QuicMode::Desync
    } else {
        global_mode
    }
}

#[inline]
fn is_roblox_as22697_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            (a == 128 && b == 116 && c <= 127)
                || (a == 103 && b == 140 && (c == 28 || c == 29))
                || (a == 141 && b == 193 && c == 3)
                || (a == 205 && b == 201 && c == 62)
        }
        IpAddr::V6(_) => false,
    }
}

const ROBLOX_WINDIVERT_UDP_CLAUSE: &str = "((udp.DstPort >= 1024 and udp.DstPort <= 65535) and ((ip.DstAddr >= 128.116.0.0 and ip.DstAddr <= 128.116.127.255) or (ip.DstAddr >= 103.140.28.0 and ip.DstAddr <= 103.140.29.255) or (ip.DstAddr >= 141.193.3.0 and ip.DstAddr <= 141.193.3.255) or (ip.DstAddr >= 205.201.62.0 and ip.DstAddr <= 205.201.62.255)))";

#[inline]
pub fn config_needs_tg_web_nat(cfg: &AppConfig) -> bool {
    cfg.filter_mode != FilterMode::IncludeLists
        || cfg
            .site_groups
            .iter()
            .any(|g| g.id == "grp-telegram" && g.enabled)
}

pub fn config_needs_roblox_udp(cfg: &AppConfig) -> bool {
    cfg.site_groups.iter().any(|g| {
        g.enabled
            && g.list_kind == SiteListKind::Include
            && g.subgroups
                .iter()
                .any(|s| s.enabled && s.id == "sub-roblox")
    })
}

fn config_has_photon_include_cidrs(cfg: &AppConfig) -> bool {
    cfg.ip_rules
        .iter()
        .any(|r| r.enabled && r.list_kind == SiteListKind::Include)
        || cfg.ip_groups.iter().any(|g| {
            g.enabled
                && g.list_kind == SiteListKind::Include
                && g.subgroups.iter().any(|s| s.enabled)
        })
        || cfg.site_groups.iter().any(|g| {
            g.enabled
                && g.list_kind == SiteListKind::Include
                && g.subgroups
                    .iter()
                    .any(|s| s.enabled && s.id != "sub-roblox" && !s.cidrs.is_empty())
        })
        || cfg.sources.iter().any(|s| {
            s.enabled
                && s.effective_list_kind() == SiteListKind::Include
                && (s.cidr_count > 0 || !s.cached_cidrs.is_empty())
        })
}

const CLOUDFLARE_ALT_PORTS: &[u16] = &[2053, 2083, 2087, 2096, 8443];
const WS_ALT_PORTS: &[u16] = &[8080, 8443, 8880];

fn extract_explicit_url_port(raw_url: &str) -> Option<u16> {
    let trimmed = raw_url.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    if host_port.starts_with('[') {
        let (_, port_str) = host_port.rsplit_once("]:")?;
        port_str.parse::<u16>().ok().filter(|&p| p >= 1)
    } else {
        let (_, port_str) = host_port.rsplit_once(':')?;
        port_str.parse::<u16>().ok().filter(|&p| p >= 1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DynamicFilterPlan {
    need_http_80: bool,
    need_cf_alt_ports: bool,
    need_ws_alt_ports: bool,
    extra_tcp_ports: Vec<u16>,
    need_quic_udp: bool,
    need_discord_voice: bool,
    game_filter_enabled: bool,
    game_port_ranges: Vec<(u16, u16)>,
    need_photon_ports: bool,
    need_roblox_ports: bool,
}

impl DynamicFilterPlan {
    fn from_config(cfg: &AppConfig, effective_quic_mode: QuicMode) -> Self {
        let all_mode = cfg.filter_mode == FilterMode::AllExceptExclude;

        let mut need_http_80 = all_mode;
        let mut need_cf_alt_ports = all_mode;
        let mut need_ws_alt_ports = all_mode;
        let mut extra_tcp_ports: Vec<u16> = Vec::new();

        if cfg.user_include_enabled {
            for site in &cfg.user_sites {
                if site.list_kind != SiteListKind::Include || !cfg.is_user_site_effectively_enabled(site) {
                    continue;
                }
                if site.domain.contains("cloudflare") {
                    need_cf_alt_ports = true;
                }
                if let Some(ref url) = site.original_url {
                    let lower = url.trim().to_ascii_lowercase();
                    if lower.starts_with("http://") {
                        need_http_80 = true;
                    }
                    if let Some(port) = extract_explicit_url_port(&lower) {
                        if port == 80 {
                            need_http_80 = true;
                        } else if CLOUDFLARE_ALT_PORTS.contains(&port) {
                            need_cf_alt_ports = true;
                        } else if port != 443 && !extra_tcp_ports.contains(&port) && extra_tcp_ports.len() < 8 {
                            extra_tcp_ports.push(port);
                        }
                    }
                }
            }
        }
        extra_tcp_ports.sort_unstable();

        if !need_http_80 {
            need_http_80 = cfg.probe_targets.iter().any(|t| {
                t.enabled
                    && (t.url.trim().to_ascii_lowercase().starts_with("http://")
                        || t.extra_urls
                            .iter()
                            .any(|u| u.trim().to_ascii_lowercase().starts_with("http://")))
            });
        }

        let need_discord_voice = all_mode
            || cfg.game_filter_enabled
            || cfg
                .site_groups
                .iter()
                .any(|g| g.enabled && g.id == "grp-discord")
            || (cfg.user_include_enabled
                && cfg.user_sites.iter().any(|s| {
                    s.list_kind == SiteListKind::Include
                        && cfg.is_user_site_effectively_enabled(s)
                        && s.domain.contains("discord")
                }));

        if !need_cf_alt_ports {
            let cf_sub_enabled = cfg.site_groups.iter().any(|g| {
                g.enabled
                    && g.list_kind == SiteListKind::Include
                    && (g.id == "grp-cloudflare"
                        || g.subgroups
                            .iter()
                            .any(|s| s.enabled && s.id == "sub-cloudflare"))
            });
            let has_cf_ip_source = cfg.ip_rules.iter().any(|r| {
                r.enabled && r.list_kind == SiteListKind::Include
            }) || cfg.sources.iter().any(|s| {
                s.enabled
                    && s.effective_list_kind() == SiteListKind::Include
                    && (s.cidr_count > 0 || !s.cached_cidrs.is_empty())
            });
            need_cf_alt_ports = need_discord_voice || cf_sub_enabled || has_cf_ip_source;
        }

        if !need_ws_alt_ports {
            let dev_ai_enabled = cfg.site_groups.iter().any(|g| {
                g.enabled
                    && g.list_kind == SiteListKind::Include
                    && matches!(g.id.as_str(), "grp-ai-dev" | "grp-ai" | "grp-dev" | "grp-dev-ai")
            });
            let ws_user_site = cfg.user_include_enabled
                && cfg.user_sites.iter().any(|s| {
                    s.list_kind == SiteListKind::Include
                        && cfg.is_user_site_effectively_enabled(s)
                        && (s.domain.contains("figma")
                            || s.domain.contains("notion")
                            || s.domain.contains("cursor"))
                });
            need_ws_alt_ports = need_cf_alt_ports || dev_ai_enabled || ws_user_site;
        }

        let need_quic_udp =
            effective_quic_mode != QuicMode::Passthrough || cfg.youtube_ws_enabled;
        let game_port_ranges = if cfg.game_filter_enabled {
            parse_port_ranges(&cfg.game_filter_ports)
        } else {
            Vec::new()
        };
        let need_photon_ports = config_has_photon_include_cidrs(cfg);
        let need_roblox_ports = config_needs_roblox_udp(cfg);

        Self {
            need_http_80,
            need_cf_alt_ports,
            need_ws_alt_ports,
            extra_tcp_ports,
            need_quic_udp,
            need_discord_voice,
            game_filter_enabled: cfg.game_filter_enabled,
            game_port_ranges,
            need_photon_ports,
            need_roblox_ports,
        }
    }

    fn summary_localized(&self, en: bool) -> String {
        let mut tcp = vec!["443".to_string()];
        if self.need_http_80 {
            tcp.insert(0, "80".to_string());
        }
        if self.need_cf_alt_ports {
            tcp.push("CF-alt".to_string());
        }
        if self.need_ws_alt_ports {
            tcp.push("WS-alt".to_string());
        }
        for &p in &self.extra_tcp_ports {
            tcp.push(p.to_string());
        }
        if self.game_filter_enabled {
            tcp.push(if en { "Games" } else { "Игры" }.to_string());
        } else if self.need_photon_ports {
            tcp.push("Photon".to_string());
        }

        let mut udp = Vec::new();
        if self.need_quic_udp {
            udp.push("QUIC/443");
        }
        if self.need_discord_voice {
            udp.push("Discord Voice");
        }
        if self.game_filter_enabled {
            udp.push(if en { "Games" } else { "Игры" });
        } else {
            if self.need_photon_ports {
                udp.push("Photon");
            }
            if self.need_roblox_ports {
                udp.push("Roblox");
            }
        }

        let udp_str = if udp.is_empty() {
            if en {
                "off".to_string()
            } else {
                "откл.".to_string()
            }
        } else {
            udp.join(", ")
        };

        format!("TCP [{}], UDP [{}]", tcp.join(", "), udp_str)
    }
}

#[inline]
fn config_needs_dns_handle(cfg: &AppConfig, effective_quic_mode: QuicMode) -> bool {
    cfg.doh_enabled
        || cfg.adblock_enabled
        || effective_quic_mode == QuicMode::DropFallbackTcp
        || cfg.youtube_ws_enabled
}

#[inline]
fn port_range_covered(ranges: &[(u16, u16)], start: u16, end: u16) -> bool {
    ranges.iter().any(|&(rs, re)| rs <= start && re >= end)
}

fn compute_filter_signature(
    cfg: &AppConfig,
    effective_quic_mode: QuicMode,
    needs_tlsrec: bool,
    needs_syndata: bool,
    needs_youtube_ws: bool,
) -> String {
    let plan = DynamicFilterPlan::from_config(cfg, effective_quic_mode);
    let tcp = if needs_tlsrec {
        build_tcp_outbound_filter_tlsrec(&plan)
    } else {
        build_tcp_outbound_filter_with_syn(&plan, true, needs_syndata, needs_youtube_ws)
    };
    let udp = build_udp_outbound_filter(&plan, true).unwrap_or_default();
    let dns_needed = config_needs_dns_handle(cfg, effective_quic_mode);
    let tg_nat = config_needs_tg_web_nat(cfg);
    format!(
        "tlsrec={needs_tlsrec}|syn={needs_syndata}|ytws={needs_youtube_ws}|dns={dns_needed}|tgnat={tg_nat}|tcp={tcp}|udp={udp}"
    )
}

#[cfg(test)]
fn build_tcp_outbound_filter(plan: &DynamicFilterPlan, exclude_tls_appdata_in_kernel: bool) -> String {
    build_tcp_outbound_filter_with_syn(plan, exclude_tls_appdata_in_kernel, false, false)
}

fn build_tcp_outbound_filter_with_syn(
    plan: &DynamicFilterPlan,
    exclude_tls_appdata_in_kernel: bool,
    capture_syn_443: bool,
    capture_empty_443_for_ws: bool,
) -> String {
    let mut tcp_clauses = Vec::with_capacity(12);
    let mut added_ports: Vec<u16> = Vec::with_capacity(12);
    if plan.need_http_80 {
        tcp_clauses.push("tcp.DstPort == 80".to_string());
        added_ports.push(80);
    }
    tcp_clauses.push("tcp.DstPort == 443".to_string());
    added_ports.push(443);
    if plan.need_cf_alt_ports {
        for &p in CLOUDFLARE_ALT_PORTS {
            if !added_ports.contains(&p) {
                tcp_clauses.push(format!("tcp.DstPort == {p}"));
                added_ports.push(p);
            }
        }
    }
    if plan.need_ws_alt_ports {
        for &p in WS_ALT_PORTS {
            if !added_ports.contains(&p) {
                tcp_clauses.push(format!("tcp.DstPort == {p}"));
                added_ports.push(p);
            }
        }
    }
    for &p in &plan.extra_tcp_ports {
        if !added_ports.contains(&p) {
            tcp_clauses.push(format!("tcp.DstPort == {p}"));
            added_ports.push(p);
        }
    }

    if plan.game_filter_enabled {
        for &(start, end) in &plan.game_port_ranges {
            if start == end {
                tcp_clauses.push(format!("tcp.DstPort == {start}"));
            } else {
                tcp_clauses.push(format!("(tcp.DstPort >= {start} and tcp.DstPort <= {end})"));
            }
        }
        if plan.need_photon_ports {
            if !port_range_covered(&plan.game_port_ranges, 4530, 4533) {
                tcp_clauses.push("(tcp.DstPort >= 4530 and tcp.DstPort <= 4533)".to_string());
            }
            if !port_range_covered(&plan.game_port_ranges, 19090, 19093) {
                tcp_clauses.push("(tcp.DstPort >= 19090 and tcp.DstPort <= 19093)".to_string());
            }
        }
    } else if plan.need_photon_ports {
        tcp_clauses.push("(tcp.DstPort >= 4530 and tcp.DstPort <= 4533)".to_string());
        tcp_clauses.push("(tcp.DstPort >= 19090 and tcp.DstPort <= 19093)".to_string());
    }

    // WinDivert 2.2 does not support `!(compound_expr)` — use De Morgan equivalent verified against WinDivertHelperCompileFilter.
    // Exclude TLS Application Data (0x17 0x03 0x03) in kernel, but keep ChangeCipherSpec (0x14) eligible
    // so TLS 1.3 middlebox-compat HelloRetryRequest flights (6B CCS + ClientHello #2) are still desynced.
    let tcp_appdata_guard = if exclude_tls_appdata_in_kernel {
        " and (tcp.PayloadLength < 3 or tcp.Payload[0] != 0x17 or tcp.Payload[1] != 0x03 or tcp.Payload[2] != 0x03)"
    } else {
        ""
    };

    if capture_empty_443_for_ws {
        // Opt-in YouTube WS: capture all outbound TCP/443 packets (including SYN, ACK,
        // ChangeCipherSpec 0x14, and TLS AppData 0x17) so post-handshake window scaling
        // compensation applies to every outbound packet on googlevideo.com flows.
        let other_clauses: Vec<&str> = tcp_clauses
            .iter()
            .map(String::as_str)
            .filter(|&c| c != "tcp.DstPort == 443")
            .collect();
        if other_clauses.is_empty() {
            "!impostor and outbound and !loopback and tcp and tcp.DstPort == 443".to_string()
        } else {
            format!(
                "!impostor and outbound and !loopback and tcp and (tcp.DstPort == 443 or (tcp.PayloadLength > 0{} and ({})))",
                tcp_appdata_guard,
                other_clauses.join(" or ")
            )
        }
    } else if capture_syn_443 {
        format!(
            "!impostor and outbound and !loopback and tcp and ((tcp.Syn and !tcp.Ack and tcp.DstPort == 443) or (tcp.PayloadLength > 0{} and ({})))",
            tcp_appdata_guard,
            tcp_clauses.join(" or ")
        )
    } else {
        format!(
            "!impostor and outbound and !loopback and tcp and tcp.PayloadLength > 0{} and ({})",
            tcp_appdata_guard,
            tcp_clauses.join(" or ")
        )
    }
}

fn build_tcp_outbound_filter_tlsrec(plan: &DynamicFilterPlan) -> String {
    let mut other_tcp_clauses = Vec::new();
    let mut added_ports: Vec<u16> = vec![443];
    if plan.need_http_80 {
        other_tcp_clauses.push("tcp.DstPort == 80".to_string());
        added_ports.push(80);
    }
    if plan.need_cf_alt_ports {
        for &p in CLOUDFLARE_ALT_PORTS {
            if !added_ports.contains(&p) {
                other_tcp_clauses.push(format!("tcp.DstPort == {p}"));
                added_ports.push(p);
            }
        }
    }
    if plan.need_ws_alt_ports {
        for &p in WS_ALT_PORTS {
            if !added_ports.contains(&p) {
                other_tcp_clauses.push(format!("tcp.DstPort == {p}"));
                added_ports.push(p);
            }
        }
    }
    for &p in &plan.extra_tcp_ports {
        if !added_ports.contains(&p) {
            other_tcp_clauses.push(format!("tcp.DstPort == {p}"));
            added_ports.push(p);
        }
    }

    if plan.game_filter_enabled {
        for &(start, end) in &plan.game_port_ranges {
            if start == end {
                other_tcp_clauses.push(format!("tcp.DstPort == {start}"));
            } else {
                other_tcp_clauses.push(format!("(tcp.DstPort >= {start} and tcp.DstPort <= {end})"));
            }
        }
        if plan.need_photon_ports {
            if !port_range_covered(&plan.game_port_ranges, 4530, 4533) {
                other_tcp_clauses.push("(tcp.DstPort >= 4530 and tcp.DstPort <= 4533)".to_string());
            }
            if !port_range_covered(&plan.game_port_ranges, 19090, 19093) {
                other_tcp_clauses.push("(tcp.DstPort >= 19090 and tcp.DstPort <= 19093)".to_string());
            }
        }
    } else if plan.need_photon_ports {
        other_tcp_clauses.push("(tcp.DstPort >= 4530 and tcp.DstPort <= 4533)".to_string());
        other_tcp_clauses.push("(tcp.DstPort >= 19090 and tcp.DstPort <= 19093)".to_string());
    }

    if other_tcp_clauses.is_empty() {
        "!impostor and outbound and !loopback and tcp and tcp.DstPort == 443".to_string()
    } else {
        format!(
            "!impostor and outbound and !loopback and ((tcp and tcp.DstPort == 443) or (tcp and tcp.PayloadLength > 0 and ({})))",
            other_tcp_clauses.join(" or ")
        )
    }
}

fn build_udp_outbound_filter(plan: &DynamicFilterPlan, optimized_voice_guard: bool) -> Option<String> {
    let mut udp_clauses = Vec::new();
    if plan.need_quic_udp {
        udp_clauses.push("udp.DstPort == 443".to_string());
    }
    if plan.need_discord_voice {
        let voice_udp_clause = if optimized_voice_guard {
            "(((udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 65535)) and (udp.PayloadLength == 74 or (udp.PayloadLength >= 20 and udp.PayloadLength <= 320 and udp.Payload[4] == 0x21 and udp.Payload[5] == 0x12)))"
        } else {
            "(((udp.DstPort >= 19294 and udp.DstPort <= 19344) or (udp.DstPort >= 50000 and udp.DstPort <= 65535)) and udp.PayloadLength <= 320)"
        };
        udp_clauses.push(voice_udp_clause.to_string());
    }

    if plan.game_filter_enabled {
        for &(start, end) in &plan.game_port_ranges {
            if start == end {
                if start != 53 {
                    udp_clauses.push(format!("udp.DstPort == {start}"));
                }
            } else {
                udp_clauses.push(format!("(udp.DstPort >= {start} and udp.DstPort <= {end})"));
            }
        }
        if plan.need_photon_ports {
            if !port_range_covered(&plan.game_port_ranges, 5055, 5058) {
                udp_clauses.push("(udp.DstPort >= 5055 and udp.DstPort <= 5058)".to_string());
            }
            if !port_range_covered(&plan.game_port_ranges, 27000, 27003) {
                udp_clauses.push("(udp.DstPort >= 27000 and udp.DstPort <= 27003)".to_string());
            }
        }
        if plan.need_roblox_ports && !port_range_covered(&plan.game_port_ranges, 1024, 65535) {
            udp_clauses.push(ROBLOX_WINDIVERT_UDP_CLAUSE.to_string());
        }
    } else {
        if plan.need_photon_ports {
            udp_clauses.push("(udp.DstPort >= 5055 and udp.DstPort <= 5058)".to_string());
            udp_clauses.push("(udp.DstPort >= 27000 and udp.DstPort <= 27003)".to_string());
        }
        if plan.need_roblox_ports {
            udp_clauses.push(ROBLOX_WINDIVERT_UDP_CLAUSE.to_string());
        }
    }

    if udp_clauses.is_empty() {
        return None;
    }

    // Omit `!impostor` on UDP so QUIC Initials re-injected by WFP filters are still handled;
    // `is_own_quic_decoy` and per-flow cutoffs prevent cross-driver loops.
    Some(format!(
        "outbound and !loopback and udp and udp.DstPort != 53 and udp.PayloadLength > 0 and ({})",
        udp_clauses.join(" or ")
    ))
}

#[inline]
fn send_desync_arena(
    api: &WinDivertApi,
    handle: isize,
    addr: &WinDivertAddress,
    arena: &mut DesyncArena,
    batch_addrs: &mut Vec<WinDivertAddress>,
) -> bool {
    if arena.is_empty() {
        return false;
    }
    batch_addrs.clear();
    for &entry in &arena.entries {
        let mut send_addr = *addr;
        send_addr.set_impostor(true);
        if entry.keep_bad_checksum {
            // Keep valid IPv4 header checksum & corrupted TCP/UDP checksum untouched by NIC Tx offload
            send_addr.set_checksum_flags_valid();
        } else {
            send_addr.clear_checksum_flags();
            api.calc_checksums(
                &mut arena.wire_buf[entry.offset..entry.offset + entry.len],
                &mut send_addr,
            );
        }
        batch_addrs.push(send_addr);
    }
    api.send_batch(handle, &arena.wire_buf, batch_addrs).is_ok()
}

#[inline]
fn allow_rate_limited_warn(last_warn: &mut Option<Instant>) -> bool {
    let now = Instant::now();
    if last_warn.is_none_or(|prev| now.duration_since(prev) >= SEND_WARN_LOG_COOLDOWN) {
        *last_warn = Some(now);
        true
    } else {
        false
    }
}

#[inline]
fn send_udp_desync_and_original(
    api: &WinDivertApi,
    handle: isize,
    orig_packet: &[u8],
    orig_addr: &WinDivertAddress,
    arena: &mut DesyncArena,
    logs: &Mutex<VecDeque<LogEntry>>,
    last_warn_at: &mut Option<Instant>,
) -> bool {
    let mut fake_err: Option<std::io::Error> = None;
    for &entry in &arena.entries {
        let mut fake_addr = *orig_addr;
        fake_addr.set_impostor(true);
        let pkt_slice = &mut arena.wire_buf[entry.offset..entry.offset + entry.len];
        if entry.keep_bad_checksum {
            fake_addr.set_checksum_flags_valid();
        } else {
            fake_addr.clear_checksum_flags();
            api.calc_checksums(pkt_slice, &mut fake_addr);
        }
        if let Err(e) = api.send(handle, pkt_slice, &fake_addr) {
            fake_err = Some(e);
        }
    }
    if let Some(e) = fake_err {
        if allow_rate_limited_warn(last_warn_at) {
            push_log_try(
                logs,
                "warn",
                if is_english() {
                    format!("UDP decoy warning: failed to send packet ({e})")
                } else {
                    format!("Предупреждение UDP-декоя: не удалось отправить пакет ({e})")
                },
            );
        }
    }
    match api.send(handle, orig_packet, orig_addr) {
        Ok(_) => true,
        Err(e) => {
            if allow_rate_limited_warn(last_warn_at) {
                push_log_try(
                    logs,
                    "warn",
                    if is_english() {
                        format!("UDP warning: failed to forward original packet ({e})")
                    } else {
                        format!("Предупреждение UDP: не удалось отправить исходный пакет ({e})")
                    },
                );
            }
            false
        }
    }
}

#[inline]
fn maybe_http_first_byte(b: u8) -> bool {
    matches!(b, b'G' | b'P' | b'H' | b'D' | b'O' | b'C')
}

#[inline]
fn flush_passthrough_batch(
    api: &WinDivertApi,
    handle: isize,
    passthrough_buf: &mut Vec<u8>,
    passthrough_addrs: &mut Vec<WinDivertAddress>,
    running: &AtomicBool,
    logs: &Mutex<VecDeque<LogEntry>>,
    last_warn_at: &mut Option<Instant>,
) {
    if passthrough_addrs.is_empty() {
        return;
    }
    if api
        .send_batch(handle, passthrough_buf, passthrough_addrs)
        .is_err()
        && running.load(Ordering::Relaxed)
        && allow_rate_limited_warn(last_warn_at)
    {
        push_log_locked(
            logs,
            "warn",
            loc(
                "Предупреждение: не удалось переслать часть TCP-пакетов",
                "Warning: failed to forward some TCP packets",
            )
            .to_string(),
        );
    }
    passthrough_buf.clear();
    passthrough_addrs.clear();
}

#[inline]
fn record_flow_sni(
    map_lock: &RecentFlowSniMap,
    flow_key: (IpAddr, u16, u16),
    domain: &str,
) {
    if let Ok(mut map) = map_lock.try_lock() {
        let now = Instant::now();
        if map.len() >= 4096 {
            map.retain(|_, (_, ts)| now.duration_since(*ts) < RECENT_FLOW_SNI_TTL);
            if map.len() >= 4096 {
                map.clear();
            }
        }
        map.insert(flow_key, (domain.to_string(), now));
    }
}

#[inline]
fn record_ip_sni(map_lock: &Mutex<FastHashMap<IpAddr, String>>, ip: IpAddr, domain: &str) {
    if let Ok(mut map) = map_lock.try_lock() {
        if let Some(existing) = map.get_mut(&ip) {
            if existing == domain {
                return;
            }
            existing.clear();
            existing.push_str(domain);
            return;
        }
        if map.len() > 2048 {
            map.clear();
        }
        map.insert(ip, domain.to_string());
    }
}

#[inline]
fn register_tlsrec_flow(
    tlsrec_flows: &RwLock<FastHashMap<(IpAddr, u16, u16), TlsRecFlowEntry>>,
    tlsrec_cnt: &AtomicUsize,
    flow_key: (IpAddr, u16, u16),
    shift: TlsRecShift,
) {
    if let Ok(mut map) = tlsrec_flows.write() {
        let now = Instant::now();
        if map.len() >= 2048 {
            map.retain(|_, v| now.duration_since(v.updated_at) < TLSREC_FLOW_IDLE_TTL);
            if map.len() >= 2048 {
                map.clear();
            }
        }
        map.insert(
            flow_key,
            TlsRecFlowEntry {
                shift,
                updated_at: now,
            },
        );
        tlsrec_cnt.store(map.len(), Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
fn outbound_tcp_loop(
    api: Arc<WinDivertApi>,
    handle: isize,
    tlsrec_mode: bool,
    youtube_ws_mode: bool,
    sniff_active: bool,
    running: Arc<AtomicBool>,
    runtime: Arc<RwLock<Option<Arc<ActiveRuntime>>>>,
    runtime_gen: Arc<AtomicU64>,
    inspected: Arc<AtomicU64>,
    desynced: Arc<AtomicU64>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    recent_domains: Arc<Mutex<VecDeque<RecentDomainEntry>>>,
    hop_cache: Arc<Mutex<HopCache>>,
    recent_sni_by_ip: Arc<Mutex<FastHashMap<IpAddr, String>>>,
    recent_flow_sni: RecentFlowSniMap,
    youtube_ws: Arc<Mutex<YoutubeWsManager>>,
    closed_flows: Arc<Mutex<Vec<(IpAddr, u16, u16)>>>,
    tlsrec_flows: TlsRecFlowMap,
    tlsrec_active_count: Arc<AtomicUsize>,
) {
    let mut recv_buf = vec![0u8; RECV_BATCH_BUF_SIZE];
    let mut recv_addrs = vec![WinDivertAddress::default(); RECV_BATCH_MAX];
    let mut batch_ctrl = AdaptiveBatchController::new();
    let mut passthrough_buf: Vec<u8> = Vec::with_capacity(65_535);
    let mut passthrough_addrs: Vec<WinDivertAddress> = Vec::with_capacity(RECV_BATCH_MAX);
    let mut desync_addrs: Vec<WinDivertAddress> = Vec::with_capacity(16);
    let mut arena = DesyncArena::new();
    let mut rst_scratch: Vec<u8> = Vec::with_capacity(64);
    let mut pq_reasm_scratch: Vec<u8> = Vec::with_capacity(4096);
    let recalc_sw_csum = !api.has_calc_checksums();

    let mut established_tcp_flows: FastHashMap<(IpAddr, u16, u16), u8> = FastHashMap::default();
    let mut pending_pq: FastHashMap<(IpAddr, u16, u16), PendingPqAssembly> = FastHashMap::default();
    let mut pq_pool = PqBufferPool::new();
    let mut expired_pq_keys: Vec<(IpAddr, u16, u16)> = Vec::with_capacity(16);
    let mut syndata_attempted: FastHashSet<(IpAddr, u16)> = FastHashSet::default();
    let mut clean_ru_ips = CleanRuIpCache::new();
    let mut boundary_scratch: Vec<u8> = Vec::with_capacity(640);
    let mut dst_ip_buf = String::with_capacity(48);
    let mut time_cache = TimeCache::new();
    let mut last_tcp_warn_at: Option<Instant> = None;

    let mut local_gen: u64 = 0;
    let mut local_rt: Option<Arc<ActiveRuntime>> = None;

    let flush_expired_pq = |pending_pq: &mut FastHashMap<(IpAddr, u16, u16), PendingPqAssembly>,
                            expired_pq_keys: &mut Vec<(IpAddr, u16, u16)>,
                            pq_pool: &mut PqBufferPool| {
        if pending_pq.is_empty() {
            return;
        }
        let now = Instant::now();
        expired_pq_keys.clear();
        for (k, v) in pending_pq.iter() {
            if now.duration_since(v.created_at) >= PQ_PENDING_TTL {
                expired_pq_keys.push(*k);
            }
        }
        for k in expired_pq_keys.drain(..) {
            if let Some(assembly) = pending_pq.remove(&k) {
                for seg in &assembly.segments {
                    let _ = api.send(handle, &seg.bytes, &seg.addr);
                }
                pq_pool.recycle_assembly(assembly);
            }
        }
    };

    let lookup_hop_mss = |uses_autottl: bool, dst_ip: IpAddr| -> (Option<u8>, Option<u16>) {
        if !uses_autottl {
            let mss = hop_cache.lock().ok().and_then(|c| c.lookup_mss(dst_ip));
            return (None, mss);
        }
        // On a cold IP/subnet for AutoTtl, passive SNIFF thread (`inbound_sniff_loop`) may still
        // be recording the SYN-ACK that arrived microseconds before this ClientHello. Wait briefly
        // (up to 3ms) so nearby ISP caches (1-4 hops) do not fall back to unsafe TTL=5 fakes.
        let max_attempts: u8 = if sniff_active { 4 } else { 1 };
        for attempt in 0..max_attempts {
            let (state, mss) = hop_cache
                .lock()
                .ok()
                .map(|c| (c.lookup_hops_state(dst_ip), c.lookup_mss(dst_ip)))
                .unwrap_or((HopLookup::ObservedAmbiguous, None));
            match state {
                HopLookup::Known(h) => return (Some(h), mss),
                HopLookup::ObservedAmbiguous => return (None, mss),
                HopLookup::Miss => {
                    if attempt + 1 < max_attempts {
                        thread::sleep(Duration::from_millis(1));
                    } else {
                        return (None, mss);
                    }
                }
            }
        }
        (None, None)
    };

    while running.load(Ordering::Relaxed) {
        let batch_limit = batch_ctrl.batch_limit();
        // When `pending_pq` holds buffered PQ ClientHello segments, use a bounded 15ms
        // overlapped wait so segments are guaranteed to flush on TTL even in a quiet network.
        let recv_res = if pending_pq.is_empty() {
            api.recv_batch(handle, &mut recv_buf, &mut recv_addrs[..batch_limit])
        } else {
            api.recv_batch_timeout(handle, &mut recv_buf, &mut recv_addrs[..batch_limit], 15)
        };
        let (recv_len, pkt_count) = match recv_res {
            Ok((n, c)) if n > 0 && c > 0 => (n, c),
            Ok(_) => {
                flush_expired_pq(&mut pending_pq, &mut expired_pq_keys, &mut pq_pool);
                continue;
            }
            Err(_) => {
                if !running.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
        };

        batch_ctrl.record_batch(pkt_count);
        inspected.fetch_add(pkt_count as u64, Ordering::Relaxed);

        if let Ok(mut closed) = closed_flows.try_lock() {
            if !closed.is_empty() {
                for key in closed.drain(..) {
                    established_tcp_flows.remove(&key);
                    if let Some(assembly) = pending_pq.remove(&key) {
                        pq_pool.recycle_assembly(assembly);
                    }
                }
            }
        }

        flush_expired_pq(&mut pending_pq, &mut expired_pq_keys, &mut pq_pool);

        let gen = runtime_gen.load(Ordering::Acquire);
        if gen != local_gen {
            local_rt = runtime.read().ok().and_then(|g| g.clone());
            local_gen = gen;
            established_tcp_flows.clear();
            syndata_attempted.clear();
            clean_ru_ips.clear();
        }

        passthrough_buf.clear();
        passthrough_addrs.clear();

        let mut offset = 0usize;
        for addr in recv_addrs.iter().take(pkt_count) {
            let addr = *addr;
            if offset >= recv_len {
                break;
            }
            let pkt_len = if pkt_count == 1 {
                recv_len - offset
            } else {
                match ip_packet_wire_len(&recv_buf[offset..recv_len]) {
                    Some(len) => len,
                    None => break,
                }
            };
            let pkt = &mut recv_buf[offset..offset + pkt_len];
            offset += pkt_len;

            let mut handled = false;

            if !addr.is_loopback() && addr.is_outbound() {
                if let (Some(mut parsed), Some(rt)) = (parse_packet(pkt), local_rt.as_deref()) {
                    if let TransportKind::Tcp {
                        src_port,
                        dst_port,
                        mut seq,
                        flags,
                        ..
                    } = parsed.transport
                    {
                        let flow_key = (parsed.dst_ip, src_port, dst_port);
                        let mut tlsrec_already_shifted = false;

                        if tlsrec_mode
                            && dst_port == 443
                            && tlsrec_active_count.load(Ordering::Relaxed) > 0
                        {
                            let shift_opt = tlsrec_flows
                                .read()
                                .ok()
                                .and_then(|m| m.get(&flow_key).map(|e| e.shift));
                            if let Some(shift) = shift_opt {
                                if (flags & TCP_FLAG_SYN) != 0 {
                                    if let Ok(mut m) = tlsrec_flows.write() {
                                        m.remove(&flow_key);
                                        tlsrec_active_count.store(m.len(), Ordering::Relaxed);
                                    }
                                } else if let Some(new_seq) = shift.translate_outbound_seq(seq) {
                                    rewrite_tcp_seq_in_place_opts(
                                        pkt,
                                        &parsed,
                                        new_seq,
                                        recalc_sw_csum,
                                    );
                                    let is_pq_cont = pending_pq.contains_key(&flow_key);
                                    let is_hrr_ch = !is_pq_cont
                                        && parsed.payload_len >= 43
                                        && is_tls_client_hello_start(
                                            &pkt[parsed.payload_offset
                                                ..parsed.payload_offset + parsed.payload_len],
                                        );
                                    if is_pq_cont || is_hrr_ch {
                                        seq = new_seq;
                                        if let TransportKind::Tcp { seq: ref mut s, .. } =
                                            parsed.transport
                                        {
                                            *s = new_seq;
                                        }
                                        tlsrec_already_shifted = true;
                                    } else {
                                        if youtube_ws_mode {
                                            if let Ok(mut ws) = youtube_ws.lock() {
                                                ws.process_outbound_tcp_in_place_opts(
                                                    pkt,
                                                    &parsed,
                                                    false,
                                                    recalc_sw_csum,
                                                );
                                            }
                                        }
                                        let mut mod_addr = addr;
                                        mod_addr.clear_checksum_flags();
                                        api.calc_checksums(pkt, &mut mod_addr);
                                        passthrough_buf.extend_from_slice(pkt);
                                        passthrough_addrs.push(mod_addr);
                                        handled = true;
                                    }
                                }
                            }
                        }

                        let mut ws_modified_pkt = false;

                        if !handled && youtube_ws_mode && dst_port == 443 {
                            let is_pq_cont = pending_pq.contains_key(&flow_key);
                            let modified = youtube_ws.lock().ok().is_some_and(|mut ws| {
                                ws.process_outbound_tcp_in_place_opts(
                                    pkt,
                                    &parsed,
                                    is_pq_cont,
                                    recalc_sw_csum,
                                )
                            });
                            if modified {
                                if parsed.payload_len == 0 {
                                    let mut mod_addr = addr;
                                    mod_addr.clear_checksum_flags();
                                    api.calc_checksums(pkt, &mut mod_addr);
                                    passthrough_buf.extend_from_slice(pkt);
                                    passthrough_addrs.push(mod_addr);
                                    handled = true;
                                } else {
                                    ws_modified_pkt = true;
                                }
                            }
                        }

                        let active_parsed = parsed;
                        let payload_start = active_parsed.payload_offset;
                        let payload_end = payload_start + active_parsed.payload_len;
                        if !handled
                            && rt.syndata_enabled
                            && dst_port == 443
                            && active_parsed.payload_len == 0
                            && (flags & TCP_FLAG_SYN) != 0
                            && (flags & TCP_FLAG_ACK) == 0
                            && !clean_ru_ips.contains(active_parsed.dst_ip)
                            && !rt.matcher.is_ip_excluded(active_parsed.dst_ip)
                        {
                            let syn_key = (active_parsed.dst_ip, src_port);
                            if syndata_attempted.len() > 4096 {
                                syndata_attempted.clear();
                            }
                            if syndata_attempted.insert(syn_key) {
                                let cached_dom = recent_sni_by_ip
                                    .try_lock()
                                    .ok()
                                    .and_then(|m| m.get(&active_parsed.dst_ip).cloned());
                                let known_target =
                                    rt.matcher.should_desync_syn_ip(active_parsed.dst_ip)
                                        || cached_dom.as_deref().is_some_and(|dom| {
                                            rt.matcher
                                                .should_desync_domain(dom, active_parsed.dst_ip)
                                        });
                                let chosen_strat = cached_dom
                                    .as_deref()
                                    .map(|dom| rt.select_for_domain(dom, active_parsed.dst_ip))
                                    .unwrap_or(rt.default_strat.as_ref());
                                if known_target
                                    && chosen_strat.strategy.syndata_enabled
                                    && apply_tcp_syndata_into(
                                        pkt,
                                        &active_parsed,
                                        &chosen_strat.strategy,
                                        &chosen_strat.fakes,
                                        &mut arena,
                                    )
                                    .is_some()
                                {
                                    flush_passthrough_batch(
                                        &api,
                                        handle,
                                        &mut passthrough_buf,
                                        &mut passthrough_addrs,
                                        &running,
                                        &logs,
                                        &mut last_tcp_warn_at,
                                    );
                                    if send_desync_arena(
                                        &api,
                                        handle,
                                        &addr,
                                        &mut arena,
                                        &mut desync_addrs,
                                    ) {
                                        handled = true;
                                        desynced.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            }
                        }

                        if !handled
                            && active_parsed.payload_len > 0
                            && !clean_ru_ips.contains(active_parsed.dst_ip)
                        {
                            if let Some(mut assembly) = pending_pq.remove(&flow_key) {
                                if seq == assembly.expected_next_seq {
                                    let payload = &pkt[payload_start..payload_end];
                                    let cur_tls = scan_sni_extension_bytes(payload);
                                    let boundary_tls = if cur_tls.is_none() {
                                        if let Some(prev) = assembly.segments.last() {
                                            let prev_payload = &prev.bytes[prev.parsed.payload_offset
                                                ..prev.parsed.payload_offset + prev.parsed.payload_len];
                                            let tail_len = prev_payload.len().min(300);
                                            let head_len = payload.len().min(300);
                                            boundary_scratch.clear();
                                            boundary_scratch.extend_from_slice(
                                                &prev_payload[prev_payload.len() - tail_len..],
                                            );
                                            boundary_scratch.extend_from_slice(&payload[..head_len]);
                                            scan_sni_extension_bytes(&boundary_scratch)
                                        } else {
                                            None
                                        }
                                    } else {
                                        None
                                    };

                                    let domain_tls_opt = cur_tls.as_ref().or(boundary_tls.as_ref());
                                    let domain_opt = domain_tls_opt.map(|t| t.sni.as_str());

                                    let next_accum =
                                        assembly.accumulated_payload_len.saturating_add(payload.len());

                                    if domain_opt.is_none()
                                        && pq_needs_more_segments(
                                            assembly.segments.len() + 1,
                                            next_accum,
                                            assembly.expected_total_len,
                                        )
                                    {
                                        let mut seg_addr = addr;
                                        if ws_modified_pkt || tlsrec_already_shifted {
                                            seg_addr.clear_checksum_flags();
                                            api.calc_checksums(pkt, &mut seg_addr);
                                        }
                                        assembly.segments.push(BufferedPqPacket {
                                            bytes: pq_pool.alloc_from(pkt),
                                            addr: seg_addr,
                                            parsed: active_parsed,
                                        });
                                        assembly.accumulated_payload_len = next_accum;
                                        assembly.expected_next_seq =
                                            seq.wrapping_add(active_parsed.payload_len as u32);
                                        assembly.tlsrec_already_shifted |= tlsrec_already_shifted;
                                        pending_pq.insert(flow_key, assembly);
                                        handled = true;
                                    } else {
                                        let mut desync_pq = false;
                                        let mut chosen_strat = rt.default_strat.as_ref();
                                        let mut ws_reset_pq = false;
                                        if let Some(domain) = domain_opt {
                                            let should = rt.matcher.should_desync_domain(
                                                domain,
                                                active_parsed.dst_ip,
                                            );
                                            if should {
                                                clean_ru_ips.taint_and_remove(active_parsed.dst_ip);
                                            } else if rt.matcher.is_ru_clean_domain(domain)
                                                && !rt.matcher.is_ip_included(active_parsed.dst_ip)
                                            {
                                                clean_ru_ips.insert(active_parsed.dst_ip);
                                            }
                                            record_ip_sni(
                                                &recent_sni_by_ip,
                                                active_parsed.dst_ip,
                                                domain,
                                            );
                                            record_flow_sni(&recent_flow_sni, flow_key, domain);
                                            if youtube_ws_mode && dst_port == 443 {
                                                if let Some(seg1) = assembly.segments.first() {
                                                    if youtube_ws.lock().ok().is_some_and(|mut ws| {
                                                        ws.on_outbound_client_hello(
                                                            &seg1.bytes,
                                                            &seg1.parsed,
                                                            domain,
                                                        ) == ClientHelloWsAction::ResetAndDrop
                                                    }) {
                                                        ws_reset_pq = true;
                                                    }
                                                }
                                            }
                                            let dst_ip_str = format_ip_into(
                                                active_parsed.dst_ip,
                                                &mut dst_ip_buf,
                                            );
                                            let pq_proto = if domain_tls_opt
                                                .is_some_and(|t| t.has_ech)
                                            {
                                                "TLS-ECH"
                                            } else {
                                                "TLS"
                                            };
                                            if ws_reset_pq {
                                                record_recent_domain(
                                                    &recent_domains,
                                                    domain,
                                                    "RST",
                                                    false,
                                                    dst_ip_str,
                                                    dst_port,
                                                    "rst",
                                                    "ws_retry",
                                                    time_cache.now_hms(),
                                                );
                                            } else {
                                                record_recent_domain(
                                                    &recent_domains,
                                                    domain,
                                                    pq_proto,
                                                    should,
                                                    dst_ip_str,
                                                    dst_port,
                                                    if should { "bypass" } else { "direct" },
                                                    "pq_tls",
                                                    time_cache.now_hms(),
                                                );
                                            }
                                            desync_pq = should;
                                            if should {
                                                chosen_strat = rt.select_for_domain(domain, active_parsed.dst_ip);
                                            }
                                        }

                                        if established_tcp_flows.len() > 8192 {
                                            established_tcp_flows.clear();
                                        }
                                        established_tcp_flows.insert(flow_key, 2);

                                        if ws_reset_pq {
                                            if let Some(seg1) = assembly.segments.first() {
                                                flush_passthrough_batch(
                                                    &api,
                                                    handle,
                                                    &mut passthrough_buf,
                                                    &mut passthrough_addrs,
                                                    &running,
                                                    &logs,
                                                    &mut last_tcp_warn_at,
                                                );
                                                send_bidirectional_ws_rst(
                                                    &api,
                                                    handle,
                                                    &seg1.bytes,
                                                    &seg1.parsed,
                                                    &seg1.addr,
                                                    &mut rst_scratch,
                                                );
                                                handled = true;
                                            }
                                        } else if desync_pq {
                                            // Reassemble contiguous PQ ClientHello segments for accurate SNI/split/MSS handling.
                                            let mut reasm_sent = false;
                                            let total_len: usize = assembly
                                                .segments
                                                .iter()
                                                .map(|s| s.parsed.payload_len)
                                                .sum::<usize>()
                                                .saturating_add(payload.len());
                                            if total_len <= 4096 {
                                                if let Some(seg1) = assembly.segments.first() {
                                                    pq_reasm_scratch.clear();
                                                    for s in &assembly.segments {
                                                        pq_reasm_scratch.extend_from_slice(
                                                            &s.bytes[s.parsed.payload_offset
                                                                ..s.parsed.payload_offset
                                                                    + s.parsed.payload_len],
                                                        );
                                                    }
                                                    pq_reasm_scratch.extend_from_slice(payload);

                                                    let reasm_tls =
                                                        parse_tls_client_hello(&pq_reasm_scratch);
                                                    let (hops, mss) = lookup_hop_mss(
                                                        chosen_strat.uses_autottl,
                                                        active_parsed.dst_ip,
                                                    );

                                                    if let Some(outcome) =
                                                        apply_tcp_desync_reassembled_into(
                                                            &seg1.bytes,
                                                            &seg1.parsed,
                                                            &pq_reasm_scratch,
                                                            &chosen_strat.strategy,
                                                            &chosen_strat.fakes,
                                                            reasm_tls.as_ref(),
                                                            hops,
                                                            mss,
                                                            true,
                                                            !(assembly.tlsrec_already_shifted
                                                                || tlsrec_already_shifted)
                                                                && tlsrec_mode
                                                                && dst_port == 443,
                                                            &mut arena,
                                                        )
                                                    {
                                                        if let Some(shift) = outcome.tlsrec_shift {
                                                            register_tlsrec_flow(
                                                                &tlsrec_flows,
                                                                &tlsrec_active_count,
                                                                flow_key,
                                                                shift,
                                                            );
                                                        }
                                                        flush_passthrough_batch(
                                                            &api,
                                                            handle,
                                                            &mut passthrough_buf,
                                                            &mut passthrough_addrs,
                                                            &running,
                                                            &logs,
                                                            &mut last_tcp_warn_at,
                                                        );
                                                        if send_desync_arena(
                                                            &api,
                                                            handle,
                                                            &seg1.addr,
                                                            &mut arena,
                                                            &mut desync_addrs,
                                                        ) {
                                                            reasm_sent = true;
                                                            handled = true;
                                                            desynced.fetch_add(1, Ordering::Relaxed);
                                                        }
                                                    }
                                                }
                                            }
                                            if !reasm_sent {
                                                // Safe fallback: forward original segments intact in strict FIFO order.
                                                for seg in &assembly.segments {
                                                    passthrough_buf.extend_from_slice(&seg.bytes);
                                                    passthrough_addrs.push(seg.addr);
                                                }
                                            }
                                        } else {
                                            for seg in &assembly.segments {
                                                passthrough_buf.extend_from_slice(&seg.bytes);
                                                passthrough_addrs.push(seg.addr);
                                            }
                                        }
                                        pq_pool.recycle_assembly(assembly);
                                    }
                                } else {
                                    for seg in &assembly.segments {
                                        passthrough_buf.extend_from_slice(&seg.bytes);
                                        passthrough_addrs.push(seg.addr);
                                    }
                                    pq_pool.recycle_assembly(assembly);
                                }
                            }

                            if !handled {
                                let first_byte = pkt[payload_start];
                                let maybe_ccs_ch = first_byte == 0x14
                                    && active_parsed.payload_len >= 49
                                    && pkt[payload_start + 6] == 0x16;
                                if first_byte != 0x17
                                    && first_byte != 0x15
                                    && (first_byte != 0x14 || maybe_ccs_ch)
                                {
                                    let is_ch_start =
                                        is_tls_client_hello_start(&pkt[payload_start..payload_end]);
                                    let already_established = !is_ch_start
                                        && established_tcp_flows
                                            .get(&flow_key)
                                            .copied()
                                            .unwrap_or(0)
                                            >= 2;

                                    if !already_established {
                                        let tls = if is_ch_start {
                                            parse_tls_client_hello(&pkt[payload_start..payload_end])
                                        } else {
                                            None
                                        };

                                        if is_ch_start && tls.is_none() {
                                            if let Some(expected_len) =
                                                tls_client_hello_expected_len(
                                                    &pkt[payload_start..payload_end],
                                                )
                                            {
                                                if expected_len > active_parsed.payload_len
                                                    && active_parsed.payload_len >= 100
                                                {
                                                    if pending_pq.len() >= 64 {
                                                        flush_passthrough_batch(
                                                            &api,
                                                            handle,
                                                            &mut passthrough_buf,
                                                            &mut passthrough_addrs,
                                                            &running,
                                                            &logs,
                                                            &mut last_tcp_warn_at,
                                                        );
                                                        for (_, old) in pending_pq.drain() {
                                                            for seg in &old.segments {
                                                                let _ = api.send(
                                                                    handle,
                                                                    &seg.bytes,
                                                                    &seg.addr,
                                                                );
                                                            }
                                                            pq_pool.recycle_assembly(old);
                                                        }
                                                    }
                                                    let mut seg_addr = addr;
                                                    if ws_modified_pkt || tlsrec_already_shifted {
                                                        seg_addr.clear_checksum_flags();
                                                        api.calc_checksums(pkt, &mut seg_addr);
                                                    }
                                                    let mut segs =
                                                        Vec::with_capacity(PQ_MAX_SEGMENTS);
                                                    segs.push(BufferedPqPacket {
                                                        bytes: pq_pool.alloc_from(pkt),
                                                        addr: seg_addr,
                                                        parsed: active_parsed,
                                                    });
                                                    pending_pq.insert(
                                                        flow_key,
                                                        PendingPqAssembly {
                                                            segments: segs,
                                                            expected_total_len: expected_len,
                                                            accumulated_payload_len: active_parsed
                                                                .payload_len,
                                                            expected_next_seq: seq.wrapping_add(
                                                                active_parsed.payload_len as u32,
                                                            ),
                                                            tlsrec_already_shifted,
                                                            created_at: Instant::now(),
                                                        },
                                                    );
                                                    handled = true;
                                                }
                                            }
                                        }

                                        if !handled {
                                            let payload = &pkt[payload_start..payload_end];
                                            let http = if tls.is_none()
                                                && !is_ch_start
                                                && maybe_http_first_byte(first_byte)
                                            {
                                                parse_http_request(payload)
                                            } else {
                                                None
                                            };

                                            let matched_domain = tls
                                                .as_ref()
                                                .map(|t| t.sni.as_str())
                                                .or_else(|| {
                                                    http.as_ref().map(|h| h.host.as_str())
                                                });

                                            if let Some(domain) = matched_domain {
                                                let proto_name = if let Some(ref t) = tls {
                                                    if t.has_ech {
                                                        "TLS-ECH"
                                                    } else {
                                                        "TLS"
                                                    }
                                                } else if http
                                                    .as_ref()
                                                    .is_some_and(|h| h.is_upgrade)
                                                {
                                                    "WS"
                                                } else {
                                                    "HTTP"
                                                };
                                                let should = rt.matcher.should_desync_domain(
                                                    domain,
                                                    active_parsed.dst_ip,
                                                );
                                                if should {
                                                    clean_ru_ips
                                                        .taint_and_remove(active_parsed.dst_ip);
                                                } else if rt.matcher.is_ru_clean_domain(domain)
                                                    && !rt
                                                        .matcher
                                                        .is_ip_included(active_parsed.dst_ip)
                                                {
                                                    clean_ru_ips.insert(active_parsed.dst_ip);
                                                }
                                                record_ip_sni(
                                                    &recent_sni_by_ip,
                                                    active_parsed.dst_ip,
                                                    domain,
                                                );
                                                record_flow_sni(&recent_flow_sni, flow_key, domain);

                                                let ws_reset_now = youtube_ws_mode
                                                    && tls.is_some()
                                                    && dst_port == 443
                                                    && youtube_ws.lock().ok().is_some_and(|mut ws| {
                                                        ws.on_outbound_client_hello(
                                                            pkt,
                                                            &active_parsed,
                                                            domain,
                                                        ) == ClientHelloWsAction::ResetAndDrop
                                                    });

                                                let dst_ip_str = format_ip_into(
                                                    active_parsed.dst_ip,
                                                    &mut dst_ip_buf,
                                                );
                                                if ws_reset_now {
                                                    record_recent_domain(
                                                        &recent_domains,
                                                        domain,
                                                        "RST",
                                                        false,
                                                        dst_ip_str,
                                                        dst_port,
                                                        "rst",
                                                        "ws_retry",
                                                        time_cache.now_hms(),
                                                    );
                                                } else {
                                                    record_recent_domain(
                                                        &recent_domains,
                                                        domain,
                                                        proto_name,
                                                        should,
                                                        dst_ip_str,
                                                        dst_port,
                                                        if should { "bypass" } else { "direct" },
                                                        if should {
                                                            if rt
                                                                .matcher
                                                                .is_ip_included(active_parsed.dst_ip)
                                                            {
                                                                "cidr"
                                                            } else {
                                                                "list"
                                                            }
                                                        } else {
                                                            "pass"
                                                        },
                                                        time_cache.now_hms(),
                                                    );
                                                }

                                                if tls.is_some() {
                                                    if established_tcp_flows.len() > 8192 {
                                                        established_tcp_flows.clear();
                                                    }
                                                    established_tcp_flows.insert(flow_key, 2);
                                                }

                                                if ws_reset_now {
                                                    flush_passthrough_batch(
                                                        &api,
                                                        handle,
                                                        &mut passthrough_buf,
                                                        &mut passthrough_addrs,
                                                        &running,
                                                        &logs,
                                                        &mut last_tcp_warn_at,
                                                    );
                                                    send_bidirectional_ws_rst(
                                                        &api,
                                                        handle,
                                                        pkt,
                                                        &active_parsed,
                                                        &addr,
                                                        &mut rst_scratch,
                                                    );
                                                    handled = true;
                                                } else if should {
                                                    let chosen_strat =
                                                        rt.select_for_domain(domain, active_parsed.dst_ip);
                                                    let (hops, mss) = lookup_hop_mss(
                                                        chosen_strat.uses_autottl,
                                                        active_parsed.dst_ip,
                                                    );

                                                    if let Some(outcome) = apply_tcp_desync_into(
                                                        pkt,
                                                        &active_parsed,
                                                        &chosen_strat.strategy,
                                                        &chosen_strat.fakes,
                                                        tls.as_ref(),
                                                        http.as_ref(),
                                                        hops,
                                                        mss,
                                                        true,
                                                        !tlsrec_already_shifted
                                                            && tlsrec_mode
                                                            && dst_port == 443,
                                                        &mut arena,
                                                    ) {
                                                        // Register shift before sending so inbound ACK cannot race
                                                        if let Some(shift) = outcome.tlsrec_shift {
                                                            register_tlsrec_flow(
                                                                &tlsrec_flows,
                                                                &tlsrec_active_count,
                                                                flow_key,
                                                                shift,
                                                            );
                                                        }
                                                        flush_passthrough_batch(
                                                            &api,
                                                            handle,
                                                            &mut passthrough_buf,
                                                            &mut passthrough_addrs,
                                                            &running,
                                                            &logs,
                                                            &mut last_tcp_warn_at,
                                                        );
                                                        if send_desync_arena(
                                                            &api,
                                                            handle,
                                                            &addr,
                                                            &mut arena,
                                                            &mut desync_addrs,
                                                        ) {
                                                            handled = true;
                                                            desynced.fetch_add(
                                                                1,
                                                                Ordering::Relaxed,
                                                            );
                                                        }
                                                    }
                                                }
                                            } else {
                                                if established_tcp_flows.len() > 8192 {
                                                    established_tcp_flows.clear();
                                                }
                                                let entry = established_tcp_flows
                                                    .entry(flow_key)
                                                    .or_insert(0);
                                                let prev_count = *entry;
                                                *entry = entry.saturating_add(1);

                                                if prev_count < 2
                                                    && !is_ch_start
                                                    && dst_port >= 1024
                                                    && (rt.game_filter_enabled
                                                        || is_photon_tcp_port(dst_port))
                                                    && rt.matcher.should_desync_game_ip(
                                                        active_parsed.dst_ip,
                                                        rt.game_filter_enabled,
                                                    )
                                                {
                                                    let chosen_strat = &rt.default_strat;
                                                    let (hops, mss) = lookup_hop_mss(
                                                        chosen_strat.uses_autottl,
                                                        active_parsed.dst_ip,
                                                    );
                                                    if apply_tcp_desync_into(
                                                        pkt,
                                                        &active_parsed,
                                                        &chosen_strat.strategy,
                                                        &chosen_strat.fakes,
                                                        None,
                                                        None,
                                                        hops,
                                                        mss,
                                                        true,
                                                        false,
                                                        &mut arena,
                                                    )
                                                    .is_some()
                                                    {
                                                        flush_passthrough_batch(
                                                            &api,
                                                            handle,
                                                            &mut passthrough_buf,
                                                            &mut passthrough_addrs,
                                                            &running,
                                                            &logs,
                                                            &mut last_tcp_warn_at,
                                                        );
                                                        if send_desync_arena(
                                                            &api,
                                                            handle,
                                                            &addr,
                                                            &mut arena,
                                                            &mut desync_addrs,
                                                        ) {
                                                            handled = true;
                                                            desynced.fetch_add(1, Ordering::Relaxed);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if !handled && (ws_modified_pkt || tlsrec_already_shifted) {
                            let mut mod_addr = addr;
                            mod_addr.clear_checksum_flags();
                            api.calc_checksums(pkt, &mut mod_addr);
                            passthrough_buf.extend_from_slice(pkt);
                            passthrough_addrs.push(mod_addr);
                            handled = true;
                        }
                    }
                }
            }

            if !handled {
                passthrough_buf.extend_from_slice(pkt);
                passthrough_addrs.push(addr);
            }
        }

        flush_passthrough_batch(
            &api,
            handle,
            &mut passthrough_buf,
            &mut passthrough_addrs,
            &running,
            &logs,
            &mut last_tcp_warn_at,
        );
    }

    for (_, assembly) in pending_pq.drain() {
        for seg in &assembly.segments {
            let _ = api.send(handle, &seg.bytes, &seg.addr);
        }
    }
}

/// Sends a clean bidirectional RST (inbound RST to local client + outbound RST|ACK to server)
/// for cold-cache YouTube WS (`wssize_first_retry`).
fn send_bidirectional_ws_rst(
    api: &WinDivertApi,
    handle: isize,
    orig_pkt: &[u8],
    parsed: &ParsedPacket,
    orig_addr: &WinDivertAddress,
    scratch: &mut Vec<u8>,
) {
    if build_tcp_rst_into(orig_pkt, parsed, true, false, scratch) {
        let mut in_addr = *orig_addr;
        in_addr.set_outbound(false);
        in_addr.set_impostor(true);
        in_addr.clear_checksum_flags();
        api.calc_checksums(scratch, &mut in_addr);
        let _ = api.send(handle, scratch, &in_addr);
    }
    if build_tcp_rst_into(orig_pkt, parsed, false, true, scratch) {
        let mut out_addr = *orig_addr;
        out_addr.set_outbound(true);
        out_addr.set_impostor(true);
        out_addr.clear_checksum_flags();
        api.calc_checksums(scratch, &mut out_addr);
        let _ = api.send(handle, scratch, &out_addr);
    }
}

#[allow(clippy::too_many_arguments)]
fn outbound_udp_loop(
    api: Arc<WinDivertApi>,
    handle: isize,
    running: Arc<AtomicBool>,
    runtime: Arc<RwLock<Option<Arc<ActiveRuntime>>>>,
    runtime_gen: Arc<AtomicU64>,
    inspected: Arc<AtomicU64>,
    desynced: Arc<AtomicU64>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    recent_domains: Arc<Mutex<VecDeque<RecentDomainEntry>>>,
    recent_sni_by_ip: Arc<Mutex<FastHashMap<IpAddr, String>>>,
) {
    let mut recv_buf = vec![0u8; UDP_RECV_BUF_SIZE];
    let mut recv_addrs = vec![WinDivertAddress::default(); UDP_RECV_BATCH_MAX];
    let mut passthrough_buf: Vec<u8> = Vec::with_capacity(UDP_RECV_BUF_SIZE);
    let mut passthrough_addrs: Vec<WinDivertAddress> = Vec::with_capacity(UDP_RECV_BATCH_MAX);
    let mut arena = DesyncArena::new();
    let mut icmp_scratch: Vec<u8> = Vec::with_capacity(256);
    let mut udplen_payload_scratch: Vec<u8> = Vec::with_capacity(1280);
    let mut udplen_pkt_scratch: Vec<u8> = Vec::with_capacity(1400);
    let mut dst_ip_buf = String::with_capacity(48);
    let mut quic_domain_scratch = String::with_capacity(128);

    let mut udp_flow_counts: FastHashMap<(IpAddr, u16, u16), u8> = FastHashMap::default();
    let mut voice_flow_counts: FastHashMap<(IpAddr, u16, u16), u16> = FastHashMap::default();
    let mut voice_last_decoy: FastHashMap<(IpAddr, u16, u16), Instant> = FastHashMap::default();
    let mut time_cache = TimeCache::new();
    let mut last_udp_warn_at: Option<Instant> = None;

    let mut local_gen: u64 = 0;
    let mut local_rt: Option<Arc<ActiveRuntime>> = None;

    while running.load(Ordering::Relaxed) {
        let (recv_len, pkt_count) = match api.recv_batch(handle, &mut recv_buf, &mut recv_addrs) {
            Ok((n, c)) if n > 0 && c > 0 => (n, c),
            Ok(_) => continue,
            Err(_) => {
                if !running.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
        };

        inspected.fetch_add(pkt_count as u64, Ordering::Relaxed);

        let gen = runtime_gen.load(Ordering::Acquire);
        if gen != local_gen {
            if let Ok(guard) = runtime.try_read() {
                local_rt = guard.clone();
                local_gen = gen;
                udp_flow_counts.clear();
                voice_flow_counts.clear();
                voice_last_decoy.clear();
            } else if local_rt.is_none() {
                local_rt = runtime.read().ok().and_then(|g| g.clone());
                local_gen = gen;
            }
        }

        passthrough_buf.clear();
        passthrough_addrs.clear();

        let mut offset = 0usize;
        for addr in recv_addrs.iter().take(pkt_count) {
            let addr = *addr;
            if offset >= recv_len {
                break;
            }
            let pkt_len = if pkt_count == 1 {
                recv_len - offset
            } else {
                match ip_packet_wire_len(&recv_buf[offset..recv_len]) {
                    Some(len) => len,
                    None => break,
                }
            };
            let pkt = &recv_buf[offset..offset + pkt_len];
            offset += pkt_len;

            let mut handled = false;

            if !addr.is_loopback() && addr.is_outbound() {
                if let (Some(parsed), Some(rt)) = (parse_packet(pkt), local_rt.as_deref()) {
                    if let TransportKind::Udp { src_port, dst_port } = parsed.transport {
                        let payload =
                            &pkt[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];
                        let is_own_decoy = is_own_quic_decoy(payload);
                        let is_quic = !is_own_decoy && dst_port == 443 && is_quic_initial(payload);
                        let is_quic_drop_flow = !is_own_decoy
                            && !is_quic
                            && dst_port == 443
                            && (rt.effective_quic_mode == QuicMode::DropFallbackTcp
                                || rt.youtube_ws_enabled);
                        let is_voice = !is_own_decoy
                            && !is_quic
                            && !is_quic_drop_flow
                            && is_discord_or_stun_udp(payload);
                        let is_roblox_udp = rt.roblox_udp_enabled
                            && is_roblox_udp_port(dst_port)
                            && is_roblox_as22697_ip(parsed.dst_ip);
                        let is_game = !is_own_decoy
                            && !is_quic
                            && !is_quic_drop_flow
                            && !is_voice
                            && ((rt.game_filter_enabled && dst_port >= 1024)
                                || is_photon_udp_port(dst_port)
                                || is_roblox_udp);

                        if is_voice {
                            let flow_key = (parsed.dst_ip, src_port, dst_port);
                            let strat = rt.select_for_voice();
                            let is_roblox_stun = is_roblox_as22697_ip(parsed.dst_ip);
                            let now = Instant::now();
                            let sent_for_flow = voice_flow_counts.get(&flow_key).copied().unwrap_or(0);
                            let rate_ok = if is_roblox_stun {
                                sent_for_flow < 4
                            } else {
                                sent_for_flow < 24
                                    || voice_last_decoy
                                        .get(&flow_key)
                                        .is_none_or(|t| now.duration_since(*t) >= Duration::from_millis(500))
                            };

                            if rate_ok
                                && rt.matcher.should_desync_udp(parsed.dst_ip, true)
                                && strat.strategy.udp_fake_enabled
                            {
                                if voice_last_decoy.len() > 2048 {
                                    voice_last_decoy.clear();
                                    voice_flow_counts.clear();
                                }
                                voice_last_decoy.insert(flow_key, now);
                                voice_flow_counts.insert(flow_key, sent_for_flow.saturating_add(1));
                                let stun_kind = if is_roblox_stun {
                                    UdpDesyncKind::Roblox
                                } else {
                                    UdpDesyncKind::DiscordVoice
                                };
                                if apply_udp_desync_into(
                                    pkt,
                                    &parsed,
                                    &strat.strategy,
                                    &strat.fakes,
                                    stun_kind,
                                    &mut arena,
                                )
                                .is_some()
                                    && send_udp_desync_and_original(
                                        &api,
                                        handle,
                                        pkt,
                                        &addr,
                                        &mut arena,
                                        &logs,
                                        &mut last_udp_warn_at,
                                    )
                                {
                                    handled = true;
                                    desynced.fetch_add(1, Ordering::Relaxed);
                                    let dst_ip_str =
                                        format_ip_into(parsed.dst_ip, &mut dst_ip_buf);
                                    let voice_label = if is_roblox_as22697_ip(parsed.dst_ip) {
                                        "roblox.voice"
                                    } else {
                                        "discord.voice"
                                    };
                                    record_recent_domain_try(
                                        &recent_domains,
                                        voice_label,
                                        "UDP",
                                        true,
                                        dst_ip_str,
                                        dst_port,
                                        "voice_udp",
                                        "stun",
                                        time_cache.now_hms(),
                                    );
                                }
                            }
                        } else if is_game {
                            let flow_key = (parsed.dst_ip, src_port, dst_port);
                            if udp_flow_counts.len() > 4096 {
                                udp_flow_counts.clear();
                            }
                            let count = udp_flow_counts.entry(flow_key).or_insert(0);
                            let strat = &rt.default_strat;
                            let cutoff = if is_roblox_udp {
                                strat.strategy.udp_cutoff.clamp(2, 3)
                            } else {
                                strat.strategy.udp_cutoff.clamp(2, 4)
                            };

                            if *count < cutoff
                                && rt.matcher.should_desync_game_ip(
                                    parsed.dst_ip,
                                    rt.game_filter_enabled,
                                )
                                && strat.strategy.udp_fake_enabled
                            {
                                *count = count.saturating_add(1);
                                let game_kind = if is_roblox_udp {
                                    UdpDesyncKind::Roblox
                                } else {
                                    UdpDesyncKind::Game
                                };
                                if apply_udp_desync_into(
                                    pkt,
                                    &parsed,
                                    &strat.strategy,
                                    &strat.fakes,
                                    game_kind,
                                    &mut arena,
                                )
                                .is_some()
                                    && send_udp_desync_and_original(
                                        &api,
                                        handle,
                                        pkt,
                                        &addr,
                                        &mut arena,
                                        &logs,
                                        &mut last_udp_warn_at,
                                    )
                                {
                                    handled = true;
                                    desynced.fetch_add(1, Ordering::Relaxed);
                                    if *count == 1 {
                                        let dst_ip_str =
                                            format_ip_into(parsed.dst_ip, &mut dst_ip_buf);
                                        let label = if is_roblox_udp {
                                            "roblox.game"
                                        } else if is_photon_udp_port(dst_port) {
                                            "photon.game"
                                        } else {
                                            "game.udp"
                                        };
                                        record_recent_domain_try(
                                            &recent_domains,
                                            label,
                                            "UDP",
                                            true,
                                            dst_ip_str,
                                            dst_port,
                                            "game_udp",
                                            if rt.game_filter_enabled {
                                                "game_filter"
                                            } else {
                                                "cidr"
                                            },
                                            time_cache.now_hms(),
                                        );
                                    }
                                }
                            }
                        } else if is_quic {
                            let (should_quic, matched_quic_sni) =
                                match parse_quic_initial_sni(payload) {
                                    QuicSniResult::Found(sni) => {
                                        let should = rt
                                            .matcher
                                            .should_desync_domain(&sni, parsed.dst_ip);
                                        let dst_ip_str =
                                            format_ip_into(parsed.dst_ip, &mut dst_ip_buf);
                                        let domain_quic_mode = quic_mode_for_domain(
                                            rt.effective_quic_mode,
                                            Some(&sni),
                                            rt.youtube_ws_enabled,
                                        );
                                        let quic_action = if !should {
                                            "direct"
                                        } else {
                                            match domain_quic_mode {
                                                QuicMode::DropFallbackTcp => "quic_drop",
                                                QuicMode::CryptoSplit => "quic_split",
                                                QuicMode::Desync => "bypass",
                                                QuicMode::Passthrough => "direct",
                                            }
                                        };
                                        record_recent_domain_try(
                                            &recent_domains,
                                            &sni,
                                            "QUIC",
                                            should,
                                            dst_ip_str,
                                            dst_port,
                                            quic_action,
                                            "",
                                            time_cache.now_hms(),
                                        );
                                        record_ip_sni(&recent_sni_by_ip, parsed.dst_ip, &sni);
                                        (should, Some(sni))
                                    }
                                    QuicSniResult::TruncatedClientHello => {
                                        let cached_domain = recent_sni_by_ip
                                            .try_lock()
                                            .ok()
                                            .and_then(|m| m.get(&parsed.dst_ip).cloned());
                                        if let Some(dom) = cached_domain {
                                            let should = rt
                                                .matcher
                                                .should_desync_domain(&dom, parsed.dst_ip);
                                            let domain_quic_mode = quic_mode_for_domain(
                                                rt.effective_quic_mode,
                                                Some(&dom),
                                                rt.youtube_ws_enabled,
                                            );
                                            if should {
                                                let dst_ip_str = format_ip_into(
                                                    parsed.dst_ip,
                                                    &mut dst_ip_buf,
                                                );
                                                let (act, detail) = match domain_quic_mode {
                                                    QuicMode::DropFallbackTcp => {
                                                        ("quic_drop", "icmp")
                                                    }
                                                    QuicMode::CryptoSplit => ("quic_split", ""),
                                                    QuicMode::Desync => ("bypass", "quic"),
                                                    QuicMode::Passthrough => ("direct", ""),
                                                };
                                                record_recent_domain_try(
                                                    &recent_domains,
                                                    &dom,
                                                    "QUIC",
                                                    true,
                                                    dst_ip_str,
                                                    dst_port,
                                                    act,
                                                    detail,
                                                    time_cache.now_hms(),
                                                );
                                            }
                                            (should, Some(dom))
                                        } else {
                                            (rt.matcher.should_desync_ip_only(parsed.dst_ip), None)
                                        }
                                    }
                                    QuicSniResult::NotInitial => {
                                        let cached_domain = recent_sni_by_ip
                                            .try_lock()
                                            .ok()
                                            .and_then(|m| m.get(&parsed.dst_ip).cloned());
                                        if let Some(dom) = cached_domain {
                                            let should = rt
                                                .matcher
                                                .should_desync_domain(&dom, parsed.dst_ip);
                                            (should, Some(dom))
                                        } else {
                                            (false, None)
                                        }
                                    }
                                };

                            if should_quic {
                                let domain_quic_mode = quic_mode_for_domain(
                                    rt.effective_quic_mode,
                                    matched_quic_sni.as_deref(),
                                    rt.youtube_ws_enabled,
                                );
                                match domain_quic_mode {
                                    QuicMode::DropFallbackTcp => {
                                        if build_icmp_port_unreachable_into(
                                            pkt,
                                            &parsed,
                                            &mut icmp_scratch,
                                        ) {
                                            let mut icmp_addr = addr;
                                            icmp_addr.set_outbound(false);
                                            icmp_addr.set_impostor(true);
                                            icmp_addr.clear_checksum_flags();
                                            api.calc_checksums(&mut icmp_scratch, &mut icmp_addr);
                                            let _ = api.send(handle, &icmp_scratch, &icmp_addr);
                                        }
                                        handled = true;
                                        desynced.fetch_add(1, Ordering::Relaxed);
                                    }
                                    QuicMode::Desync => {
                                        let flow_key = (parsed.dst_ip, src_port, dst_port);
                                        if udp_flow_counts.len() > 4096 {
                                            udp_flow_counts.clear();
                                        }
                                        let count = udp_flow_counts.entry(flow_key).or_insert(0);
                                        let strat = matched_quic_sni
                                            .as_deref()
                                            .map(|d| rt.select_for_domain(d, parsed.dst_ip))
                                            .unwrap_or(&rt.default_strat);
                                        let cutoff = strat.strategy.udp_cutoff.max(1);
                                        if *count < cutoff && strat.strategy.udp_fake_enabled {
                                            *count = count.saturating_add(1);
                                            if apply_udp_desync_into(
                                                pkt,
                                                &parsed,
                                                &strat.strategy,
                                                &strat.fakes,
                                                UdpDesyncKind::Quic,
                                                &mut arena,
                                            )
                                            .is_some()
                                            {
                                                let (fwd_pkt, fwd_addr) = if strat
                                                    .strategy
                                                    .udp_len_pad
                                                    > 0
                                                    && build_udplen_padded_into(
                                                        pkt,
                                                        &parsed,
                                                        strat.strategy.udp_len_pad,
                                                        &mut udplen_payload_scratch,
                                                        &mut udplen_pkt_scratch,
                                                    )
                                                    .is_some()
                                                {
                                                    let mut padded_addr = addr;
                                                    padded_addr.set_impostor(true);
                                                    padded_addr.clear_checksum_flags();
                                                    api.calc_checksums(
                                                        &mut udplen_pkt_scratch,
                                                        &mut padded_addr,
                                                    );
                                                    (udplen_pkt_scratch.as_slice(), padded_addr)
                                                } else {
                                                    (pkt, addr)
                                                };
                                                if send_udp_desync_and_original(
                                                    &api,
                                                    handle,
                                                    fwd_pkt,
                                                    &fwd_addr,
                                                    &mut arena,
                                                    &logs,
                                                    &mut last_udp_warn_at,
                                                ) {
                                                    handled = true;
                                                    desynced.fetch_add(1, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                    }
                                    QuicMode::CryptoSplit => {
                                        if let Some(rewritten) =
                                            split_quic_initial_crypto_frames(payload)
                                        {
                                            arena.reset();
                                            if let Some(len) = build_udp_packet_into(
                                                pkt,
                                                &parsed,
                                                &rewritten,
                                                0,
                                                None,
                                                false,
                                                &mut arena.wire_buf,
                                            ) {
                                                let mut send_addr = addr;
                                                send_addr.set_impostor(true);
                                                send_addr.clear_checksum_flags();
                                                api.calc_checksums(
                                                    &mut arena.wire_buf[..len],
                                                    &mut send_addr,
                                                );
                                                if api
                                                    .send(
                                                        handle,
                                                        &arena.wire_buf[..len],
                                                        &send_addr,
                                                    )
                                                    .is_ok()
                                                {
                                                    handled = true;
                                                    desynced.fetch_add(1, Ordering::Relaxed);
                                                }
                                            }
                                        }
                                    }
                                    QuicMode::Passthrough => {}
                                }
                            }
                        } else if is_quic_drop_flow {
                            quic_domain_scratch.clear();
                            let mut should_drop_flow = false;
                            if let Ok(m) = recent_sni_by_ip.try_lock() {
                                if let Some(dom) = m.get(&parsed.dst_ip) {
                                    if quic_mode_for_domain(
                                        rt.effective_quic_mode,
                                        Some(dom),
                                        rt.youtube_ws_enabled,
                                    ) == QuicMode::DropFallbackTcp
                                        && rt.matcher.should_desync_domain(dom, parsed.dst_ip)
                                    {
                                        should_drop_flow = true;
                                        quic_domain_scratch.push_str(dom);
                                    }
                                }
                            }
                            if should_drop_flow {
                                if build_icmp_port_unreachable_into(
                                    pkt,
                                    &parsed,
                                    &mut icmp_scratch,
                                ) {
                                    let mut icmp_addr = addr;
                                    icmp_addr.set_outbound(false);
                                    icmp_addr.set_impostor(true);
                                    icmp_addr.clear_checksum_flags();
                                    api.calc_checksums(&mut icmp_scratch, &mut icmp_addr);
                                    let _ = api.send(handle, &icmp_scratch, &icmp_addr);
                                }
                                handled = true;
                                desynced.fetch_add(1, Ordering::Relaxed);
                                let flow_key = (parsed.dst_ip, src_port, dst_port);
                                if udp_flow_counts.len() > 4096 {
                                    udp_flow_counts.clear();
                                }
                                let cnt = udp_flow_counts.entry(flow_key).or_insert(0);
                                if *cnt == 0 {
                                    *cnt = 1;
                                    let dst_ip_str =
                                        format_ip_into(parsed.dst_ip, &mut dst_ip_buf);
                                    record_recent_domain_try(
                                        &recent_domains,
                                        &quic_domain_scratch,
                                        "QUIC",
                                        true,
                                        dst_ip_str,
                                        dst_port,
                                        "quic_drop",
                                        "icmp",
                                        time_cache.now_hms(),
                                    );
                                }
                            }
                        }
                    }
                }
            }

            if !handled {
                passthrough_buf.extend_from_slice(pkt);
                passthrough_addrs.push(addr);
            }
        }

        if !passthrough_addrs.is_empty()
            && api
                .send_batch(handle, &passthrough_buf, &passthrough_addrs)
                .is_err()
            && running.load(Ordering::Relaxed)
            && allow_rate_limited_warn(&mut last_udp_warn_at)
        {
            push_log_try(
                &logs,
                "warn",
                loc(
                    "Предупреждение: не удалось переслать часть UDP-пакетов",
                    "Warning: failed to forward some UDP packets",
                )
                .to_string(),
            );
        }
    }
}

fn inbound_tlsrec_loop(
    api: Arc<WinDivertApi>,
    handle: isize,
    running: Arc<AtomicBool>,
    tlsrec_flows: TlsRecFlowMap,
    tlsrec_active_count: Arc<AtomicUsize>,
) {
    let mut recv_buf = vec![0u8; RECV_BATCH_BUF_SIZE];
    let mut recv_addrs = vec![WinDivertAddress::default(); RECV_BATCH_MAX];
    let mut batch_ctrl = AdaptiveBatchController::new();
    let recalc_sw_csum = !api.has_calc_checksums();
    let mut last_prune_at = Instant::now();

    while running.load(Ordering::Relaxed) {
        let batch_limit = batch_ctrl.batch_limit();
        let (recv_len, pkt_count) =
            match api.recv_batch(handle, &mut recv_buf, &mut recv_addrs[..batch_limit]) {
                Ok((n, c)) if n > 0 && c > 0 => (n, c),
                Ok(_) => continue,
                Err(_) => {
                    if !running.load(Ordering::Relaxed) {
                        break;
                    }
                    continue;
                }
            };
        batch_ctrl.record_batch(pkt_count);

        if tlsrec_active_count.load(Ordering::Relaxed) > 0 {
            if let Ok(flow_guard) = tlsrec_flows.read() {
                let mut offset = 0usize;
                for addr in recv_addrs.iter_mut().take(pkt_count) {
                    if offset >= recv_len {
                        break;
                    }
                    let pkt_len = if pkt_count == 1 {
                        recv_len - offset
                    } else {
                        match ip_packet_wire_len(&recv_buf[offset..recv_len]) {
                            Some(len) => len,
                            None => break,
                        }
                    };
                    let pkt = &mut recv_buf[offset..offset + pkt_len];
                    offset += pkt_len;

                    if let Some(parsed) = parse_packet(pkt) {
                        if let TransportKind::Tcp {
                            src_port,
                            dst_port,
                            ..
                        } = parsed.transport
                        {
                            let flow_key = (parsed.src_ip, dst_port, src_port);
                            if let Some(entry) = flow_guard.get(&flow_key) {
                                let shift = entry.shift;
                                if rewrite_tcp_ack_and_sack_in_place_opts(
                                    pkt,
                                    &parsed,
                                    |a| shift.translate_inbound_ack(a),
                                    recalc_sw_csum,
                                ) {
                                    addr.clear_checksum_flags();
                                    api.calc_checksums(pkt, addr);
                                }
                            }
                        }
                    }
                }
            }

            if last_prune_at.elapsed() >= Duration::from_secs(30) {
                last_prune_at = Instant::now();
                if let Ok(mut map) = tlsrec_flows.try_write() {
                    let now = last_prune_at;
                    let before = map.len();
                    map.retain(|_, v| now.duration_since(v.updated_at) < TLSREC_FLOW_IDLE_TTL);
                    if map.len() != before {
                        tlsrec_active_count.store(map.len(), Ordering::Relaxed);
                    }
                }
            }
        }

        let _ = api.send_batch(handle, &recv_buf[..recv_len], &recv_addrs[..pkt_count]);
    }
}

#[allow(clippy::too_many_arguments)]
fn dns_doh_loop(
    api: Arc<WinDivertApi>,
    handle: isize,
    send_guard: Arc<RwLock<isize>>,
    running: Arc<AtomicBool>,
    runtime: Arc<RwLock<Option<Arc<ActiveRuntime>>>>,
    runtime_gen: Arc<AtomicU64>,
    doh_cache: Arc<Mutex<DohCache>>,
    doh_breaker: Arc<Mutex<DohCircuitBreaker>>,
    desynced: Arc<AtomicU64>,
    adblock_blocked: Arc<AtomicU64>,
    recent_domains: Arc<Mutex<VecDeque<RecentDomainEntry>>>,
    doh_tx: mpsc::Sender<DohJob>,
) {
    let mut buf = vec![0u8; 2048];
    let mut qname_scratch = String::with_capacity(128);
    let mut dns_reply_scratch: Vec<u8> = Vec::with_capacity(1536);
    let mut udp_pkt_scratch: Vec<u8> = Vec::with_capacity(1600);
    let mut local_gen: u64 = 0;
    let mut local_rt: Option<Arc<ActiveRuntime>> = None;
    let mut time_cache = TimeCache::new();

    while running.load(Ordering::Relaxed) {
        let mut addr = WinDivertAddress::default();
        let recv_len = match api.recv(handle, &mut buf, &mut addr) {
            Ok(n) if n > 0 => n,
            Ok(_) => continue,
            Err(_) => {
                if !running.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
        };

        let gen = runtime_gen.load(Ordering::Acquire);
        if gen != local_gen {
            local_rt = runtime.read().ok().and_then(|g| g.clone());
            local_gen = gen;
        }

        let pkt = &buf[..recv_len];
        let mut intercepted = false;

        if !addr.is_loopback() && addr.is_outbound() {
            if let (Some(parsed), Some(rt)) = (parse_packet(pkt), local_rt.as_deref()) {
                if !parsed.dst_ip.is_loopback() {
                    let payload =
                        &pkt[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];
                    if let Some((txid, qtype)) = parse_dns_query_into(payload, &mut qname_scratch) {
                        if rt.adblock.should_block_domain(&qname_scratch) {
                            if build_adblock_dns_reply_into(payload, qtype, &mut dns_reply_scratch)
                                && build_udp_reply_packet_into(
                                    pkt,
                                    &parsed,
                                    &dns_reply_scratch,
                                    &mut udp_pkt_scratch,
                                )
                            {
                                let mut reply_addr = addr;
                                reply_addr.set_outbound(false);
                                reply_addr.set_impostor(true);
                                reply_addr.clear_checksum_flags();
                                api.calc_checksums(&mut udp_pkt_scratch, &mut reply_addr);
                                if reinject_dns_packet(
                                    &api,
                                    &send_guard,
                                    &udp_pkt_scratch,
                                    &reply_addr,
                                ) {
                                    intercepted = true;
                                    adblock_blocked.fetch_add(1, Ordering::Relaxed);
                                    record_recent_domain_try(
                                        &recent_domains,
                                        &qname_scratch,
                                        "ADBLOCK",
                                        true,
                                        "0.0.0.0",
                                        53,
                                        "adblock",
                                        "blocked",
                                        time_cache.now_hms(),
                                    );
                                }
                            }
                        } else if qtype == DNS_TYPE_HTTPS
                            && (rt.effective_quic_mode == QuicMode::DropFallbackTcp
                                || (rt.youtube_ws_enabled
                                    && is_googlevideo_domain(&qname_scratch)))
                            && !is_quic_required_domain(&qname_scratch)
                            && rt.matcher.should_desync_domain(
                                &qname_scratch,
                                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                            )
                        {
                            if build_empty_dns_reply_into(payload, &mut dns_reply_scratch)
                                && build_udp_reply_packet_into(
                                    pkt,
                                    &parsed,
                                    &dns_reply_scratch,
                                    &mut udp_pkt_scratch,
                                )
                            {
                                let mut reply_addr = addr;
                                reply_addr.set_outbound(false);
                                reply_addr.set_impostor(true);
                                reply_addr.clear_checksum_flags();
                                api.calc_checksums(&mut udp_pkt_scratch, &mut reply_addr);
                                if reinject_dns_packet(
                                    &api,
                                    &send_guard,
                                    &udp_pkt_scratch,
                                    &reply_addr,
                                ) {
                                    intercepted = true;
                                    desynced.fetch_add(1, Ordering::Relaxed);
                                    record_recent_domain_try(
                                        &recent_domains,
                                        &qname_scratch,
                                        "DNS",
                                        true,
                                        "",
                                        53,
                                        "dns_h3",
                                        "h3_strip",
                                        time_cache.now_hms(),
                                    );
                                }
                            }
                        } else if rt.doh_enabled && rt.matcher.should_doh_domain(&qname_scratch) {
                            let breaker_open = doh_breaker.lock().ok().is_some_and(|b| b.is_open());
                            if !breaker_open {
                                let is_tg_smart = build_telegram_smart_dns_reply_into(
                                    payload,
                                    &qname_scratch,
                                    qtype,
                                    &mut dns_reply_scratch,
                                );
                                let is_cache_hit = !is_tg_smart
                                    && doh_cache.lock().ok().is_some_and(|c| {
                                        c.get_patched_into(
                                            &qname_scratch,
                                            qtype,
                                            txid,
                                            &mut dns_reply_scratch,
                                        )
                                    });
                                if is_tg_smart || is_cache_hit {
                                    if build_udp_reply_packet_into(
                                        pkt,
                                        &parsed,
                                        &dns_reply_scratch,
                                        &mut udp_pkt_scratch,
                                    ) {
                                        let mut reply_addr = addr;
                                        reply_addr.set_outbound(false);
                                        reply_addr.set_impostor(true);
                                        reply_addr.clear_checksum_flags();
                                        api.calc_checksums(&mut udp_pkt_scratch, &mut reply_addr);
                                        if reinject_dns_packet(
                                            &api,
                                            &send_guard,
                                            &udp_pkt_scratch,
                                            &reply_addr,
                                        ) {
                                            intercepted = true;
                                            desynced.fetch_add(1, Ordering::Relaxed);
                                            if matches!(qtype, DNS_TYPE_A | DNS_TYPE_AAAA) {
                                                let (ips, _) =
                                                    extract_dns_ips_and_min_ttl(&dns_reply_scratch);
                                                let first_ip = ips
                                                    .first()
                                                    .map(|ip| ip.to_string())
                                                    .unwrap_or_default();
                                                let detail = if is_tg_smart {
                                                    "tg_smart"
                                                } else if qtype == DNS_TYPE_AAAA {
                                                    "aaaa_cache"
                                                } else {
                                                    "cache"
                                                };
                                                record_recent_domain_try(
                                                    &recent_domains,
                                                    &qname_scratch,
                                                    "DNS",
                                                    true,
                                                    &first_ip,
                                                    53,
                                                    "doh",
                                                    detail,
                                                    time_cache.now_hms(),
                                                );
                                            }
                                        }
                                    }
                                } else {
                                    let job = DohJob {
                                        orig_pkt: pkt.to_vec(),
                                        orig_addr: addr,
                                        parsed,
                                        qname: qname_scratch.clone(),
                                        qtype,
                                        txid,
                                        doh_provider: rt.doh_provider.clone(),
                                    };
                                    if doh_tx.try_send(job).is_ok() {
                                        intercepted = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !intercepted {
            let _ = reinject_dns_packet(&api, &send_guard, pkt, &addr);
        }
    }
}

#[inline]
fn is_early_or_dpi_rst(
    ch_sent_at: Instant,
    now: Instant,
    rst_ttl: u8,
    expected_server_ttl: Option<u8>,
) -> bool {
    let early = now.duration_since(ch_sent_at) <= AUTO_HOSTLIST_EARLY_RST_WINDOW;
    let ttl_anomaly = expected_server_ttl.is_some_and(|srv_ttl| srv_ttl.abs_diff(rst_ttl) >= 2);
    early || ttl_anomaly
}

#[allow(clippy::too_many_arguments)]
fn inbound_sniff_loop(
    api: Arc<WinDivertApi>,
    handle: isize,
    youtube_ws_mode: bool,
    running: Arc<AtomicBool>,
    runtime: Arc<RwLock<Option<Arc<ActiveRuntime>>>>,
    hop_cache: Arc<Mutex<HopCache>>,
    recent_sni_by_ip: Arc<Mutex<FastHashMap<IpAddr, String>>>,
    recent_flow_sni: RecentFlowSniMap,
    youtube_ws: Arc<Mutex<YoutubeWsManager>>,
    closed_flows: Arc<Mutex<Vec<(IpAddr, u16, u16)>>>,
    tlsrec_flows: TlsRecFlowMap,
    tlsrec_active_count: Arc<AtomicUsize>,
    logs: Arc<Mutex<VecDeque<LogEntry>>>,
    recent_domains: Arc<Mutex<VecDeque<RecentDomainEntry>>>,
) {
    let mut buf = vec![0u8; 2048];
    let mut time_cache = TimeCache::new();
    let mut auto_fail_history: FastHashMap<String, VecDeque<Instant>> = FastHashMap::default();

    while running.load(Ordering::Relaxed) {
        let mut addr = WinDivertAddress::default();
        let recv_len = match api.recv(handle, &mut buf, &mut addr) {
            Ok(n) if n > 0 => n,
            Ok(_) => continue,
            Err(_) => {
                if !running.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
        };

        let pkt = &buf[..recv_len];
        let Some(parsed) = parse_packet(pkt) else {
            continue;
        };

        if let TransportKind::Tcp {
            src_port,
            dst_port,
            flags,
            ..
        } = parsed.transport
        {
            let is_syn_ack =
                (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == (TCP_FLAG_SYN | TCP_FLAG_ACK);
            let is_rst = (flags & TCP_FLAG_RST) != 0;
            let is_fin = (flags & TCP_FLAG_FIN) != 0;

            if is_syn_ack {
                let mss_opt = parse_tcp_mss_option(pkt, &parsed);
                if let Ok(mut cache) = hop_cache.lock() {
                    cache.record_observed_ttl(parsed.src_ip, parsed.ttl);
                    if let Some(mss) = mss_opt {
                        cache.record_observed_mss(parsed.src_ip, mss);
                    }
                }
                if youtube_ws_mode && src_port == 443 {
                    if let Ok(mut ws) = youtube_ws.lock() {
                        ws.on_inbound_syn_ack(pkt, &parsed);
                    }
                }
            } else {
                let flow_key = (parsed.src_ip, dst_port, src_port);
                if is_fin || is_rst {
                    if let Ok(mut closed) = closed_flows.try_lock() {
                        if closed.len() < 512 {
                            closed.push(flow_key);
                        }
                    }
                    if youtube_ws_mode && src_port == 443 {
                        if let Ok(mut ws) = youtube_ws.lock() {
                            ws.remove_flow(flow_key);
                        }
                    }
                }

                if is_rst && tlsrec_active_count.load(Ordering::Relaxed) > 0 {
                    if let Ok(mut map) = tlsrec_flows.write() {
                        if map.remove(&flow_key).is_some() {
                            tlsrec_active_count.store(map.len(), Ordering::Relaxed);
                        }
                    }
                }

                if is_rst {
                    let now = Instant::now();
                    // Prefer exact 4-tuple flow attribution so shared CDN IPs never blame the wrong domain.
                    let flow_match = recent_flow_sni
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&flow_key));

                    let ui_domain = flow_match
                        .as_ref()
                        .map(|(d, _)| d.clone())
                        .or_else(|| {
                            recent_sni_by_ip
                                .lock()
                                .ok()
                                .and_then(|m| m.get(&parsed.src_ip).cloned())
                        });

                    if let Some(ref domain) = ui_domain {
                        let src_ip_str = parsed.src_ip.to_string();
                        let ttl_detail = format!("ttl={}", parsed.ttl);
                        record_recent_domain_try(
                            &recent_domains,
                            domain,
                            "RST",
                            false,
                            &src_ip_str,
                            src_port,
                            "rst",
                            &ttl_detail,
                            time_cache.now_hms(),
                        );
                    }

                    // Auto-Hostlist: require exact 4-tuple flow match, early/anomalous RST,
                    // and >= 3 failures within 60s before inserting into the lock-isolated trie.
                    if let Some((domain, ch_sent_at)) = flow_match {
                        let expected_srv_ttl = hop_cache
                            .lock()
                            .ok()
                            .and_then(|c| c.lookup_raw_ttl(parsed.src_ip));

                        if is_early_or_dpi_rst(ch_sent_at, now, parsed.ttl, expected_srv_ttl) {
                            let should_add = {
                                if auto_fail_history.len() > 1024 {
                                    auto_fail_history.retain(|_, q| {
                                        while q.front().is_some_and(|t| {
                                            now.duration_since(*t) > AUTO_HOSTLIST_FAIL_WINDOW
                                        }) {
                                            q.pop_front();
                                        }
                                        !q.is_empty()
                                    });
                                }
                                let history = auto_fail_history
                                    .entry(domain.clone())
                                    .or_insert_with(|| VecDeque::with_capacity(4));
                                while history.front().is_some_and(|t| {
                                    now.duration_since(*t) > AUTO_HOSTLIST_FAIL_WINDOW
                                }) {
                                    history.pop_front();
                                }
                                history.push_back(now);
                                history.len() >= AUTO_HOSTLIST_FAIL_THRESHOLD
                            };

                            if should_add {
                                if let Ok(rt_guard) = runtime.read() {
                                    if let Some(rt_arc) = rt_guard.as_ref() {
                                        if rt_arc.auto_hostlist_enabled
                                            && rt_arc.matcher.filter_mode()
                                                == FilterMode::IncludeLists
                                            && rt_arc.matcher.add_auto_domain(&domain)
                                        {
                                            auto_fail_history.remove(&domain);
                                            push_log_locked(
                                                &logs,
                                                "info",
                                                if is_english() {
                                                    format!(
                                                        "Auto-list: repeated DPI resets detected for {domain}, temporarily added to bypass"
                                                    )
                                                } else {
                                                    format!(
                                                        "Автоматический список: обнаружены повторные сбросы соединения для {domain}, домен временно добавлен в обход"
                                                    )
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn push_log_locked(logs: &Mutex<VecDeque<LogEntry>>, level: &str, message: String) {
    if let Ok(mut guard) = logs.lock() {
        if guard.len() >= MAX_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(LogEntry {
            time: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message,
        });
    }
}

fn push_log_try(logs: &Mutex<VecDeque<LogEntry>>, level: &str, message: String) {
    if let Ok(mut guard) = logs.try_lock() {
        if guard.len() >= MAX_LOG_ENTRIES {
            guard.pop_front();
        }
        guard.push_back(LogEntry {
            time: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message,
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn record_recent_domain(
    recent: &Mutex<VecDeque<RecentDomainEntry>>,
    domain: &str,
    protocol: &str,
    desynced: bool,
    dst_ip: &str,
    dst_port: u16,
    action: &str,
    detail: &str,
    time_hms: &str,
) {
    if let Ok(mut guard) = recent.lock() {
        update_recent_domain_deque(
            &mut guard, domain, protocol, desynced, dst_ip, dst_port, action, detail, time_hms,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn record_recent_domain_try(
    recent: &Mutex<VecDeque<RecentDomainEntry>>,
    domain: &str,
    protocol: &str,
    desynced: bool,
    dst_ip: &str,
    dst_port: u16,
    action: &str,
    detail: &str,
    time_hms: &str,
) {
    if let Ok(mut guard) = recent.try_lock() {
        update_recent_domain_deque(
            &mut guard, domain, protocol, desynced, dst_ip, dst_port, action, detail, time_hms,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn update_recent_domain_deque(
    guard: &mut VecDeque<RecentDomainEntry>,
    domain: &str,
    protocol: &str,
    desynced: bool,
    dst_ip: &str,
    dst_port: u16,
    action: &str,
    detail: &str,
    time_hms: &str,
) {
    if let Some(pos) = guard.iter().position(|e| {
        e.domain == domain
            && e.protocol == protocol
            && e.dst_port == dst_port
            && e.action == action
    }) {
        if let Some(mut existing) = guard.remove(pos) {
            existing.hits = existing.hits.saturating_add(1);
            existing.desynced = desynced;
            if !dst_ip.is_empty() {
                existing.dst_ip.clear();
                existing.dst_ip.push_str(dst_ip);
            }
            existing.action.clear();
            existing.action.push_str(action);
            if !detail.is_empty() {
                existing.detail.clear();
                existing.detail.push_str(detail);
            }
            existing.last_seen.clear();
            existing.last_seen.push_str(time_hms);
            guard.push_front(existing);
        }
        return;
    }
    if guard.len() >= MAX_RECENT_DOMAINS {
        guard.pop_back();
    }
    guard.push_front(RecentDomainEntry {
        domain: domain.to_string(),
        protocol: protocol.to_string(),
        desynced,
        last_seen: time_hms.to_string(),
        hits: 1,
        dst_ip: dst_ip.to_string(),
        dst_port,
        action: action.to_string(),
        detail: detail.to_string(),
    });
}

const TG_WEB_EDGE_IP: [u8; 4] = [149, 154, 167, 220];
const TG_WEB_BLOCKED_IPS: &[[u8; 4]] = &[
    [149, 154, 167, 99],
    [149, 154, 167, 91],
    [149, 154, 167, 51],
    [149, 154, 164, 24],
    [149, 154, 164, 25],
    [149, 154, 165, 133],
    [149, 154, 165, 137],
    [149, 154, 175, 204],
    [149, 154, 175, 205],
    [149, 154, 171, 236],
    [149, 154, 171, 237],
];

fn rewrite_tg_web_nat_packet(
    pkt: &mut [u8],
    is_outbound: bool,
    nat_map: &mut FastHashMap<(u16, u16), ([u8; 4], Instant)>,
) -> bool {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return false;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return false;
    }
    let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
    let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);

    if is_outbound {
        let orig_dst = [pkt[16], pkt[17], pkt[18], pkt[19]];
        if TG_WEB_BLOCKED_IPS.contains(&orig_dst) {
            let now = Instant::now();
            if nat_map.len() > 256 {
                nat_map.retain(|_, (_, ts)| now.duration_since(*ts) < Duration::from_secs(300));
                if nat_map.len() > 256 {
                    nat_map.clear();
                }
            }
            nat_map.insert((src_port, dst_port), (orig_dst, now));
            pkt[16..20].copy_from_slice(&TG_WEB_EDGE_IP);
            return true;
        }
    } else {
        let orig_src = [pkt[12], pkt[13], pkt[14], pkt[15]];
        if orig_src == TG_WEB_EDGE_IP {
            if let Some(&(mapped_orig, _)) = nat_map.get(&(dst_port, src_port)) {
                pkt[12..16].copy_from_slice(&mapped_orig);
                return true;
            }
        }
    }
    false
}

fn tg_web_nat_loop(api: Arc<WinDivertApi>, handle: isize, running: Arc<AtomicBool>) {
    let mut buf = vec![0u8; 65_536];
    let mut nat_map: FastHashMap<(u16, u16), ([u8; 4], Instant)> = FastHashMap::default();
    let mut addr = WinDivertAddress::default();

    while running.load(Ordering::Relaxed) {
        let len = match api.recv(handle, &mut buf, &mut addr) {
            Ok(n) if n > 0 => n,
            _ => {
                if !running.load(Ordering::Relaxed) {
                    break;
                }
                continue;
            }
        };
        let pkt = &mut buf[..len];
        if rewrite_tg_web_nat_packet(pkt, addr.is_outbound(), &mut nat_map) {
            addr.clear_checksum_flags();
            api.calc_checksums(pkt, &mut addr);
        }
        let _ = api.send(handle, pkt, &addr);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::config::create_user_site_entry;

    #[test]
    fn pq_three_segment_ml_kem_reassembly_decision_works_without_timeout_wait() {
        let expected_len = 3100usize;
        assert!(pq_needs_more_segments(1, 1400, expected_len));
        assert!(pq_needs_more_segments(2, 2800, expected_len));
        assert!(!pq_needs_more_segments(3, 3100, expected_len));
        assert!(!pq_needs_more_segments(2, 2200, 2100));
    }

    #[test]
    fn dynamic_filter_compresses_to_used_ports_and_separates_tcp_from_udp() {
        let mut cfg = AppConfig::default();
        let plan = DynamicFilterPlan::from_config(&cfg, QuicMode::DropFallbackTcp);
        assert!(!plan.need_http_80, "default HTTPS-only lists should omit port 80");
        assert!(
            plan.need_cf_alt_ports,
            "enabled grp-discord must include 2053/2083/2087/2096/8443 for discord.media voice & screen share"
        );
        assert!(plan.need_quic_udp);
        assert!(plan.need_discord_voice);

        let tcp_f = build_tcp_outbound_filter(&plan, true);
        assert!(plan.need_ws_alt_ports, "enabled grp-ai-dev should activate WS alt-ports");
        assert!(tcp_f.contains("tcp.DstPort == 443"));
        assert!(tcp_f.contains("tcp.DstPort == 2053"));
        assert!(tcp_f.contains("tcp.DstPort == 2083"));
        assert!(tcp_f.contains("tcp.DstPort == 2087"));
        assert!(tcp_f.contains("tcp.DstPort == 2096"));
        assert!(tcp_f.contains("tcp.DstPort == 8443"));
        assert!(tcp_f.contains("tcp.DstPort == 8080"));
        assert!(
            !tcp_f.contains("tcp.DstPort == 80 ") && !tcp_f.contains("tcp.DstPort == 80)"),
            "default HTTPS-only lists should omit port 80 (got {tcp_f})"
        );
        assert!(!tcp_f.contains("udp"), "TCP handle filter must not overlap UDP");

        let udp_f = build_udp_outbound_filter(&plan, true).expect("udp filter active");
        assert!(udp_f.contains("udp.DstPort == 443"));
        assert!(udp_f.contains("udp.DstPort <= 65535"));
        assert!(udp_f.contains("udp.DstPort != 53"), "UDP handle must not overlap DoH UDP/53");
        assert!(!udp_f.contains("tcp"), "UDP handle filter must not overlap TCP");

        let mut cfg_no_dc = AppConfig::default();
        for g in &mut cfg_no_dc.site_groups {
            if g.id == "grp-discord" || g.id == "grp-cloudflare" {
                g.enabled = false;
            }
        }
        let plan_no_dc = DynamicFilterPlan::from_config(&cfg_no_dc, QuicMode::DropFallbackTcp);
        assert!(!plan_no_dc.need_discord_voice);
        assert!(!plan_no_dc.need_cf_alt_ports);
        let tcp_f_no_dc = build_tcp_outbound_filter(&plan_no_dc, true);
        assert!(!tcp_f_no_dc.contains("tcp.DstPort == 2053"));

        cfg.user_sites.push(
            create_user_site_entry("http://example.org:8080/page", None, SiteListKind::Include)
                .unwrap(),
        );
        let plan2 = DynamicFilterPlan::from_config(&cfg, QuicMode::Passthrough);
        assert!(plan2.need_http_80);
        assert_eq!(plan2.extra_tcp_ports, vec![8080]);
        assert!(!plan2.need_quic_udp, "Passthrough QUIC mode should omit UDP 443");
        let tcp_f2 = build_tcp_outbound_filter(&plan2, true);
        assert!(tcp_f2.contains("tcp.DstPort == 80 "));
        assert!(tcp_f2.contains("tcp.DstPort == 8080"));
    }

    #[test]
    fn roblox_subgroup_enables_targeted_udp_filter_and_as22697_cidrs() {
        let mut cfg = AppConfig::default();
        for g in &mut cfg.site_groups {
            if g.id == "grp-games" {
                g.enabled = true;
                for sub in &mut g.subgroups {
                    sub.enabled = sub.id == "sub-roblox";
                }
            }
        }
        let plan = DynamicFilterPlan::from_config(&cfg, QuicMode::DropFallbackTcp);
        assert!(!plan.game_filter_enabled);
        assert!(!plan.need_photon_ports, "Roblox-only mode should not widen Photon ports");
        assert!(plan.need_roblox_ports, "Roblox subgroup should enable targeted RakNet UDP filter");

        let udp_f = build_udp_outbound_filter(&plan, true).expect("udp filter active");
        assert!(udp_f.contains("udp.DstPort >= 1024"));
        assert!(udp_f.contains("128.116.0.0"));
        assert!(udp_f.contains("128.116.127.255"));

        let matcher = TrafficMatcher::from_config(&cfg);
        assert!(matcher.should_desync_game_ip(IpAddr::V4(Ipv4Addr::new(128, 116, 44, 3)), false));
        assert!(matcher.should_desync_game_ip(IpAddr::V4(Ipv4Addr::new(103, 140, 29, 10)), false));
        assert!(!matcher.should_desync_game_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), false));
        assert!(matcher.should_desync_domain("roblox-api.arkoselabs.com", IpAddr::V4(Ipv4Addr::new(13, 33, 235, 120))));
    }

    #[test]
    fn adaptive_batch_scales_up_under_bursts_and_decays_when_idle() {
        let t0 = Instant::now();
        let mut ctrl = AdaptiveBatchController {
            current_limit: RECV_BATCH_MIN,
            low_load_streak: 0,
            last_burst_at: t0,
        };
        assert_eq!(ctrl.batch_limit(), 8);

        ctrl.record_batch_at(8, t0);
        assert_eq!(ctrl.batch_limit(), 16);
        ctrl.record_batch_at(14, t0);
        assert_eq!(ctrl.batch_limit(), 32);
        ctrl.record_batch_at(28, t0);
        assert_eq!(ctrl.batch_limit(), 64);
        ctrl.record_batch_at(64, t0);
        assert_eq!(ctrl.batch_limit(), 64);

        for _ in 0..8 {
            ctrl.record_batch_at(1, t0);
        }
        assert_eq!(ctrl.batch_limit(), 32);
        for _ in 0..8 {
            ctrl.record_batch_at(1, t0);
        }
        assert_eq!(ctrl.batch_limit(), 16);
        for _ in 0..8 {
            ctrl.record_batch_at(1, t0);
        }
        assert_eq!(ctrl.batch_limit(), 8);
    }

    #[test]
    fn clean_ru_ip_cache_expires_after_15_minutes_and_respects_taint() {
        let mut cache = CleanRuIpCache::new();
        let t0 = Instant::now();
        let sber_ip = IpAddr::V4(Ipv4Addr::new(194, 54, 14, 131));
        let shared_cdn_ip = IpAddr::V4(Ipv4Addr::new(104, 18, 12, 34));

        cache.insert_at(sber_ip, t0);
        assert!(cache.contains_at(sber_ip, t0 + Duration::from_secs(60)));
        assert!(!cache.contains_at(sber_ip, t0 + CLEAN_RU_IP_TTL + Duration::from_secs(1)));

        cache.insert_at(shared_cdn_ip, t0);
        assert!(cache.contains_at(shared_cdn_ip, t0));
        cache.taint_and_remove(shared_cdn_ip);
        assert!(!cache.contains_at(shared_cdn_ip, t0));
        cache.insert_at(shared_cdn_ip, t0);
        assert!(!cache.contains_at(shared_cdn_ip, t0));
    }

    #[test]
    fn roblox_quic_required_domains_upgrade_drop_to_desync() {
        assert!(is_quic_required_domain("fts.rbxcdn.com"));
        assert!(is_quic_required_domain("FTS.RBXCDN.COM."));
        assert!(is_quic_required_domain("rbxcdn.com"));
        assert!(is_quic_required_domain("assetdelivery.roblox.com"));
        assert!(!is_quic_required_domain("www.youtube.com"));
        assert!(!is_quic_required_domain("cdn.discordapp.com"));

        assert_eq!(
            quic_mode_for_domain(QuicMode::DropFallbackTcp, Some("fts.rbxcdn.com"), false),
            QuicMode::Desync
        );
        assert_eq!(
            quic_mode_for_domain(QuicMode::DropFallbackTcp, Some("www.youtube.com"), false),
            QuicMode::DropFallbackTcp
        );
        assert_eq!(
            quic_mode_for_domain(QuicMode::Passthrough, Some("fts.rbxcdn.com"), false),
            QuicMode::Passthrough
        );
        assert_eq!(
            quic_mode_for_domain(QuicMode::Desync, Some("rr1---sn.googlevideo.com"), true),
            QuicMode::DropFallbackTcp
        );
        assert_eq!(
            quic_mode_for_domain(QuicMode::Desync, Some("rr1---sn.googlevideo.com"), false),
            QuicMode::Desync
        );

        let q_decoy = crate::engine::proto::build_fake_quic_initial();
        let v_decoy = crate::engine::proto::build_fake_discord_voice_udp();
        assert!(is_own_quic_decoy(&q_decoy));
        assert!(is_own_quic_decoy(&v_decoy));
        assert!(!is_own_quic_decoy(&[0u8; 1200]));
        assert!(!is_own_quic_decoy(&q_decoy[..1199]));
    }

    #[test]
    fn telegram_web_nat_rewrites_outbound_and_inbound_cleanly() {
        let mut nat_map = FastHashMap::default();
        let mut out_pkt = vec![0u8; 40];
        out_pkt[0] = 0x45; // IPv4, IHL=20
        out_pkt[9] = 6; // TCP
        out_pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        out_pkt[16..20].copy_from_slice(&[149, 154, 167, 99]);
        out_pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        out_pkt[22..24].copy_from_slice(&443u16.to_be_bytes());

        assert!(rewrite_tg_web_nat_packet(&mut out_pkt, true, &mut nat_map));
        assert_eq!(&out_pkt[16..20], &[149, 154, 167, 220]);

        let mut in_pkt = vec![0u8; 40];
        in_pkt[0] = 0x45;
        in_pkt[9] = 6;
        in_pkt[12..16].copy_from_slice(&[149, 154, 167, 220]);
        in_pkt[16..20].copy_from_slice(&[192, 168, 1, 10]);
        in_pkt[20..22].copy_from_slice(&443u16.to_be_bytes());
        in_pkt[22..24].copy_from_slice(&54321u16.to_be_bytes());

        assert!(rewrite_tg_web_nat_packet(&mut in_pkt, false, &mut nat_map));
        assert_eq!(&in_pkt[12..16], &[149, 154, 167, 99]);

        let mut direct_in = in_pkt.clone();
        direct_in[12..16].copy_from_slice(&[149, 154, 167, 220]);
        direct_in[22..24].copy_from_slice(&60000u16.to_be_bytes());
        assert!(!rewrite_tg_web_nat_packet(&mut direct_in, false, &mut nat_map));
        assert_eq!(&direct_in[12..16], &[149, 154, 167, 220]);
    }

    #[test]
    fn youtube_ws_filter_captures_all_443_only_when_enabled() {
        let cfg = AppConfig::default();
        let plan = DynamicFilterPlan::from_config(&cfg, QuicMode::DropFallbackTcp);
        let f_off = build_tcp_outbound_filter_with_syn(&plan, true, false, false);
        assert!(f_off.contains("and tcp and tcp.PayloadLength > 0"));
        assert!(!f_off.contains("and tcp and (tcp.DstPort == 443 or (tcp.PayloadLength > 0"));

        let f_on = build_tcp_outbound_filter_with_syn(&plan, true, false, true);
        // Port 443 must capture ALL outbound TCP/443 packets (including 0x17/0x14 AppData)
        // so post-handshake window scaling compensation never misses HTTP/2 requests.
        assert!(f_on.contains("and tcp and (tcp.DstPort == 443 or (tcp.PayloadLength > 0"));

        // Standard filter must exclude TLS AppData (0x17) in kernel while keeping
        // ChangeCipherSpec (0x14) eligible for TLS 1.3 HelloRetryRequest ClientHello #2.
        assert!(f_off.contains("tcp.Payload[0] != 0x17"));
        assert!(!f_off.contains("tcp.Payload[0] != 0x14"));
    }

    #[test]
    fn auto_hostlist_distinguishes_early_or_dpi_rst_from_normal_late_close() {
        let t0 = Instant::now();
        assert!(is_early_or_dpi_rst(t0, t0 + Duration::from_secs(1), 56, Some(56)));
        assert!(!is_early_or_dpi_rst(t0, t0 + Duration::from_secs(30), 56, Some(56)));
        assert!(is_early_or_dpi_rst(t0, t0 + Duration::from_secs(30), 60, Some(54)));
    }

    #[test]
    fn filter_signature_tracks_telegram_nat_toggle() {
        let mut cfg = AppConfig {
            filter_mode: FilterMode::IncludeLists,
            ..Default::default()
        };
        for g in &mut cfg.site_groups {
            if g.id == "grp-telegram" {
                g.enabled = true;
            }
        }
        let sig_on = compute_filter_signature(&cfg, QuicMode::DropFallbackTcp, false, false, false);

        for g in &mut cfg.site_groups {
            if g.id == "grp-telegram" {
                g.enabled = false;
            }
        }
        let sig_off =
            compute_filter_signature(&cfg, QuicMode::DropFallbackTcp, false, false, false);
        assert_ne!(sig_on, sig_off);
    }

    #[test]
    fn route_overrides_support_spotify_extended_youtube_and_discord_precedence() {
        let cfg = AppConfig::default();
        let mut base = cfg
            .strategies
            .iter()
            .find(|s| s.id == "ow-fakedsplit-ts")
            .unwrap()
            .clone();
        base.route_overrides = vec![
            crate::config::ServiceRouteOverride {
                service_key: "youtube".to_string(),
                strategy_id: "ow-disorder2".to_string(),
                strategy_name: "Disorder2".to_string(),
            },
            crate::config::ServiceRouteOverride {
                service_key: "discord".to_string(),
                strategy_id: "ow-multisplit".to_string(),
                strategy_name: "MultiSplit".to_string(),
            },
            crate::config::ServiceRouteOverride {
                service_key: "spotify".to_string(),
                strategy_id: "ow-tlsrec".to_string(),
                strategy_name: "TlsRec".to_string(),
            },
        ];

        let rt = ActiveRuntime::build(&cfg, base);
        let pub_ip = IpAddr::V4(Ipv4Addr::new(35, 186, 224, 25));

        // Spotify override matches core Spotify & CDN domains and enables uses_tlsrec()
        assert!(rt.uses_tlsrec());
        assert_eq!(rt.select_for_domain("open.spotify.com", pub_ip).strategy.id, "ow-tlsrec");
        assert_eq!(rt.select_for_domain("audio-fa.scdn.co", pub_ip).strategy.id, "ow-tlsrec");
        assert_eq!(
            rt.select_for_domain("audio-ak-spotify-com.akamaized.net", pub_ip)
                .strategy
                .id,
            "ow-tlsrec"
        );
        assert!(format_route_summary(&rt).contains("Spotify:"));

        // Extended YouTube suffixes route to youtube_strat
        for yt_dom in ["youtubekids.com", "withyoutube.com", "yt.be", "rr1---sn.googlevideo.com"] {
            assert_eq!(
                rt.select_for_domain(yt_dom, pub_ip).strategy.id,
                "ow-disorder2",
                "{yt_dom} must match youtube override"
            );
        }

        // Discord attachments on storage.googleapis.com must NOT be hijacked by YouTube's googleapis.com
        assert_eq!(
            rt.select_for_domain(
                "discord-attachments-uploads-prd.storage.googleapis.com",
                pub_ip
            )
            .strategy
            .id,
            "ow-multisplit"
        );

        // Unmatched domain stays on default strategy
        assert_eq!(
            rt.select_for_domain("example.org", pub_ip).strategy.id,
            "ow-fakedsplit-ts"
        );
    }

    #[test]
    fn custom_game_filter_ports_preserve_photon_and_roblox_udp_clauses() {
        let mut cfg = AppConfig {
            game_filter_enabled: true,
            game_filter_ports: "27015-27050".to_string(),
            ..Default::default()
        };
        for g in &mut cfg.site_groups {
            if g.id == "grp-games" {
                g.enabled = true;
                for sub in &mut g.subgroups {
                    if sub.id == "sub-roblox" || sub.id == "sub-photon" {
                        sub.enabled = true;
                    }
                }
            }
        }
        let plan = DynamicFilterPlan::from_config(&cfg, QuicMode::DropFallbackTcp);
        assert!(plan.need_photon_ports);
        assert!(plan.need_roblox_ports);
        let tcp_f = build_tcp_outbound_filter(&plan, true);
        assert!(tcp_f.contains("tcp.DstPort >= 27015 and tcp.DstPort <= 27050"));
        assert!(tcp_f.contains("tcp.DstPort >= 4530 and tcp.DstPort <= 4533"));
        assert!(tcp_f.contains("tcp.DstPort >= 19090 and tcp.DstPort <= 19093"));
        let tlsrec_f = build_tcp_outbound_filter_tlsrec(&plan);
        assert!(tlsrec_f.contains("tcp.DstPort >= 4530 and tcp.DstPort <= 4533"));
        assert!(tlsrec_f.contains("tcp.DstPort >= 19090 and tcp.DstPort <= 19093"));
        let udp_f = build_udp_outbound_filter(&plan, true).expect("udp filter");
        assert!(udp_f.contains("udp.DstPort >= 27015 and udp.DstPort <= 27050"));
        assert!(udp_f.contains("udp.DstPort >= 5055 and udp.DstPort <= 5058"));
        assert!(udp_f.contains("udp.DstPort >= 27000 and udp.DstPort <= 27003"));
        assert!(udp_f.contains("128.116.0.0"));

        // When game_filter_ports already covers 1024-65535, do not duplicate Photon/Roblox clauses
        cfg.game_filter_ports = "1024-65535".to_string();
        let plan_wide = DynamicFilterPlan::from_config(&cfg, QuicMode::DropFallbackTcp);
        let tcp_wide = build_tcp_outbound_filter(&plan_wide, true);
        assert!(!tcp_wide.contains("tcp.DstPort >= 4530"));
        let udp_wide = build_udp_outbound_filter(&plan_wide, true).expect("udp wide");
        assert!(!udp_wide.contains("128.116.0.0"));
        assert!(!udp_wide.contains("udp.DstPort >= 5055"));
    }

    #[test]
    fn dns_handle_needed_for_h3_stripping_and_recent_domain_dedup_keeps_distinct_actions() {
        let mut cfg = AppConfig {
            doh_enabled: false,
            adblock_enabled: false,
            youtube_ws_enabled: false,
            quic_mode: QuicMode::DropFallbackTcp,
            ..Default::default()
        };
        assert!(config_needs_dns_handle(&cfg, QuicMode::DropFallbackTcp));
        assert!(!config_needs_dns_handle(&cfg, QuicMode::Desync));

        cfg.youtube_ws_enabled = true;
        assert!(config_needs_dns_handle(&cfg, QuicMode::Desync));

        let mut deque = VecDeque::new();
        update_recent_domain_deque(
            &mut deque,
            "youtube.com",
            "TLS",
            true,
            "142.250.74.46",
            443,
            "bypass",
            "list",
            "12:00:00",
        );
        update_recent_domain_deque(
            &mut deque,
            "youtube.com",
            "TLS",
            false,
            "142.250.74.46",
            443,
            "direct",
            "pass",
            "12:00:01",
        );
        assert_eq!(
            deque.len(),
            2,
            "distinct actions for the same domain must not overwrite each other"
        );
        assert_eq!(deque[0].action, "direct");
        assert_eq!(deque[1].action, "bypass");
    }
}
