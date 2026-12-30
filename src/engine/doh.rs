use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::engine::fast_hash::FastHashMap;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_AAAA: u16 = 28;
pub const DNS_TYPE_HTTPS: u16 = 65;

pub const PREWARM_DOH_DOMAINS: &[&str] = &[
    "youtube.com",
    "www.youtube.com",
    "i.ytimg.com",
    "googlevideo.com",
    "discord.com",
    "gateway.discord.gg",
    "cdn.discordapp.com",
    "twitch.tv",
    "www.twitch.tv",
    "usher.ttvnw.net",
    "tr.rbxcdn.com",
];

const DOH_GOOGLE: &str = "https://8.8.8.8/dns-query";
const DOH_CLOUDFLARE: &str = "https://1.1.1.1/dns-query";
const DOH_QUAD9: &str = "https://9.9.9.9/dns-query";
const DOH_ADGUARD: &str = "https://94.140.14.14/dns-query";
/// Unfiltered Control D public DoH used strictly as a surgical fallback when a regional PoP of
/// 8.8.8.8 / 1.1.1.1 returns a CNAME-only empty A-record reply (e.g. Roblox `tr.rbxcdn.com`).
const DOH_EMPTY_A_FALLBACK: &str = "https://freedns.controld.com/p0";

const DOT_ENDPOINTS_GOOGLE_FIRST: &[(&str, &str)] = &[
    ("8.8.8.8", "dns.google"),
    ("1.1.1.1", "cloudflare-dns.com"),
];
const DOT_ENDPOINTS_CF_FIRST: &[(&str, &str)] = &[
    ("1.1.1.1", "cloudflare-dns.com"),
    ("8.8.8.8", "dns.google"),
];
const MAX_CACHE_ENTRIES: usize = 4096;
const MIN_CACHE_TTL_SECS: u32 = 30;
const MAX_CACHE_TTL_SECS: u32 = 600;
const DOH_HEDGE_DELAY: Duration = Duration::from_millis(220);
const CIRCUIT_BREAKER_THRESHOLD: u32 = 3;
const CIRCUIT_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);

#[cfg(test)]
#[derive(Debug, Clone)]
struct DnsQueryInfo {
    txid: [u8; 2],
    qname: String,
    qtype: u16,
}

pub fn parse_dns_query_into(payload: &[u8], name_buf: &mut String) -> Option<([u8; 2], u16)> {
    if payload.len() < 17 {
        return None;
    }
    let flags = u16::from_be_bytes([payload[2], payload[3]]);
    if (flags & 0xF800) != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    name_buf.clear();
    let mut label_count = 0usize;

    loop {
        let len = *payload.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if (len & 0xC0) != 0 || len > 63 || pos + len > payload.len() {
            return None;
        }
        if !name_buf.is_empty() {
            name_buf.push('.');
        }
        let label_bytes = &payload[pos..pos + len];
        if !label_bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        for &b in label_bytes {
            name_buf.push((b as char).to_ascii_lowercase());
        }
        pos += len;
        label_count += 1;
        if name_buf.len() > 253 || label_count > 64 {
            return None;
        }
    }

    if name_buf.is_empty() || pos + 4 > payload.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
    let qclass = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]);
    if qclass != 1 {
        return None;
    }
    if !matches!(qtype, DNS_TYPE_A | DNS_TYPE_AAAA | DNS_TYPE_HTTPS) {
        return None;
    }

    Some(([payload[0], payload[1]], qtype))
}

#[cfg(test)]
fn parse_dns_query(payload: &[u8]) -> Option<DnsQueryInfo> {
    let mut qname = String::with_capacity(64);
    let (txid, qtype) = parse_dns_query_into(payload, &mut qname)?;
    Some(DnsQueryInfo { txid, qname, qtype })
}

fn skip_dns_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0usize;
    while pos < msg.len() && steps < 128 {
        let b = msg[pos];
        if b == 0 {
            return Some(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 > msg.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (b & 0xC0) != 0 {
            return None;
        }
        let len = b as usize;
        pos = pos.checked_add(1 + len)?;
        if pos > msg.len() {
            return None;
        }
        steps += 1;
    }
    None
}

pub fn extract_dns_ips_and_min_ttl(resp: &[u8]) -> (Vec<IpAddr>, u32) {
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;

    if resp.len() < 12 {
        return (ips, MIN_CACHE_TTL_SECS);
    }
    let qdcount = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(resp, pos) else {
            return (ips, MIN_CACHE_TTL_SECS);
        };
        pos = next.saturating_add(4);
        if pos > resp.len() {
            return (ips, MIN_CACHE_TTL_SECS);
        }
    }

    for _ in 0..ancount.min(64) {
        let Some(next) = skip_dns_name(resp, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            break;
        }

        min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));

        if rclass == 1 {
            if rtype == DNS_TYPE_A && rdlen == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    resp[pos],
                    resp[pos + 1],
                    resp[pos + 2],
                    resp[pos + 3],
                )));
            } else if rtype == DNS_TYPE_AAAA && rdlen == 16 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&resp[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }
        pos += rdlen;
    }

    let clamped = min_ttl
        .unwrap_or(60)
        .clamp(MIN_CACHE_TTL_SECS, MAX_CACHE_TTL_SECS);
    (ips, clamped)
}

#[inline]
pub fn patch_dns_txid_into(response_template: &[u8], txid: [u8; 2], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(response_template);
    if out.len() >= 2 {
        out[0] = txid[0];
        out[1] = txid[1];
    }
}

#[inline]
pub fn patch_dns_txid_in_place(buf: &mut [u8], txid: [u8; 2]) {
    if buf.len() >= 2 {
        buf[0] = txid[0];
        buf[1] = txid[1];
    }
}

struct CachedDnsReply {
    wire_response: Vec<u8>,
    expires_at: Instant,
}

pub struct DohCache {
    /// Keyed by domain `&str` (zero-allocation lookups via `String: Borrow<str>`);
    /// each domain holds at most a handful of `(qtype, reply)` entries (A / AAAA / HTTPS).
    entries: FastHashMap<String, Vec<(u16, CachedDnsReply)>>,
    total_entries: usize,
}

impl Default for DohCache {
    fn default() -> Self {
        Self::new()
    }
}

impl DohCache {
    pub fn new() -> Self {
        Self {
            entries: FastHashMap::default(),
            total_entries: 0,
        }
    }

    pub fn get_patched_into(
        &self,
        qname: &str,
        qtype: u16,
        txid: [u8; 2],
        out: &mut Vec<u8>,
    ) -> bool {
        self.get_patched_into_at(qname, qtype, txid, Instant::now(), out)
    }

    fn get_patched_into_at(
        &self,
        qname: &str,
        qtype: u16,
        txid: [u8; 2],
        now: Instant,
        out: &mut Vec<u8>,
    ) -> bool {
        let Some(records) = self.entries.get(qname) else {
            return false;
        };
        for (rt, entry) in records {
            if *rt == qtype {
                if now < entry.expires_at {
                    patch_dns_txid_into(&entry.wire_response, txid, out);
                    return true;
                }
                return false;
            }
        }
        false
    }

    #[cfg(test)]
    fn get_patched_at(
        &self,
        qname: &str,
        qtype: u16,
        txid: [u8; 2],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if self.get_patched_into_at(qname, qtype, txid, now, &mut out) {
            Some(out)
        } else {
            None
        }
    }

    pub fn insert(&mut self, qname: String, qtype: u16, wire_response: Vec<u8>, ttl_secs: u32) {
        self.insert_at(qname, qtype, wire_response, ttl_secs, Instant::now());
    }

    fn insert_at(
        &mut self,
        qname: String,
        qtype: u16,
        wire_response: Vec<u8>,
        ttl_secs: u32,
        now: Instant,
    ) {
        if self.total_entries >= MAX_CACHE_ENTRIES {
            let mut kept = 0usize;
            self.entries.retain(|_, recs| {
                recs.retain(|(_, v)| now < v.expires_at);
                kept += recs.len();
                !recs.is_empty()
            });
            self.total_entries = kept;
            if self.total_entries >= MAX_CACHE_ENTRIES {
                self.entries.clear();
                self.total_entries = 0;
            }
        }
        let expires_at = now + Duration::from_secs(u64::from(ttl_secs));
        let reply = CachedDnsReply {
            wire_response,
            expires_at,
        };
        let recs = self.entries.entry(qname).or_insert_with(|| Vec::with_capacity(2));
        if let Some((_, existing)) = recs.iter_mut().find(|(rt, _)| *rt == qtype) {
            *existing = reply;
        } else {
            recs.push((qtype, reply));
            self.total_entries += 1;
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.total_entries = 0;
    }
}

pub struct DohCircuitBreaker {
    consecutive_failures: u32,
    paused_until: Option<Instant>,
}

impl Default for DohCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

impl DohCircuitBreaker {
    pub fn new() -> Self {
        Self {
            consecutive_failures: 0,
            paused_until: None,
        }
    }

    pub fn is_open(&self) -> bool {
        self.paused_until.is_some_and(|until| Instant::now() < until)
    }

    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.paused_until = None;
    }

    pub fn record_failure(&mut self) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
            self.paused_until = Some(Instant::now() + CIRCUIT_BREAKER_COOLDOWN);
            self.consecutive_failures = 0;
        }
    }
}

pub fn build_doh_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(1800))
        .connect_timeout(Duration::from_millis(1200))
        .tcp_nodelay(true)
        .pool_max_idle_per_host(8)
        .pool_idle_timeout(Duration::from_secs(90))
        .build()
        .map_err(|e| format!("DoH client init failed: {e}"))
}

/// Telegram Messenger Inc.'s official unblocked DC2/DC4 edge IP (`149.154.167.220`),
/// which serves `telegram.org`, `web.telegram.org`, `t.me`, `kws2/kws4.web.telegram.org`
/// with valid Telegram TLS certificates even when `.99`/`.51`/`.91` are IP-blocked.
pub const TELEGRAM_OFFICIAL_EDGE_IP: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 220);

fn is_telegram_web_edge_domain(qname: &str) -> bool {
    matches!(
        qname,
        "telegram.org"
            | "www.telegram.org"
            | "web.telegram.org"
            | "my.telegram.org"
            | "desktop.telegram.org"
            | "macos.telegram.org"
            | "oauth.telegram.org"
            | "core.telegram.org"
            | "api.telegram.org"
            | "td.telegram.org"
            | "t.me"
            | "telegram.me"
            | "telegram.dog"
            | "telegram.space"
            | "telesco.pe"
            | "tg.dev"
    ) || qname.ends_with(".web.telegram.org")
        || qname.ends_with(".telesco.pe")
}

pub fn build_telegram_smart_dns_reply_into(
    wire_query: &[u8],
    qname: &str,
    qtype: u16,
    out: &mut Vec<u8>,
) -> bool {
    if !is_telegram_web_edge_domain(qname) || wire_query.len() < 17 {
        return false;
    }
    let Some(q_end) = skip_dns_name(wire_query, 12).and_then(|n| n.checked_add(4)) else {
        return false;
    };
    if q_end > wire_query.len() {
        return false;
    }
    let question = &wire_query[12..q_end];
    let rd_flag = wire_query[2] & 0x01;

    match qtype {
        DNS_TYPE_A => {
            out.clear();
            out.reserve(12 + question.len() + 16);
            out.extend_from_slice(&wire_query[0..2]); // TXID
            out.push(0x80 | rd_flag); // QR=1, OPCODE=0, AA=0, TC=0, RD copied
            out.push(0x80); // RA=1, RCODE=0 (NOERROR)
            out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
            out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
            out.extend_from_slice(question);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&120u32.to_be_bytes());
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&TELEGRAM_OFFICIAL_EDGE_IP.octets());
            true
        }
        DNS_TYPE_AAAA | DNS_TYPE_HTTPS => {
            out.clear();
            out.reserve(12 + question.len());
            out.extend_from_slice(&wire_query[0..2]);
            out.push(0x80 | rd_flag);
            out.push(0x80);
            out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0 (force IPv4 .220)
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(question);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
pub fn build_telegram_smart_dns_reply(
    wire_query: &[u8],
    qname: &str,
    qtype: u16,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    if build_telegram_smart_dns_reply_into(wire_query, qname, qtype, &mut out) {
        Some(out)
    } else {
        None
    }
}

/// Used to suppress `HTTPS` (type 65) `alpn="h3"` records when `QuicMode::DropFallbackTcp`
/// is active so HTTP/3 clients (e.g. Roblox `libcurl`/`ngtcp2`, browsers) connect straight
/// over bypassed TCP/443 on millisecond 0 without stalling on QUIC handshakes.
pub fn build_empty_dns_reply_into(wire_query: &[u8], out: &mut Vec<u8>) -> bool {
    if wire_query.len() < 17 {
        return false;
    }
    let Some(q_end) = skip_dns_name(wire_query, 12).and_then(|n| n.checked_add(4)) else {
        return false;
    };
    if q_end > wire_query.len() {
        return false;
    }
    let question = &wire_query[12..q_end];
    let rd_flag = wire_query[2] & 0x01;

    out.clear();
    out.reserve(12 + question.len());
    out.extend_from_slice(&wire_query[0..2]); // TXID
    out.push(0x80 | rd_flag); // QR=1, RD copied
    out.push(0x80); // RA=1, RCODE=0 (NOERROR)
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    out.extend_from_slice(question);
    true
}

#[cfg(test)]
pub fn build_empty_dns_reply(wire_query: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    if build_empty_dns_reply_into(wire_query, &mut out) {
        Some(out)
    } else {
        None
    }
}

pub fn build_dns_query(domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let trimmed = domain.trim().trim_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return None;
    }
    let mut buf = Vec::with_capacity(18 + trimmed.len());
    buf.extend_from_slice(&[0x00, 0x00]); // TXID patched on cache hit
    buf.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || !bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return None;
        }
        buf.push(bytes.len() as u8);
        for &b in bytes {
            buf.push(b.to_ascii_lowercase());
        }
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Some(buf)
}

pub fn build_adblock_dns_reply_into(wire_query: &[u8], qtype: u16, out: &mut Vec<u8>) -> bool {
    if wire_query.len() < 17 {
        return false;
    }
    let Some(q_end) = skip_dns_name(wire_query, 12).and_then(|n| n.checked_add(4)) else {
        return false;
    };
    if q_end > wire_query.len() {
        return false;
    }
    let question = &wire_query[12..q_end];
    let rd_flag = wire_query[2] & 0x01;

    match qtype {
        DNS_TYPE_A => {
            out.clear();
            out.reserve(12 + question.len() + 16);
            out.extend_from_slice(&wire_query[0..2]); // TXID
            out.push(0x80 | rd_flag); // QR=1, RD copied
            out.push(0x80); // RA=1, NOERROR
            out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
            out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
            out.extend_from_slice(question);
            out.extend_from_slice(&[0xC0, 0x0C]); // QNAME pointer
            out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
            out.extend_from_slice(&60u32.to_be_bytes()); // TTL=60s
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]); // 0.0.0.0
            true
        }
        DNS_TYPE_AAAA => {
            out.clear();
            out.reserve(12 + question.len() + 28);
            out.extend_from_slice(&wire_query[0..2]);
            out.push(0x80 | rd_flag);
            out.push(0x80);
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(question);
            out.extend_from_slice(&[0xC0, 0x0C]);
            out.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&60u32.to_be_bytes());
            out.extend_from_slice(&16u16.to_be_bytes());
            out.extend_from_slice(&[0u8; 16]); // ::
            true
        }
        DNS_TYPE_HTTPS => {
            out.clear();
            out.reserve(12 + question.len());
            out.extend_from_slice(&wire_query[0..2]);
            out.push(0x80 | rd_flag);
            out.push(0x80);
            out.extend_from_slice(&1u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(question);
            true
        }
        _ => false,
    }
}

#[cfg(test)]
pub fn build_adblock_dns_reply(wire_query: &[u8], qtype: u16) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    if build_adblock_dns_reply_into(wire_query, qtype, &mut out) {
        Some(out)
    } else {
        None
    }
}

#[allow(deprecated)]
fn shared_dot_tls_connector() -> TlsConnector {
    static CONNECTOR: OnceLock<TlsConnector> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("valid TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
            TlsConnector::from(Arc::new(config))
        })
        .clone()
}

pub fn encode_dot_frame(wire_query: &[u8]) -> Option<Vec<u8>> {
    if wire_query.len() < 12 || wire_query.len() > 4096 {
        return None;
    }
    let mut framed = Vec::with_capacity(2 + wire_query.len());
    framed.extend_from_slice(&(wire_query.len() as u16).to_be_bytes());
    framed.extend_from_slice(wire_query);
    Some(framed)
}

#[inline]
fn is_valid_dns_response(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || bytes.len() > 1400 || (bytes[2] & 0x80) == 0 {
        return false;
    }
    let rcode = bytes[3] & 0x0F;
    // Reject server/protocol error RCODEs (FORMERR=1, SERVFAIL=2, NOTIMP=4, REFUSED=5)
    // so upstream failover runs and transient failures are never cached.
    // Keep NOERROR (0) and NXDOMAIN (3) valid.
    !matches!(rcode, 1 | 2 | 4 | 5)
}

pub async fn query_dot_upstream_with_list(
    wire_query: &[u8],
    endpoints: &[(&str, &str)],
) -> Option<Vec<u8>> {
    let framed = encode_dot_frame(wire_query)?;
    let connector = shared_dot_tls_connector();

    for &(ip_str, sni_host) in endpoints {
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        let Ok(server_name) = ServerName::try_from(sni_host.to_string()) else {
            continue;
        };
        let attempt = tokio::time::timeout(Duration::from_millis(2200), async {
            let tcp = TcpStream::connect((ip, 853)).await.ok()?;
            let _ = tcp.set_nodelay(true);
            let mut tls = connector.connect(server_name, tcp).await.ok()?;
            tls.write_all(&framed).await.ok()?;
            tls.flush().await.ok()?;

            let mut len_buf = [0u8; 2];
            tls.read_exact(&mut len_buf).await.ok()?;
            let resp_len = u16::from_be_bytes(len_buf) as usize;
            if !(12..=1400).contains(&resp_len) {
                return None;
            }
            let mut resp = vec![0u8; resp_len];
            tls.read_exact(&mut resp).await.ok()?;
            if is_valid_dns_response(&resp) {
                Some(resp)
            } else {
                None
            }
        })
        .await;

        if let Ok(Some(bytes)) = attempt {
            return Some(bytes);
        }
    }
    None
}

async fn query_single_doh_endpoint(
    client: &reqwest::Client,
    endpoint: &str,
    wire_query: &[u8],
) -> Option<Vec<u8>> {
    let resp = client
        .post(endpoint)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .body(wire_query.to_vec())
        .send()
        .await
        .ok()?;

    if !resp.status().is_success() {
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    if is_valid_dns_response(&bytes) {
        Some(bytes.to_vec())
    } else {
        None
    }
}

fn resolve_doh_profile(provider: &str) -> ([&'static str; 3], &'static [(&'static str, &'static str)]) {
    match provider {
        "auto" => (
            [DOH_GOOGLE, DOH_CLOUDFLARE, DOH_QUAD9],
            DOT_ENDPOINTS_GOOGLE_FIRST,
        ),
        "cloudflare" => (
            [DOH_CLOUDFLARE, DOH_GOOGLE, DOH_QUAD9],
            DOT_ENDPOINTS_CF_FIRST,
        ),
        "quad9" => (
            [DOH_QUAD9, DOH_GOOGLE, DOH_CLOUDFLARE],
            DOT_ENDPOINTS_GOOGLE_FIRST,
        ),
        "adguard" => (
            [DOH_ADGUARD, DOH_GOOGLE, DOH_CLOUDFLARE],
            DOT_ENDPOINTS_GOOGLE_FIRST,
        ),
        _ => (
            [DOH_GOOGLE, DOH_CLOUDFLARE, DOH_QUAD9],
            DOT_ENDPOINTS_GOOGLE_FIRST,
        ),
    }
}

fn needs_empty_cname_a_fallback(wire_query: &[u8], wire_reply: &[u8]) -> bool {
    let mut qname = String::with_capacity(64);
    let Some((_, qtype)) = parse_dns_query_into(wire_query, &mut qname) else {
        return false;
    };
    if qtype != DNS_TYPE_A
        || wire_reply.len() < 12
        || qname == "controld.com"
        || qname.ends_with(".controld.com")
    {
        return false;
    }
    let rcode = wire_reply[3] & 0x0F;
    let ancount = u16::from_be_bytes([wire_reply[6], wire_reply[7]]);
    if rcode != 0 || ancount == 0 {
        return false;
    }
    let (ips, _) = extract_dns_ips_and_min_ttl(wire_reply);
    ips.is_empty()
}

async fn heal_empty_cname_a_reply(
    client: &reqwest::Client,
    wire_query: &[u8],
    reply: Vec<u8>,
) -> Vec<u8> {
    if !needs_empty_cname_a_fallback(wire_query, &reply) {
        return reply;
    }
    if let Some(alt) = query_single_doh_endpoint(client, DOH_EMPTY_A_FALLBACK, wire_query).await {
        let (ips, _) = extract_dns_ips_and_min_ttl(&alt);
        if !ips.is_empty() {
            return alt;
        }
    }
    reply
}

pub async fn query_doh_upstream_with_provider(
    client: &reqwest::Client,
    wire_query: &[u8],
    provider: &str,
) -> Option<Vec<u8>> {
    if wire_query.len() < 17 || wire_query.len() > 512 {
        return None;
    }

    let ([primary, secondary, tertiary], dot_endpoints) = resolve_doh_profile(provider);

    let f1 = query_single_doh_endpoint(client, primary, wire_query);
    tokio::pin!(f1);
    match tokio::time::timeout(DOH_HEDGE_DELAY, &mut f1).await {
        Ok(Some(bytes)) => {
            return Some(heal_empty_cname_a_reply(client, wire_query, bytes).await);
        }
        Ok(None) => {
            if let Some(bytes) = query_single_doh_endpoint(client, secondary, wire_query).await {
                return Some(heal_empty_cname_a_reply(client, wire_query, bytes).await);
            }
        }
        Err(_) => {
            let f2 = query_single_doh_endpoint(client, secondary, wire_query);
            tokio::pin!(f2);
            let raced = tokio::select! {
                r = &mut f1 => {
                    if r.is_some() { r } else { f2.await }
                }
                r = &mut f2 => {
                    if r.is_some() { r } else { f1.await }
                }
            };
            if let Some(bytes) = raced {
                return Some(heal_empty_cname_a_reply(client, wire_query, bytes).await);
            }
        }
    }

    if let Some(bytes) = query_single_doh_endpoint(client, tertiary, wire_query).await {
        return Some(heal_empty_cname_a_reply(client, wire_query, bytes).await);
    }

    if let Some(bytes) = query_dot_upstream_with_list(wire_query, dot_endpoints).await {
        return Some(heal_empty_cname_a_reply(client, wire_query, bytes).await);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::packet::{
        build_udp_reply_packet, parse_packet, recalc_checksums, TransportKind, PROTO_UDP,
    };

    fn make_dns_query(txid: [u8; 2], labels: &[&str], qtype: u16) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&txid);
        buf.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
        buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        buf.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for lbl in labels {
            buf.push(lbl.len() as u8);
            buf.extend_from_slice(lbl.as_bytes());
        }
        buf.push(0);
        buf.extend_from_slice(&qtype.to_be_bytes());
        buf.extend_from_slice(&1u16.to_be_bytes()); // IN
        buf
    }

    #[test]
    fn parses_standard_dns_queries() {
        let q = make_dns_query([0xAB, 0xCD], &["WWW", "YouTube", "com"], DNS_TYPE_A);
        let parsed = parse_dns_query(&q).expect("valid dns query");
        assert_eq!(parsed.txid, [0xAB, 0xCD]);
        assert_eq!(parsed.qname, "www.youtube.com");
        assert_eq!(parsed.qtype, DNS_TYPE_A);

        let mut resp = q.clone();
        resp[2] |= 0x80;
        assert!(parse_dns_query(&resp).is_none());
    }

    #[test]
    fn synthesizes_telegram_official_edge_dns_reply() {
        let q = make_dns_query([0x42, 0x99], &["telegram", "org"], DNS_TYPE_A);
        let reply =
            build_telegram_smart_dns_reply(&q, "telegram.org", DNS_TYPE_A).expect("tg reply");
        assert_eq!(&reply[0..2], &[0x42, 0x99]);
        let (ips, ttl) = extract_dns_ips_and_min_ttl(&reply);
        assert_eq!(ips, vec![IpAddr::V4(TELEGRAM_OFFICIAL_EDGE_IP)]);
        assert_eq!(ttl, 120);
        let q_cdn = make_dns_query([0x43, 0x01], &["cdn4", "telesco", "pe"], DNS_TYPE_A);
        assert!(build_telegram_smart_dns_reply(&q_cdn, "cdn4.telesco.pe", DNS_TYPE_A).is_some());
        assert!(build_telegram_smart_dns_reply(&q, "example.com", DNS_TYPE_A).is_none());
    }

    #[test]
    fn extracts_compressed_dns_answer_ips_and_ttl() {
        let mut resp = make_dns_query([0x12, 0x34], &["discord", "com"], DNS_TYPE_A);
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1
        resp[6..8].copy_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2

        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&120u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[162, 159, 135, 232]);

        resp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        resp.extend_from_slice(&90u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[162, 159, 136, 232]);

        let (ips, ttl) = extract_dns_ips_and_min_ttl(&resp);
        assert_eq!(ttl, 90);
        assert_eq!(
            ips,
            vec![
                IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232)),
                IpAddr::V4(Ipv4Addr::new(162, 159, 136, 232)),
            ]
        );
    }

    #[test]
    fn doh_cache_patches_txid_and_builds_swapped_udp_reply() {
        let mut cache = DohCache::new();
        let t0 = Instant::now();
        let template = vec![0x11, 0x22, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        cache.insert_at("youtube.com".into(), DNS_TYPE_A, template, 60, t0);

        let patched = cache
            .get_patched_at("youtube.com", DNS_TYPE_A, [0x99, 0x88], t0)
            .expect("cache hit");
        assert_eq!(&patched[0..2], &[0x99, 0x88]);
        assert!(cache
            .get_patched_at(
                "youtube.com",
                DNS_TYPE_A,
                [0x99, 0x88],
                t0 + Duration::from_secs(61)
            )
            .is_none());

        let q = make_dns_query([0x99, 0x88], &["youtube", "com"], DNS_TYPE_A);
        let total = 20 + 8 + q.len();
        let mut query_pkt = vec![0u8; total];
        query_pkt[0] = 0x45;
        query_pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        query_pkt[8] = 64;
        query_pkt[9] = PROTO_UDP;
        query_pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        query_pkt[16..20].copy_from_slice(&[192, 168, 1, 1]);
        query_pkt[20..22].copy_from_slice(&54321u16.to_be_bytes());
        query_pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        query_pkt[24..26].copy_from_slice(&((8 + q.len()) as u16).to_be_bytes());
        query_pkt[28..].copy_from_slice(&q);
        recalc_checksums(&mut query_pkt, false);

        let parsed = parse_packet(&query_pkt).expect("valid query pkt");
        let reply = build_udp_reply_packet(&query_pkt, &parsed, &patched).expect("reply built");
        let rp = parse_packet(&reply).expect("valid reply pkt");
        assert_eq!(rp.src_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(rp.dst_ip, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(
            rp.transport,
            TransportKind::Udp {
                src_port: 53,
                dst_port: 54321
            }
        );
        assert_eq!(&reply[rp.payload_offset..rp.payload_offset + rp.payload_len], &patched[..]);
    }

    #[test]
    fn builds_valid_prewarm_dns_queries() {
        for &domain in PREWARM_DOH_DOMAINS {
            let wire = build_dns_query(domain, DNS_TYPE_A).expect("valid prewarm query");
            let parsed = parse_dns_query(&wire).expect("roundtrip parse");
            assert_eq!(parsed.qname, domain);
            assert_eq!(parsed.qtype, DNS_TYPE_A);
        }
        assert!(build_dns_query("localhost", DNS_TYPE_A).is_none());
        assert!(build_dns_query("bad..domain.com", DNS_TYPE_A).is_none());
    }

    #[test]
    fn builds_adblock_replies_for_a_aaaa_https_and_dot_frames() {
        let qa = make_dns_query([0x11, 0x22], &["an", "yandex", "ru"], DNS_TYPE_A);
        let ra = build_adblock_dns_reply(&qa, DNS_TYPE_A).expect("A block reply");
        assert_eq!(&ra[0..2], &[0x11, 0x22]);
        let (ips_a, ttl_a) = extract_dns_ips_and_min_ttl(&ra);
        assert_eq!(ips_a, vec![IpAddr::V4(Ipv4Addr::UNSPECIFIED)]);
        assert_eq!(ttl_a, 60);

        let q6 = make_dns_query([0x33, 0x44], &["doubleclick", "net"], DNS_TYPE_AAAA);
        let r6 = build_adblock_dns_reply(&q6, DNS_TYPE_AAAA).expect("AAAA block reply");
        assert_eq!(&r6[0..2], &[0x33, 0x44]);
        let (ips_6, ttl_6) = extract_dns_ips_and_min_ttl(&r6);
        assert_eq!(ips_6, vec![IpAddr::V6(Ipv6Addr::UNSPECIFIED)]);
        assert_eq!(ttl_6, 60);

        let qh = make_dns_query([0x55, 0x66], &["ads", "vk", "ru"], DNS_TYPE_HTTPS);
        let rh = build_adblock_dns_reply(&qh, DNS_TYPE_HTTPS).expect("HTTPS block reply");
        assert_eq!(u16::from_be_bytes([rh[6], rh[7]]), 0);

        let q_fts = make_dns_query([0x77, 0x88], &["fts", "rbxcdn", "com"], DNS_TYPE_HTTPS);
        let r_fts = build_empty_dns_reply(&q_fts).expect("empty HTTPS reply");
        assert_eq!(&r_fts[0..2], &[0x77, 0x88]);
        assert_eq!(r_fts[2] & 0x80, 0x80); // QR=1
        assert_eq!(r_fts[3] & 0x0F, 0); // RCODE=NOERROR
        assert_eq!(u16::from_be_bytes([r_fts[4], r_fts[5]]), 1); // QDCOUNT=1
        assert_eq!(u16::from_be_bytes([r_fts[6], r_fts[7]]), 0); // ANCOUNT=0

        let framed = encode_dot_frame(&q6).expect("dot frame");
        assert_eq!(u16::from_be_bytes([framed[0], framed[1]]) as usize, q6.len());
        assert_eq!(&framed[2..], &q6[..]);
    }

    #[test]
    fn empty_cname_a_fallback_detects_roblox_tr_rbxcdn() {
        let q_tr = make_dns_query([0x12, 0x34], &["tr", "rbxcdn", "com"], DNS_TYPE_A);
        let mut cname_only_reply = q_tr.clone();
        cname_only_reply[2] = 0x81;
        cname_only_reply[3] = 0x80; // NOERROR
        cname_only_reply[7] = 1; // ANCOUNT=1 (CNAME only, no A record)
        cname_only_reply.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x08, 0x05, b't',
            b'r', b'n', b's', b'1', 0xC0, 0x0F,
        ]);
        assert!(needs_empty_cname_a_fallback(&q_tr, &cname_only_reply));

        let mut with_a_reply = cname_only_reply.clone();
        with_a_reply[7] = 2; // ANCOUNT=2
        with_a_reply.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 2, 19, 183, 164,
        ]);
        assert!(!needs_empty_cname_a_fallback(&q_tr, &with_a_reply));
    }

    #[test]
    fn dns_response_validator_rejects_server_errors_and_auto_hedges_google_first() {
        let mut pkt = vec![0u8; 16];
        pkt[2] = 0x81; // QR=1

        // NOERROR (0) and NXDOMAIN (3) are valid DNS responses
        pkt[3] = 0x80;
        assert!(is_valid_dns_response(&pkt));
        pkt[3] = 0x83;
        assert!(is_valid_dns_response(&pkt));

        // FORMERR (1), SERVFAIL (2), NOTIMP (4), REFUSED (5) must be rejected for failover
        for err_rcode in [1u8, 2, 4, 5] {
            pkt[3] = 0x80 | err_rcode;
            assert!(
                !is_valid_dns_response(&pkt),
                "RCODE {err_rcode} must not be accepted/cached"
            );
        }

        // QR=0 (query, not response) must be rejected
        pkt[2] = 0x01;
        pkt[3] = 0x80;
        assert!(!is_valid_dns_response(&pkt));

        // "auto" profile must prefer Google 8.8.8.8 with hedged Cloudflare 1.1.1.1 fallback
        let (endpoints, _) = resolve_doh_profile("auto");
        assert_eq!(endpoints[0], DOH_GOOGLE);
        assert_eq!(endpoints[1], DOH_CLOUDFLARE);
    }
}
