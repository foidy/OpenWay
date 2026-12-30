use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;

use crate::ecosystem::is_english;

const TG_WS_EDGE_IP: Ipv4Addr = Ipv4Addr::new(149, 154, 167, 220);
const TG_DC1_IPV4: Ipv4Addr = Ipv4Addr::new(149, 154, 175, 50);
const TG_DC3_IPV4: Ipv4Addr = Ipv4Addr::new(149, 154, 175, 100);
const TG_DC5_IPV4: Ipv4Addr = Ipv4Addr::new(91, 108, 56, 130);
const TG_DC1_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0b28, 0xf23d, 0xf001, 0, 0, 0, 0x000a);
const TG_DC3_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0b28, 0xf23d, 0xf003, 0, 0, 0, 0x000a);
const TG_DC5_IPV6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0b28, 0xf23f, 0xf005, 0, 0, 0, 0x000a);

const WS_POOL_MAX_PER_KEY: usize = 3;
const WS_POOL_FRESH_TTL: Duration = Duration::from_secs(20);
const WS_BLACKLIST_TTL: Duration = Duration::from_secs(120);

type TgTlsStream = tokio_rustls::client::TlsStream<TcpStream>;

struct PooledWs {
    stream: TgTlsStream,
    created_at: Instant,
}

#[derive(Default)]
struct WsPoolInner {
    buckets: HashMap<(u8, bool), VecDeque<PooledWs>>,
    inflight: HashMap<(u8, bool), usize>,
}

#[derive(Default)]
struct WsStreamPool {
    inner: Mutex<WsPoolInner>,
    blacklist: Mutex<HashMap<(u8, bool), Instant>>,
}

impl WsStreamPool {
    fn is_blacklisted(&self, dc: u8, is_media: bool) -> bool {
        let now = Instant::now();
        if let Ok(mut g) = self.blacklist.lock() {
            if let Some(&ts) = g.get(&(dc, is_media)) {
                if now.duration_since(ts) < WS_BLACKLIST_TTL {
                    return true;
                }
                g.remove(&(dc, is_media));
            }
        }
        false
    }

    fn mark_blacklisted(&self, dc: u8, is_media: bool) {
        if let Ok(mut g) = self.blacklist.lock() {
            g.insert((dc, is_media), Instant::now());
        }
        if let Ok(mut inner) = self.inner.lock() {
            inner.buckets.remove(&(dc, is_media));
        }
    }

    fn take(&self, dc: u8, is_media: bool) -> Option<TgTlsStream> {
        let now = Instant::now();
        let mut inner = self.inner.lock().ok()?;
        let q = inner.buckets.get_mut(&(dc, is_media))?;
        while let Some(item) = q.pop_front() {
            if now.duration_since(item.created_at) < WS_POOL_FRESH_TTL {
                return Some(item.stream);
            }
        }
        None
    }

    fn push(&self, dc: u8, is_media: bool, stream: TgTlsStream) {
        let now = Instant::now();
        if let Ok(mut inner) = self.inner.lock() {
            let q = inner.buckets.entry((dc, is_media)).or_default();
            q.retain(|item| now.duration_since(item.created_at) < WS_POOL_FRESH_TTL);
            if q.len() < WS_POOL_MAX_PER_KEY {
                q.push_back(PooledWs {
                    stream,
                    created_at: now,
                });
            }
        }
    }

    fn try_reserve_refill(&self, dc: u8, is_media: bool, target: usize) -> bool {
        let now = Instant::now();
        let Ok(mut inner) = self.inner.lock() else {
            return false;
        };
        let queued = inner
            .buckets
            .get(&(dc, is_media))
            .map(|q| {
                q.iter()
                    .filter(|i| now.duration_since(i.created_at) < WS_POOL_FRESH_TTL)
                    .count()
            })
            .unwrap_or(0);
        let active = inner.inflight.get(&(dc, is_media)).copied().unwrap_or(0);
        if queued + active >= target {
            return false;
        }
        *inner.inflight.entry((dc, is_media)).or_insert(0) += 1;
        true
    }

    fn release_refill(&self, dc: u8, is_media: bool) {
        if let Ok(mut inner) = self.inner.lock() {
            if let Some(cnt) = inner.inflight.get_mut(&(dc, is_media)) {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }

    fn clear(&self) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.buckets.clear();
            inner.inflight.clear();
        }
        if let Ok(mut g) = self.blacklist.lock() {
            g.clear();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TgProxySnapshot {
    pub running: bool,
    pub port: u16,
    pub preferred_port: u16,
    pub auto_reassigned: bool,
    pub active_connections: u64,
    pub total_connections: u64,
    pub last_error: Option<String>,
}

pub struct TgProxyManager {
    running: Arc<AtomicBool>,
    session_id: Arc<AtomicU64>,
    port: Arc<AtomicU16>,
    preferred_port: Arc<AtomicU16>,
    auto_reassigned: Arc<AtomicBool>,
    active_connections: Arc<AtomicU64>,
    total_connections: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    ws_pool: Arc<WsStreamPool>,
    shutdown_tx: Mutex<Option<watch::Sender<bool>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Default for TgProxyManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TgProxyManager {
    pub fn new() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            session_id: Arc::new(AtomicU64::new(0)),
            port: Arc::new(AtomicU16::new(1080)),
            preferred_port: Arc::new(AtomicU16::new(1080)),
            auto_reassigned: Arc::new(AtomicBool::new(false)),
            active_connections: Arc::new(AtomicU64::new(0)),
            total_connections: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            ws_pool: Arc::new(WsStreamPool::default()),
            shutdown_tx: Mutex::new(None),
            task: Mutex::new(None),
        }
    }

    pub fn snapshot(&self) -> TgProxySnapshot {
        TgProxySnapshot {
            running: self.running.load(Ordering::Relaxed),
            port: self.port.load(Ordering::Relaxed),
            preferred_port: self.preferred_port.load(Ordering::Relaxed),
            auto_reassigned: self.auto_reassigned.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            last_error: self.last_error.lock().ok().and_then(|e| e.clone()),
        }
    }

    pub async fn start(&self, preferred_port: u16) -> Result<TgProxySnapshot, String> {
        let preferred = if preferred_port < 1024 {
            1080
        } else {
            preferred_port
        };
        if self.running.load(Ordering::Relaxed)
            && self.preferred_port.load(Ordering::Relaxed) == preferred
        {
            return Ok(self.snapshot());
        }
        self.stop();

        let (listener, bound_port) = match bind_first_free_port(preferred).await {
            Ok(pair) => pair,
            Err(msg) => {
                if let Ok(mut err) = self.last_error.lock() {
                    *err = Some(msg.clone());
                }
                return Err(msg);
            }
        };

        if let Ok(mut err) = self.last_error.lock() {
            *err = None;
        }
        self.preferred_port.store(preferred, Ordering::Relaxed);
        self.port.store(bound_port, Ordering::Relaxed);
        self.auto_reassigned
            .store(bound_port != preferred, Ordering::Relaxed);
        let my_session = self.session_id.fetch_add(1, Ordering::SeqCst).wrapping_add(1);
        self.running.store(true, Ordering::Relaxed);

        let (tx, mut rx) = watch::channel(false);
        if let Ok(mut guard) = self.shutdown_tx.lock() {
            *guard = Some(tx);
        }

        let running_flag = Arc::clone(&self.running);
        let session_ref = Arc::clone(&self.session_id);
        let active_cnt = Arc::clone(&self.active_connections);
        let total_cnt = Arc::clone(&self.total_connections);
        let ws_pool = Arc::clone(&self.ws_pool);
        let tls_connector = shared_tls_connector();
        let conn_sem = Arc::new(tokio::sync::Semaphore::new(256));

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let _ = stream.set_nodelay(true);
                                let ac = Arc::clone(&active_cnt);
                                let tc = Arc::clone(&total_cnt);
                                let pool = Arc::clone(&ws_pool);
                                let connector = tls_connector.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    tc.fetch_add(1, Ordering::Relaxed);
                                    ac.fetch_add(1, Ordering::Relaxed);
                                    let _ = handle_socks5_client(stream, connector, pool).await;
                                    ac.fetch_sub(1, Ordering::Relaxed);
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
            }
            if session_ref.load(Ordering::SeqCst) == my_session {
                running_flag.store(false, Ordering::Relaxed);
            }
        });

        if let Ok(mut guard) = self.task.lock() {
            *guard = Some(handle);
        }

        Ok(self.snapshot())
    }

    pub fn stop(&self) {
        self.session_id.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut tx) = self.shutdown_tx.lock() {
            if let Some(sender) = tx.take() {
                let _ = sender.send(true);
            }
        }
        if let Ok(mut task) = self.task.lock() {
            if let Some(handle) = task.take() {
                handle.abort();
            }
        }
        self.ws_pool.clear();
        self.running.store(false, Ordering::Relaxed);
    }
}

async fn bind_first_free_port(preferred: u16) -> Result<(TcpListener, u16), String> {
    let mut candidates = Vec::with_capacity(24);
    candidates.push(preferred);
    for p in [1080u16, 1081, 1082, 1088, 1089, 10808, 10809, 2080, 2081] {
        if !candidates.contains(&p) {
            candidates.push(p);
        }
    }
    for offset in 1..=16u16 {
        let p = preferred.saturating_add(offset);
        if p >= 1024 && !candidates.contains(&p) {
            candidates.push(p);
        }
    }

    let mut last_err = String::new();
    for port in candidates {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok((listener, port)),
            Err(e) => {
                last_err = format!("127.0.0.1:{port} ({e})");
            }
        }
    }
    Err(if is_english() {
        format!("Failed to find a free local port for Telegram proxy: {last_err}")
    } else {
        format!("Не удалось найти свободный локальный порт для Telegram-прокси: {last_err}")
    })
}

#[allow(deprecated)]
fn shared_tls_connector() -> TlsConnector {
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

#[derive(Debug, Clone)]
enum SocksTarget {
    Ip(IpAddr, u16),
    Domain(String, u16),
}

async fn read_socks5_handshake(client: &mut TcpStream) -> Result<SocksTarget, String> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    if head[0] != 0x05 {
        return Err("Not SOCKS5".to_string());
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client
        .read_exact(&mut methods)
        .await
        .map_err(|e| e.to_string())?;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err("No supported SOCKS5 auth".to_string());
    }
    client
        .write_all(&[0x05, 0x00])
        .await
        .map_err(|e| e.to_string())?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await.map_err(|e| e.to_string())?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err("Only SOCKS5 CONNECT supported".to_string());
    }

    match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            let mut port = [0u8; 2];
            client.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
            client
                .read_exact(&mut port)
                .await
                .map_err(|e| e.to_string())?;
            Ok(SocksTarget::Ip(
                IpAddr::V4(Ipv4Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client
                .read_exact(&mut len)
                .await
                .map_err(|e| e.to_string())?;
            let mut dom = vec![0u8; len[0] as usize];
            let mut port = [0u8; 2];
            client
                .read_exact(&mut dom)
                .await
                .map_err(|e| e.to_string())?;
            client
                .read_exact(&mut port)
                .await
                .map_err(|e| e.to_string())?;
            let host = String::from_utf8_lossy(&dom).to_ascii_lowercase();
            Ok(SocksTarget::Domain(host, u16::from_be_bytes(port)))
        }
        0x04 => {
            let mut ip = [0u8; 16];
            let mut port = [0u8; 2];
            client.read_exact(&mut ip).await.map_err(|e| e.to_string())?;
            client
                .read_exact(&mut port)
                .await
                .map_err(|e| e.to_string())?;
            Ok(SocksTarget::Ip(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err("Unsupported ATYP".to_string())
        }
    }
}

fn is_allowed_telegram_direct_target(target: &SocksTarget) -> bool {
    const ALLOWED_SUFFIXES: &[&str] = &[
        "telegram.org",
        "t.me",
        "telegram.me",
        "telegra.ph",
        "telesco.pe",
        "tdesktop.com",
        "cdn-telegram.org",
        "telegram-cdn.org",
        "fragment.com",
        "contest.com",
        "tx.me",
        "tg.dev",
    ];
    match target {
        SocksTarget::Domain(host, port) if matches!(*port, 80 | 443) => {
            let h = host.trim().trim_end_matches('.');
            ALLOWED_SUFFIXES.iter().any(|&suf| {
                h.eq_ignore_ascii_case(suf)
                    || (h.len() > suf.len()
                        && h.as_bytes()[h.len() - suf.len() - 1] == b'.'
                        && h.as_bytes()[h.len() - suf.len()..].eq_ignore_ascii_case(suf.as_bytes()))
            })
        }
        _ => false,
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    connector: TlsConnector,
    ws_pool: Arc<WsStreamPool>,
) -> Result<(), String> {
    let target = tokio::time::timeout(Duration::from_secs(10), read_socks5_handshake(&mut client))
        .await
        .map_err(|_| "SOCKS5 handshake timeout".to_string())??;

    if let Some(ip_dc_hint) = classify_telegram_target(&target) {
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(|e| e.to_string())?;

        let mut init_buf = [0u8; 64];
        let mut read_so_far = 0usize;
        while read_so_far < 64 {
            let n = tokio::time::timeout(
                Duration::from_secs(12),
                client.read(&mut init_buf[read_so_far..]),
            )
            .await
            .map_err(|_| "MTProto init timeout".to_string())?
            .map_err(|e| e.to_string())?;
            if n == 0 {
                return Ok(());
            }
            read_so_far += n;
        }

        let fallback_addr = match target {
            SocksTarget::Ip(ip, port) => Some(SocketAddr::new(ip, port)),
            SocksTarget::Domain(_, _) => None,
        };

        match extract_mtproto_raw_dc(&init_buf) {
            Some(MtprotoInitDc::Standard { dc, is_media }) => {
                relay_telegram_websocket(
                    client,
                    &init_buf,
                    dc,
                    is_media,
                    fallback_addr,
                    connector,
                    ws_pool,
                )
                .await
            }
            Some(MtprotoInitDc::NonStandard(_)) => {
                // CDN / extended DCs (such as DC203 on 91.105.192.x) are not served by
                // kws1..5.web.telegram.org; relay directly over TCP instead of rejecting them.
                relay_direct_tcp(client, &init_buf[..read_so_far], fallback_addr).await
            }
            None if looks_like_tls_or_http(&init_buf) => {
                relay_direct_tcp(client, &init_buf[..read_so_far], fallback_addr).await
            }
            None => {
                relay_telegram_websocket(
                    client,
                    &init_buf,
                    ip_dc_hint,
                    false,
                    fallback_addr,
                    connector,
                    ws_pool,
                )
                .await
            }
        }
    } else if is_allowed_telegram_direct_target(&target) {
        let SocksTarget::Domain(ref host, port) = target else {
            unreachable!()
        };
        let upstream = tokio::time::timeout(
            Duration::from_secs(8),
            TcpStream::connect((host.as_str(), port)),
        )
        .await;
        let mut remote = match upstream {
            Ok(Ok(s)) => {
                let _ = s.set_nodelay(true);
                s
            }
            _ => {
                let _ = client
                    .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err("Upstream connect failed".to_string());
            }
        };
        client
            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .map_err(|e| e.to_string())?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
        Ok(())
    } else {
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        Err("Target not allowed by Telegram proxy".to_string())
    }
}

fn looks_like_tls_or_http(buf: &[u8]) -> bool {
    (buf.len() >= 3 && buf[0] == 0x16 && buf[1] == 0x03 && buf[2] <= 0x04)
        || buf.starts_with(b"GET ")
        || buf.starts_with(b"POST ")
        || buf.starts_with(b"HEAD ")
        || buf.starts_with(b"PUT ")
        || buf.starts_with(b"CONNECT ")
}

fn classify_telegram_target(target: &SocksTarget) -> Option<u8> {
    match target {
        SocksTarget::Ip(IpAddr::V4(v4), _) => classify_telegram_ipv4(*v4),
        SocksTarget::Ip(IpAddr::V6(v6), _) => classify_telegram_ipv6(*v6),
        // Domain requests (t.me, telegram.org, update endpoints) are standard HTTPS,
        // never raw MTProto DC connections; forward them over normal TCP.
        SocksTarget::Domain(_, _) => None,
    }
}

pub fn classify_telegram_ipv6(ip: Ipv6Addr) -> Option<u8> {
    let s = ip.segments();
    if s[0] == 0x2001 && s[1] == 0x0b28 && s[2] == 0xf23d {
        return Some(match s[3] {
            0xf001 => 1,
            0xf003 => 3,
            _ => 1,
        });
    }
    if s[0] == 0x2001 && s[1] == 0x067c && s[2] == 0x04e8 {
        return Some(match s[3] {
            0xf004 => 4,
            0xf002 => 2,
            _ => 2,
        });
    }
    if s[0] == 0x2001 && s[1] == 0x0b28 && s[2] == 0xf23f {
        return Some(5);
    }
    if (s[0] == 0x2001 && s[1] == 0x0b28 && (s[2] & 0xFFFC) == 0xf23c)
        || (s[0] == 0x2a0a && s[1] == 0xf280)
    {
        return Some(2);
    }
    None
}

pub fn classify_telegram_ipv4(ip: Ipv4Addr) -> Option<u8> {
    let o = ip.octets();
    if o[0] == 149 && o[1] == 154 && (160..=175).contains(&o[2]) {
        return Some(match o[2] {
            175 if o[3] >= 100 => 3,
            175 => 1,
            167 if (90..=99).contains(&o[3]) => 4,
            167 => 2,
            164..=166 => 4,
            _ => 2,
        });
    }
    if o[0] == 91
        && o[1] == 108
        && ((4..=19).contains(&o[2]) || (56..=59).contains(&o[2]))
    {
        return Some(if (56..=59).contains(&o[2]) { 5 } else { 2 });
    }
    if (o[0] == 91 && o[1] == 105 && (192..=193).contains(&o[2]))
        || (o[0] == 95 && o[1] == 161 && (64..=79).contains(&o[2]))
        || (o[0] == 185 && o[1] == 76 && o[2] == 151)
    {
        return Some(2);
    }
    None
}

fn build_ws_candidates(dc: u8, is_media: bool) -> Vec<(String, Option<IpAddr>)> {
    let dc = if (1..=5).contains(&dc) { dc } else { 2 };
    let mut candidates: Vec<(String, Option<IpAddr>)> = Vec::with_capacity(6);
    if dc == 2 || dc == 4 {
        if is_media {
            candidates.push((
                format!("kws{dc}-1.web.telegram.org"),
                Some(IpAddr::V4(TG_WS_EDGE_IP)),
            ));
        }
        candidates.push((
            format!("kws{dc}.web.telegram.org"),
            Some(IpAddr::V4(TG_WS_EDGE_IP)),
        ));
        candidates.push((format!("kws{dc}.web.telegram.org"), None));
    } else {
        let (dc_v4, dc_v6, alt_host) = match dc {
            1 => (TG_DC1_IPV4, TG_DC1_IPV6, "pluto.web.telegram.org"),
            3 => (TG_DC3_IPV4, TG_DC3_IPV6, "aurora.web.telegram.org"),
            _ => (TG_DC5_IPV4, TG_DC5_IPV6, "flora.web.telegram.org"),
        };
        if is_media {
            candidates.push((format!("kws{dc}-1.web.telegram.org"), None));
            candidates.push((format!("kws{dc}-1.web.telegram.org"), Some(IpAddr::V4(dc_v4))));
        }
        candidates.push((format!("kws{dc}.web.telegram.org"), None));
        candidates.push((format!("kws{dc}.web.telegram.org"), Some(IpAddr::V4(dc_v4))));
        candidates.push((format!("kws{dc}.web.telegram.org"), Some(IpAddr::V6(dc_v6))));
        candidates.push((alt_host.to_string(), None));
    }
    candidates
}

/// Staggered parallel connect (Happy Eyeballs, 350 ms head-start):
/// primary route runs alone if healthy; if blocked/blackholed, fallback routes race in parallel
/// instead of waiting 10-15 seconds per sequential timeout.
async fn connect_best_telegram_ws(
    dc: u8,
    is_media: bool,
    connector: &TlsConnector,
) -> Result<TgTlsStream, String> {
    let candidates = build_ws_candidates(dc, is_media);
    if candidates.is_empty() {
        return Err("WebSocket connect failed".to_string());
    }

    let mut set = tokio::task::JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err = String::new();

    let spawn_next = |idx: usize,
                      set: &mut tokio::task::JoinSet<Result<TgTlsStream, String>>,
                      cands: &[(String, Option<IpAddr>)]| {
        let (host, override_ip) = cands[idx].clone();
        let conn = connector.clone();
        set.spawn(async move { connect_telegram_ws(&host, override_ip, &conn).await });
    };

    spawn_next(next_idx, &mut set, &candidates);
    next_idx += 1;

    while next_idx < candidates.len() {
        tokio::select! {
            res = set.join_next() => {
                match res {
                    Some(Ok(Ok(stream))) => {
                        set.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(e))) => {
                        last_err = e;
                        spawn_next(next_idx, &mut set, &candidates);
                        next_idx += 1;
                    }
                    Some(Err(_)) | None => {
                        spawn_next(next_idx, &mut set, &candidates);
                        next_idx += 1;
                    }
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(350)) => {
                spawn_next(next_idx, &mut set, &candidates);
                next_idx += 1;
            }
        }
    }

    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(stream)) => {
                set.abort_all();
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = e;
            }
            Err(_) => {}
        }
    }

    Err(if last_err.is_empty() {
        "WebSocket connect failed".to_string()
    } else {
        last_err
    })
}

fn spawn_refill_ws_pool(pool: Arc<WsStreamPool>, connector: TlsConnector, dc: u8, is_media: bool) {
    let target = if is_media { 2 } else { 1 };
    if !pool.try_reserve_refill(dc, is_media, target) {
        return;
    }
    tokio::spawn(async move {
        if let Ok(stream) = connect_best_telegram_ws(dc, is_media, &connector).await {
            pool.push(dc, is_media, stream);
        }
        pool.release_refill(dc, is_media);
    });
}

async fn relay_direct_tcp(
    mut client: TcpStream,
    initial_bytes: &[u8],
    target_addr: Option<SocketAddr>,
) -> Result<(), String> {
    let Some(addr) = target_addr else {
        return Err("No direct TCP target available".to_string());
    };
    let mut remote = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
        .await
        .map_err(|_| "Direct TCP fallback timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let _ = remote.set_nodelay(true);
    if !initial_bytes.is_empty() {
        remote
            .write_all(initial_bytes)
            .await
            .map_err(|e| e.to_string())?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

async fn relay_telegram_websocket(
    client: TcpStream,
    init_buf: &[u8; 64],
    dc_id: u8,
    is_media: bool,
    fallback_addr: Option<SocketAddr>,
    connector: TlsConnector,
    ws_pool: Arc<WsStreamPool>,
) -> Result<(), String> {
    let dc = if (1..=5).contains(&dc_id) { dc_id } else { 2 };

    if ws_pool.is_blacklisted(dc, is_media) {
        return relay_direct_tcp(client, init_buf, fallback_addr).await;
    }

    let open_fresh_ws = || async {
        match connect_best_telegram_ws(dc, is_media, &connector).await {
            Ok(mut fresh) => {
                write_ws_frame(&mut fresh, 0x02, init_buf).await?;
                fresh.flush().await.map_err(|e| e.to_string())?;
                spawn_refill_ws_pool(Arc::clone(&ws_pool), connector.clone(), dc, is_media);
                Ok(fresh)
            }
            Err(err) => {
                if err.contains("WS upgrade rejected") {
                    ws_pool.mark_blacklisted(dc, is_media);
                }
                Err(err)
            }
        }
    };

    let ws = if let Some(mut pooled) = ws_pool.take(dc, is_media) {
        if write_ws_frame(&mut pooled, 0x02, init_buf).await.is_ok()
            && pooled.flush().await.is_ok()
        {
            spawn_refill_ws_pool(Arc::clone(&ws_pool), connector.clone(), dc, is_media);
            pooled
        } else {
            match open_fresh_ws().await {
                Ok(s) => s,
                Err(_) if fallback_addr.is_some() => {
                    return relay_direct_tcp(client, init_buf, fallback_addr).await;
                }
                Err(e) => return Err(e),
            }
        }
    } else {
        match open_fresh_ws().await {
            Ok(s) => s,
            Err(_) if fallback_addr.is_some() => {
                return relay_direct_tcp(client, init_buf, fallback_addr).await;
            }
            Err(e) => return Err(e),
        }
    };

    let (mut client_rx, mut client_tx) = client.into_split();
    let (mut ws_rx, mut ws_tx) = tokio::io::split(ws);

    let (pong_tx, mut pong_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);

    // Full-duplex tasks avoid BiLock contention; abort the surviving side on exit.
    let mut c2w = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        let mut frame_buf = Vec::with_capacity(64 * 1024 + 16);
        loop {
            tokio::select! {
                Some(pong_payload) = pong_rx.recv() => {
                    if write_ws_frame_buf(&mut ws_tx, 0x0A, &pong_payload, &mut frame_buf).await.is_err() {
                        break;
                    }
                    let _ = ws_tx.flush().await;
                }
                res = client_rx.read(&mut buf) => {
                    match res {
                        Ok(0) | Err(_) => {
                            let _ = write_ws_frame_buf(&mut ws_tx, 0x08, &[], &mut frame_buf).await;
                            let _ = ws_tx.flush().await;
                            break;
                        }
                        Ok(n) => {
                            if write_ws_frame_buf(&mut ws_tx, 0x02, &buf[..n], &mut frame_buf).await.is_err() {
                                break;
                            }
                            if ws_tx.flush().await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    let mut w2c = tokio::spawn(async move {
        let mut payload_buf = Vec::with_capacity(128 * 1024);
        loop {
            match read_ws_frame(&mut ws_rx, &mut payload_buf).await {
                Ok(WsFrameKind::Data) => {
                    if !payload_buf.is_empty() && client_tx.write_all(&payload_buf).await.is_err() {
                        break;
                    }
                    if payload_buf.capacity() > 256 * 1024 {
                        payload_buf.clear();
                        payload_buf.shrink_to(64 * 1024);
                    }
                }
                Ok(WsFrameKind::Ping) => {
                    let _ = pong_tx.try_send(payload_buf.clone());
                }
                Ok(WsFrameKind::Pong) => {}
                Ok(WsFrameKind::Close) | Err(_) => break,
            }
        }
    });

    tokio::select! {
        _ = &mut c2w => {
            w2c.abort();
        }
        _ = &mut w2c => {
            c2w.abort();
        }
    }
    Ok(())
}

async fn connect_telegram_ws(
    host: &str,
    override_ip: Option<IpAddr>,
    connector: &TlsConnector,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let tcp = match override_ip {
        Some(ip) => tokio::time::timeout(
            Duration::from_secs(4),
            TcpStream::connect(SocketAddr::new(ip, 443)),
        )
        .await
        .map_err(|_| "WS TCP timeout".to_string())?
        .map_err(|e| e.to_string())?,
        None => tokio::time::timeout(Duration::from_secs(4), TcpStream::connect((host, 443)))
            .await
            .map_err(|_| "WS TCP timeout".to_string())?
            .map_err(|e| e.to_string())?,
    };
    let _ = tcp.set_nodelay(true);

    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| "Invalid SNI host".to_string())?;
    let mut tls = tokio::time::timeout(Duration::from_secs(5), connector.connect(server_name, tcp))
        .await
        .map_err(|_| "WS TLS timeout".to_string())?
        .map_err(|e| e.to_string())?;

    let mut key_raw = [0u8; 16];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut key_raw);
    let ws_key = base64::engine::general_purpose::STANDARD.encode(key_raw);

    let req = format!(
        "GET /apiws HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Protocol: binary\r\n\
         Origin: https://web.telegram.org\r\n\
         User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n\
         \r\n"
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    tls.flush().await.map_err(|e| e.to_string())?;

    let mut resp = Vec::with_capacity(512);
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut one = [0u8; 1];
        loop {
            tls.read_exact(&mut one).await.map_err(|e| e.to_string())?;
            resp.push(one[0]);
            if resp.len() >= 4 && &resp[resp.len() - 4..] == b"\r\n\r\n" {
                break;
            }
            if resp.len() > 8192 {
                return Err("WS HTTP header too large".to_string());
            }
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "WS HTTP upgrade timeout".to_string())??;

    let first_line = std::str::from_utf8(&resp)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("");
    if !first_line.contains(" 101 ") {
        return Err(format!("WS upgrade rejected: {first_line}"));
    }

    Ok(tls)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WsFrameKind {
    Data,
    Ping,
    Pong,
    Close,
}

async fn write_ws_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
) -> Result<(), String> {
    let mut frame_buf = Vec::with_capacity(payload.len() + 14);
    write_ws_frame_buf(writer, opcode, payload, &mut frame_buf).await
}

#[inline]
fn apply_ws_mask(data: &mut [u8], mask: [u8; 4]) {
    let mask8 = u64::from_ne_bytes([
        mask[0], mask[1], mask[2], mask[3], mask[0], mask[1], mask[2], mask[3],
    ]);
    let mut chunks = data.chunks_exact_mut(8);
    for chunk in &mut chunks {
        let v = u64::from_ne_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        chunk.copy_from_slice(&(v ^ mask8).to_ne_bytes());
    }
    for (i, b) in chunks.into_remainder().iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
}

/// Encodes and writes an RFC 6455 masked client frame into a single reusable buffer
/// (one `write_all` / one TLS record, zero per-frame heap allocation).
async fn write_ws_frame_buf<W: AsyncWrite + Unpin>(
    writer: &mut W,
    opcode: u8,
    payload: &[u8],
    frame_buf: &mut Vec<u8>,
) -> Result<(), String> {
    let mut mask = [0u8; 4];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut mask);

    let len = payload.len();
    frame_buf.clear();
    frame_buf.reserve(len + 14);
    frame_buf.push(0x80 | (opcode & 0x0F)); // FIN=1
    if len < 126 {
        frame_buf.push(0x80 | (len as u8));
    } else if len <= 65535 {
        frame_buf.push(0x80 | 126);
        frame_buf.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame_buf.push(0x80 | 127);
        frame_buf.extend_from_slice(&(len as u64).to_be_bytes());
    }
    frame_buf.extend_from_slice(&mask);

    if !payload.is_empty() {
        let start = frame_buf.len();
        frame_buf.extend_from_slice(payload);
        apply_ws_mask(&mut frame_buf[start..], mask);
    }

    writer
        .write_all(frame_buf)
        .await
        .map_err(|e| e.to_string())
}

async fn read_ws_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> Result<WsFrameKind, String> {
    let mut hdr = [0u8; 2];
    reader
        .read_exact(&mut hdr)
        .await
        .map_err(|e| e.to_string())?;

    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len7 = (hdr[1] & 0x7F) as u64;

    let payload_len: usize = match len7 {
        0..=125 => len7 as usize,
        126 => {
            let mut ext = [0u8; 2];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| e.to_string())?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            reader
                .read_exact(&mut ext)
                .await
                .map_err(|e| e.to_string())?;
            let l = u64::from_be_bytes(ext);
            if l > 16 * 1024 * 1024 {
                return Err("WS frame exceeds 16 MiB".to_string());
            }
            l as usize
        }
        _ => return Err("Invalid WS length".to_string()),
    };

    let mut mask = [0u8; 4];
    if masked {
        reader
            .read_exact(&mut mask)
            .await
            .map_err(|e| e.to_string())?;
    }

    out.resize(payload_len, 0);
    if payload_len > 0 {
        reader.read_exact(out).await.map_err(|e| e.to_string())?;
        if masked {
            apply_ws_mask(out, mask);
        }
    }

    Ok(match opcode {
        0x00..=0x02 => WsFrameKind::Data,
        0x08 => WsFrameKind::Close,
        0x09 => WsFrameKind::Ping,
        0x0A => WsFrameKind::Pong,
        _ => WsFrameKind::Data,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MtprotoInitDc {
    Standard { dc: u8, is_media: bool },
    NonStandard(u16),
}

fn extract_mtproto_raw_dc(init: &[u8; 64]) -> Option<MtprotoInitDc> {
    let mut key = [0u8; 32];
    key.copy_from_slice(&init[8..40]);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&init[40..56]);

    let mut dec = *init;
    aes256_ctr_xor(&key, &iv, &mut dec);

    let proto = u32::from_le_bytes([dec[56], dec[57], dec[58], dec[59]]);
    if !matches!(proto, 0xEFEF_EFEF | 0xEEEE_EEEE | 0xDDDD_DDDD) {
        return None;
    }

    let raw_dc = i16::from_le_bytes([dec[60], dec[61]]);
    let dc_abs = raw_dc.unsigned_abs();
    if (1..=5).contains(&dc_abs) {
        Some(MtprotoInitDc::Standard {
            dc: dc_abs as u8,
            is_media: raw_dc < 0,
        })
    } else if dc_abs == 203 {
        // Explicit Telegram CDN DC203 (not served by kws1..5.web.telegram.org).
        // Do NOT treat arbitrary random u16 values as NonStandard: over SOCKS5,
        // Telegram Desktop leaves bytes [60..62] random on many normal DC1..5 sockets.
        Some(MtprotoInitDc::NonStandard(dc_abs))
    } else {
        None
    }
}

#[cfg(test)]
pub fn extract_mtproto_dc(init: &[u8; 64]) -> Option<(u8, bool)> {
    match extract_mtproto_raw_dc(init) {
        Some(MtprotoInitDc::Standard { dc, is_media }) => Some((dc, is_media)),
        _ => None,
    }
}

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

fn aes256_expand_key(key: &[u8; 32]) -> [u8; 240] {
    const RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];
    let mut rk = [0u8; 240];
    rk[..32].copy_from_slice(key);
    let mut rcon_idx = 0usize;
    let mut i = 32usize;
    while i < 240 {
        let mut t = [rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1]];
        if i.is_multiple_of(32) {
            t = [
                SBOX[t[1] as usize] ^ RCON[rcon_idx],
                SBOX[t[2] as usize],
                SBOX[t[3] as usize],
                SBOX[t[0] as usize],
            ];
            rcon_idx += 1;
        } else if i % 32 == 16 {
            t = [
                SBOX[t[0] as usize],
                SBOX[t[1] as usize],
                SBOX[t[2] as usize],
                SBOX[t[3] as usize],
            ];
        }
        for k in 0..4 {
            rk[i + k] = rk[i - 32 + k] ^ t[k];
        }
        i += 4;
    }
    rk
}

fn aes256_encrypt_block(rk: &[u8; 240], block: &[u8; 16]) -> [u8; 16] {
    let mut s = *block;
    for i in 0..16 {
        s[i] ^= rk[i];
    }
    for round in 1..=14 {
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        let t = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = t;

        s.swap(2, 10);
        s.swap(6, 14);

        let t = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = t;

        if round < 14 {
            for c in 0..4 {
                let idx = c * 4;
                let (a0, a1, a2, a3) = (s[idx], s[idx + 1], s[idx + 2], s[idx + 3]);
                let xor_all = a0 ^ a1 ^ a2 ^ a3;
                s[idx] = a0 ^ xor_all ^ xtime(a0 ^ a1);
                s[idx + 1] = a1 ^ xor_all ^ xtime(a1 ^ a2);
                s[idx + 2] = a2 ^ xor_all ^ xtime(a2 ^ a3);
                s[idx + 3] = a3 ^ xor_all ^ xtime(a3 ^ a0);
            }
        }
        let rk_off = round * 16;
        for i in 0..16 {
            s[i] ^= rk[rk_off + i];
        }
    }
    s
}

fn aes256_ctr_xor(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) {
    let rk = aes256_expand_key(key);
    let mut ctr = *iv;
    for chunk in data.chunks_mut(16) {
        let ks = aes256_encrypt_block(&rk, &ctr);
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
        for byte in ctr.iter_mut().rev() {
            let (next, overflow) = byte.overflowing_add(1);
            *byte = next;
            if !overflow {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_matches_nist_fips197_appendix_c3() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let rk = aes256_expand_key(&key);
        assert_eq!(aes256_encrypt_block(&rk, &pt), expected);
    }

    #[test]
    fn extracts_dc_id_from_mtproto_obfuscated2_init() {
        for (raw_dc, expect_dc, expect_media) in [(2i16, 2u8, false), (-4i16, 4u8, true)] {
            let mut plain = [0x42u8; 64];
            for (i, b) in plain[8..56].iter_mut().enumerate() {
                *b = (i as u8).wrapping_mul(7).wrapping_add(13);
            }
            plain[56..60].copy_from_slice(&0xEFEF_EFEFu32.to_le_bytes());
            plain[60..62].copy_from_slice(&raw_dc.to_le_bytes());

            let mut key = [0u8; 32];
            key.copy_from_slice(&plain[8..40]);
            let mut iv = [0u8; 16];
            iv.copy_from_slice(&plain[40..56]);

            let mut encrypted = plain;
            aes256_ctr_xor(&key, &iv, &mut encrypted);
            encrypted[..56].copy_from_slice(&plain[..56]);

            assert_eq!(
                extract_mtproto_dc(&encrypted),
                Some((expect_dc, expect_media))
            );
        }
    }

    #[test]
    fn classifies_telegram_dc_ips_accurately() {
        assert_eq!(classify_telegram_ipv4(Ipv4Addr::new(149, 154, 175, 53)), Some(1));
        assert_eq!(classify_telegram_ipv4(Ipv4Addr::new(149, 154, 167, 51)), Some(2));
        assert_eq!(classify_telegram_ipv4(Ipv4Addr::new(149, 154, 167, 91)), Some(4));
        assert_eq!(classify_telegram_ipv4(Ipv4Addr::new(91, 108, 56, 130)), Some(5));
        assert_eq!(classify_telegram_ipv4(Ipv4Addr::new(8, 8, 8, 8)), None);
    }

    #[tokio::test]
    async fn encodes_and_decodes_rfc6455_binary_frames() {
        for size in [12usize, 300, 70_000] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut wire = Vec::new();
            write_ws_frame(&mut wire, 0x02, &payload).await.expect("write");

            let mut cursor = std::io::Cursor::new(wire);
            let mut decoded = Vec::new();
            let kind = read_ws_frame(&mut cursor, &mut decoded)
                .await
                .expect("read");
            assert_eq!(kind, WsFrameKind::Data);
            assert_eq!(decoded, payload);
        }
    }

    #[test]
    fn classifies_telegram_ipv6_dcs_and_builds_international_routes() {
        assert_eq!(classify_telegram_ipv6(TG_DC1_IPV6), Some(1));
        assert_eq!(
            classify_telegram_ipv6(Ipv6Addr::new(0x2001, 0x067c, 0x04e8, 0xf002, 0, 0, 0, 0xa)),
            Some(2)
        );
        assert_eq!(classify_telegram_ipv6(TG_DC3_IPV6), Some(3));
        assert_eq!(
            classify_telegram_ipv6(Ipv6Addr::new(0x2001, 0x067c, 0x04e8, 0xf004, 0, 0, 0, 0xa)),
            Some(4)
        );
        assert_eq!(classify_telegram_ipv6(TG_DC5_IPV6), Some(5));
        assert_eq!(
            classify_telegram_ipv6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
            None
        );

        let dc5_media = build_ws_candidates(5, true);
        assert!(dc5_media.iter().any(|(h, _)| h == "kws5-1.web.telegram.org"));
        assert!(dc5_media.iter().any(|(_, ip)| *ip == Some(IpAddr::V6(TG_DC5_IPV6))));
        assert!(dc5_media.iter().any(|(h, _)| h == "flora.web.telegram.org"));
    }

    #[tokio::test]
    async fn auto_selects_free_port_when_preferred_port_is_busy() {
        let blocker = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .expect("bind ephemeral");
        let busy_port = blocker.local_addr().unwrap().port();

        let mgr = TgProxyManager::new();
        let snap = mgr.start(busy_port).await.expect("should auto-fallback to free port");
        assert!(snap.running);
        assert_ne!(snap.port, busy_port);
        assert_eq!(snap.preferred_port, busy_port);
        assert!(snap.auto_reassigned);
        mgr.stop();
        drop(blocker);
    }

    #[tokio::test]
    async fn rapid_port_restart_never_flips_running_flag_to_false() {
        let mgr = TgProxyManager::new();
        let s1 = mgr.start(0).await.expect("start 1");
        assert!(s1.running);
        let next_port = s1.port.saturating_add(1).max(1024);
        let s2 = mgr.start(next_port).await.expect("start 2");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            mgr.snapshot().running,
            "previous stopped listener must never clear running flag of new session"
        );
        assert_eq!(mgr.snapshot().port, s2.port);
        mgr.stop();
        assert!(!mgr.snapshot().running);
    }

    #[test]
    fn domain_https_and_tls_payloads_bypass_mtproto_websocket() {
        assert_eq!(
            classify_telegram_target(&SocksTarget::Domain("t.me".to_string(), 443)),
            None
        );
        assert_eq!(
            classify_telegram_target(&SocksTarget::Domain("telegram.org".to_string(), 443)),
            None
        );
        assert!(looks_like_tls_or_http(&[0x16, 0x03, 0x01, 0x00, 0x50]));
        assert!(looks_like_tls_or_http(b"GET / HTTP/1.1\r\n"));
        assert!(!looks_like_tls_or_http(&[0xAB, 0xCD, 0xEF, 0x01]));
    }

    #[test]
    fn recognizes_dc203_cdn_and_ws_blacklist_cooldown() {
        let mut plain = [0x33u8; 64];
        for (i, b) in plain[8..56].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(11).wrapping_add(5);
        }
        plain[56..60].copy_from_slice(&0xEFEF_EFEFu32.to_le_bytes());
        plain[60..62].copy_from_slice(&(-203i16).to_le_bytes());

        let mut key = [0u8; 32];
        key.copy_from_slice(&plain[8..40]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&plain[40..56]);
        let mut enc = plain;
        aes256_ctr_xor(&key, &iv, &mut enc);
        enc[..56].copy_from_slice(&plain[..56]);

        assert_eq!(
            extract_mtproto_raw_dc(&enc),
            Some(MtprotoInitDc::NonStandard(203))
        );

        // Random bytes in [60..62] (e.g. 0x4A91) must return None so SOCKS5 connections
        // still use ip_dc_hint over fast WebSocket instead of falling back to throttled TCP.
        plain[60..62].copy_from_slice(&0x4A91u16.to_le_bytes());
        let mut enc_rand = plain;
        aes256_ctr_xor(&key, &iv, &mut enc_rand);
        enc_rand[..56].copy_from_slice(&plain[..56]);
        assert_eq!(extract_mtproto_raw_dc(&enc_rand), None);

        let pool = WsStreamPool::default();
        assert!(!pool.is_blacklisted(2, true));
        pool.mark_blacklisted(2, true);
        assert!(pool.is_blacklisted(2, true));
        assert!(!pool.is_blacklisted(2, false));
        pool.clear();
        assert!(!pool.is_blacklisted(2, true));

        assert!(is_allowed_telegram_direct_target(&SocksTarget::Domain(
            "web.telegram.org".into(),
            443
        )));
        assert!(!is_allowed_telegram_direct_target(&SocksTarget::Domain(
            "example.com".into(),
            443
        )));
        assert!(!is_allowed_telegram_direct_target(&SocksTarget::Ip(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            8080
        )));
    }

    #[test]
    fn fast_ws_mask_matches_bytewise_xor_for_all_lengths() {
        let mask = [0xA3, 0x5C, 0x19, 0xE7];
        for len in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 63, 64, 65, 1029] {
            let orig: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(37) & 0xFF) as u8).collect();
            let mut fast = orig.clone();
            let mut expected = orig.clone();
            apply_ws_mask(&mut fast, mask);
            for (i, b) in expected.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
            assert_eq!(fast, expected, "mismatch at len={len}");
        }
    }
}
