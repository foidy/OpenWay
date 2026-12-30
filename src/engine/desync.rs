use crate::config::{FoolingMode, StrategyProfile, TcpDesyncMethod};
#[cfg(test)]
use crate::engine::hop_cache::observed_ttl_to_hops;
use crate::engine::packet::{
    build_tcp_segment_into, build_tcp_segment_with_urg_into, build_udp_packet_into,
    packet_has_tcp_timestamp, ParsedPacket, TcpSegmentOpts, TransportKind,
};
use crate::engine::proto::{
    build_fake_discord_voice_udp, build_fake_http_request, build_fake_quic_initial,
    build_fake_stun_request, build_fake_tls_client_hello, fill_cloned_tls_client_hello,
    fill_fake_tls_with_dupsid, HttpRequestInfo, TlsClientHelloInfo,
};

const DECOY_CACHE_LINE: usize = 64;
const DECOY_SLAB_BYTES: usize = 4096;

#[repr(C, align(64))]
#[derive(Debug, Clone)]
struct AlignedDecoySlab {
    bytes: [u8; DECOY_SLAB_BYTES],
}

#[derive(Debug, Clone, Copy)]
struct SlabSlice {
    offset: usize,
    len: usize,
}

#[derive(Debug, Clone)]
pub struct PrebuiltFakes {
    slab: std::sync::Arc<AlignedDecoySlab>,
    tls_client_hello: SlabSlice,
    http_request: SlabSlice,
    quic_initial: SlabSlice,
    discord_voice: SlabSlice,
    stun_request: SlabSlice,
}

impl PrebuiltFakes {
    pub fn from_strategy(strategy: &StrategyProfile) -> Self {
        let tls = build_fake_tls_client_hello(&strategy.fake_sni);
        let http = build_fake_http_request(&strategy.fake_sni);
        let quic = build_fake_quic_initial();
        let discord = build_fake_discord_voice_udp();
        let stun = build_fake_stun_request();

        let mut slab = Box::new(AlignedDecoySlab {
            bytes: [0u8; DECOY_SLAB_BYTES],
        });
        let mut cursor = 0usize;

        let mut pack = |src: &[u8]| -> SlabSlice {
            cursor = (cursor + (DECOY_CACHE_LINE - 1)) & !(DECOY_CACHE_LINE - 1);
            let avail = DECOY_SLAB_BYTES.saturating_sub(cursor);
            let len = src.len().min(avail);
            slab.bytes[cursor..cursor + len].copy_from_slice(&src[..len]);
            let slice = SlabSlice {
                offset: cursor,
                len,
            };
            cursor += len;
            slice
        };

        let tls_client_hello = pack(&tls);
        let http_request = pack(&http);
        let quic_initial = pack(&quic);
        let discord_voice = pack(&discord);
        let stun_request = pack(&stun);

        Self {
            slab: std::sync::Arc::from(slab),
            tls_client_hello,
            http_request,
            quic_initial,
            discord_voice,
            stun_request,
        }
    }

    #[inline]
    pub fn tls_client_hello(&self) -> &[u8] {
        &self.slab.bytes[self.tls_client_hello.offset..self.tls_client_hello.offset + self.tls_client_hello.len]
    }

    #[inline]
    pub fn http_request(&self) -> &[u8] {
        &self.slab.bytes[self.http_request.offset..self.http_request.offset + self.http_request.len]
    }

    #[inline]
    pub fn quic_initial(&self) -> &[u8] {
        &self.slab.bytes[self.quic_initial.offset..self.quic_initial.offset + self.quic_initial.len]
    }

    #[inline]
    pub fn discord_voice(&self) -> &[u8] {
        &self.slab.bytes[self.discord_voice.offset..self.discord_voice.offset + self.discord_voice.len]
    }

    #[inline]
    pub fn stun_request(&self) -> &[u8] {
        &self.slab.bytes[self.stun_request.offset..self.stun_request.offset + self.stun_request.len]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpDesyncKind {
    Quic,
    DiscordVoice,
    Game,
    Roblox,
}

#[derive(Debug, Clone, Copy)]
pub struct ArenaEntry {
    pub offset: usize,
    pub len: usize,
    pub keep_bad_checksum: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecShift {
    pub insert_seq: u32,
    pub ch_end_orig: u32,
    pub delta: u32,
}

impl TlsRecShift {
    #[inline]
    pub fn seq_ge(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) >= 0
    }

    #[inline]
    pub fn seq_gt(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) > 0
    }

    #[inline]
    pub fn translate_outbound_seq(&self, host_seq: u32) -> Option<u32> {
        if Self::seq_ge(host_seq, self.ch_end_orig) {
            Some(host_seq.wrapping_add(self.delta))
        } else {
            None
        }
    }

    #[inline]
    pub fn translate_inbound_ack(&self, wire_ack: u32) -> u32 {
        let shifted_point = self.insert_seq.wrapping_add(self.delta);
        if Self::seq_ge(wire_ack, shifted_point) {
            wire_ack.wrapping_sub(self.delta)
        } else if Self::seq_gt(wire_ack, self.insert_seq) {
            self.insert_seq
        } else {
            wire_ack
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct DesyncOutcome {
    #[cfg(test)]
    pub packet_count: usize,
    pub tlsrec_shift: Option<TlsRecShift>,
}

pub struct DesyncArena {
    pub wire_buf: Vec<u8>,
    pub entries: Vec<ArenaEntry>,
    scratch_cuts: Vec<usize>,
    scratch_slices: Vec<(usize, usize)>,
    scratch_ovl: Vec<u8>,
    scratch_payload: Vec<u8>,
    scratch_fake: Vec<u8>,
}

impl Default for DesyncArena {
    fn default() -> Self {
        Self::new()
    }
}

impl DesyncArena {
    pub fn new() -> Self {
        Self {
            wire_buf: Vec::with_capacity(24 * 1024),
            entries: Vec::with_capacity(32),
            scratch_cuts: Vec::with_capacity(8),
            scratch_slices: Vec::with_capacity(12),
            scratch_ovl: Vec::with_capacity(2048),
            scratch_payload: Vec::with_capacity(2048),
            scratch_fake: Vec::with_capacity(1024),
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.wire_buf.clear();
        self.entries.clear();
        self.scratch_cuts.clear();
        self.scratch_slices.clear();
        self.scratch_ovl.clear();
        self.scratch_payload.clear();
        self.scratch_fake.clear();
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[cfg(test)]
    #[inline]
    pub fn packet_slice(&self, entry: ArenaEntry) -> &[u8] {
        &self.wire_buf[entry.offset..entry.offset + entry.len]
    }
}

#[cfg(test)]
pub fn estimate_auto_ttl(observed_server_ttl: u8, delta: u8) -> Option<u8> {
    let hops = observed_ttl_to_hops(observed_server_ttl)?;
    estimate_auto_ttl_from_hops(hops, delta)
}

/// Computes a safe fake TTL strictly less than `hops` so fakes expire before
/// reaching nearby servers such as local ISP caches.
#[inline]
pub fn estimate_auto_ttl_from_hops(hops: u8, delta: u8) -> Option<u8> {
    if hops <= 1 {
        return None;
    }
    let fake = hops.saturating_sub(delta).min(16);
    if fake == 0 || fake >= hops {
        return None;
    }
    Some(fake)
}

fn resolve_position(
    token: &str,
    payload_len: usize,
    tls: Option<&TlsClientHelloInfo>,
    http: Option<&HttpRequestInfo>,
) -> Option<usize> {
    if payload_len < 2 {
        return None;
    }
    let clean = token.trim();
    if clean.is_empty() {
        return None;
    }

    let (base_tok, signed_delta): (&str, isize) = if let Some(idx) = clean.find(['+', '-']) {
        if idx == 0 {
            return None;
        }
        let base = &clean[..idx];
        let delta = clean[idx..].parse::<isize>().ok()?;
        (base, delta)
    } else {
        (clean, 0)
    };

    let base_pos: usize = if base_tok.eq_ignore_ascii_case("midsld") {
        if let Some(t) = tls {
            t.midsld_offset
        } else if let Some(h) = http {
            h.midsld_offset
        } else {
            payload_len / 2
        }
    } else if base_tok.eq_ignore_ascii_case("sld") {
        if let Some(t) = tls {
            t.sld_offset
        } else if let Some(h) = http {
            h.sld_offset
        } else {
            payload_len / 2
        }
    } else if base_tok.eq_ignore_ascii_case("sniext") {
        tls.map(|t| t.sni_ext_offset).unwrap_or(2)
    } else if base_tok.eq_ignore_ascii_case("host") {
        if let Some(t) = tls {
            t.sni_offset
        } else if let Some(h) = http {
            h.host_value_offset
        } else {
            2
        }
    } else if base_tok.eq_ignore_ascii_case("endhost") {
        if let Some(t) = tls {
            t.endhost_offset
        } else if let Some(h) = http {
            h.endhost_offset
        } else {
            payload_len.saturating_sub(1)
        }
    } else {
        base_tok.parse::<usize>().ok()?
    };

    let pos = if signed_delta >= 0 {
        base_pos.checked_add(signed_delta as usize)?
    } else {
        base_pos.checked_sub(signed_delta.unsigned_abs())?
    };

    if pos >= 1 && pos < payload_len {
        Some(pos)
    } else {
        None
    }
}

/// Computes maximum safe TCP segment payload respecting IPv6 1280-MTU (RFC 8200),
/// mobile/PPPoE/tunnel MSS observed in SYN-ACK, and actual TCP option overhead.
#[inline]
fn max_tcp_segment_payload(
    ip_version: u8,
    observed_mss: Option<u16>,
    tcp_header_len: usize,
) -> usize {
    // IPv6 minimum path MTU is 1280 (40B IPv6 + up to 40B TCP options = 1200B safe payload).
    // IPv4 safe default is 1380B (fits 1460 MTU even with 60B TCP options).
    let default_cap = if ip_version == 6 { 1200 } else { 1380 };
    if let Some(mss) = observed_mss {
        let tcp_opts_extra = tcp_header_len.saturating_sub(20);
        let mss_cap = (mss as usize).saturating_sub(tcp_opts_extra);
        default_cap.min(mss_cap).max(512)
    } else {
        default_cap
    }
}

#[derive(Debug, Clone, Copy)]
struct ResolvedFakeFooling {
    seq_delta: i32,
    ack_delta: i32,
    ttl_override: Option<u8>,
    clear_ack: bool,
    add_md5sig: bool,
    bad_ts: bool,
    tcp_ts_up: bool,
    bad_checksum: bool,
    ip_id_zero: bool,
}

fn resolve_fake_fooling(
    orig_packet: &[u8],
    parsed: &ParsedPacket,
    strategy: &StrategyProfile,
    observed_hops: Option<u8>,
) -> ResolvedFakeFooling {
    let use_badsum = strategy.fooling.contains(&FoolingMode::BadSum);
    let use_badseq = strategy.fooling.contains(&FoolingMode::BadSeq);
    let use_badack = strategy.fooling.contains(&FoolingMode::BadAck);
    let use_badts_req = strategy.fooling.contains(&FoolingMode::BadTs);
    let use_md5sig = strategy.fooling.contains(&FoolingMode::Md5Sig);
    let use_datanoack = strategy.fooling.contains(&FoolingMode::DataNoAck);
    let use_autottl = strategy.fooling.contains(&FoolingMode::AutoTtl);
    let use_lowttl = strategy.fooling.contains(&FoolingMode::LowTtl);

    let pkt_has_ts = packet_has_tcp_timestamp(orig_packet, parsed);
    let mut has_ts = use_badts_req && pkt_has_ts;
    let badts_fallback = use_badts_req && !has_ts;
    let mut effective_badseq = use_badseq || badts_fallback;
    let mut effective_badack = use_badack || badts_fallback;

    let mut autottl_unsafe_for_close_host = false;
    let fake_ttl = if use_autottl {
        if let Some(tspu_ttl) = strategy.tspu_hop_ttl {
            let floor = tspu_ttl.clamp(1, 16);
            match observed_hops {
                Some(hops) if hops > floor => {
                    let upper = hops.saturating_sub(1).max(floor);
                    Some(
                        hops.saturating_sub(strategy.auto_ttl_delta)
                            .clamp(floor, upper),
                    )
                }
                Some(_) => {
                    autottl_unsafe_for_close_host = true;
                    None
                }
                None => Some(floor),
            }
        } else {
            match observed_hops {
                Some(hops) => {
                    if let Some(safe_ttl) =
                        estimate_auto_ttl_from_hops(hops, strategy.auto_ttl_delta)
                    {
                        Some(safe_ttl)
                    } else {
                        autottl_unsafe_for_close_host = true;
                        None
                    }
                }
                None => {
                    autottl_unsafe_for_close_host = true;
                    None
                }
            }
        }
    } else if use_lowttl {
        Some(strategy.fake_ttl.clamp(1, 16))
    } else if !use_badsum
        && !effective_badseq
        && !effective_badack
        && !use_md5sig
        && !use_datanoack
        && !has_ts
    {
        Some(strategy.fake_ttl.clamp(3, 12))
    } else {
        None
    };

    if autottl_unsafe_for_close_host
        && !use_badsum
        && !effective_badseq
        && !effective_badack
        && !use_md5sig
        && !use_datanoack
        && !has_ts
    {
        if pkt_has_ts {
            has_ts = true;
        } else {
            effective_badseq = true;
            effective_badack = true;
        }
    }

    let seq_delta = if effective_badseq {
        if strategy.bad_seq_delta != 0 {
            strategy.bad_seq_delta
        } else {
            -10_000
        }
    } else {
        0
    };

    ResolvedFakeFooling {
        seq_delta,
        ack_delta: if effective_badack { -66_000 } else { 0 },
        ttl_override: fake_ttl,
        clear_ack: use_datanoack,
        add_md5sig: use_md5sig,
        bad_ts: has_ts,
        tcp_ts_up: effective_badack && pkt_has_ts,
        bad_checksum: use_badsum,
        ip_id_zero: strategy.ip_id_zero,
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_tcp_fakes(
    orig_packet: &[u8],
    orig_payload: &[u8],
    parsed: &ParsedPacket,
    strategy: &StrategyProfile,
    fakes: &PrebuiltFakes,
    is_tls: bool,
    observed_hops: Option<u8>,
    max_seg: usize,
    id_counter: &mut u16,
    arena: &mut DesyncArena,
) {
    let fool = resolve_fake_fooling(orig_packet, parsed, strategy, observed_hops);

    if strategy.send_precursor_stun && is_tls {
        let stun_payload = fakes.stun_request();
        let stun_reps = strategy.fake_repeats.clamp(1, 2);
        for _ in 0..stun_reps {
            let off = arena.wire_buf.len();
            if let Some(len) = build_tcp_segment_into(
                orig_packet,
                parsed,
                stun_payload,
                TcpSegmentOpts {
                    seq_delta: fool.seq_delta,
                    ack_delta: fool.ack_delta,
                    ip_id_delta: *id_counter,
                    ip_id_zero: fool.ip_id_zero,
                    ttl_override: fool.ttl_override,
                    clear_psh: false,
                    clear_ack: fool.clear_ack,
                    add_md5sig: fool.add_md5sig,
                    bad_ts: fool.bad_ts,
                    tcp_ts_up: fool.tcp_ts_up,
                    bad_checksum: fool.bad_checksum,
                },
                &mut arena.wire_buf,
            ) {
                *id_counter = id_counter.wrapping_add(1);
                arena.entries.push(ArenaEntry {
                    offset: off,
                    len,
                    keep_bad_checksum: fool.bad_checksum,
                });
            }
        }
    }

    if strategy.send_precursor_zero && is_tls {
        const ZERO4: [u8; 4] = [0, 0, 0, 0];
        let zero_reps = strategy.fake_repeats.clamp(3, 8);
        for _ in 0..zero_reps {
            let off = arena.wire_buf.len();
            if let Some(len) = build_tcp_segment_into(
                orig_packet,
                parsed,
                &ZERO4,
                TcpSegmentOpts {
                    seq_delta: fool.seq_delta,
                    ack_delta: fool.ack_delta,
                    ip_id_delta: *id_counter,
                    ip_id_zero: fool.ip_id_zero,
                    ttl_override: fool.ttl_override,
                    clear_psh: false,
                    clear_ack: fool.clear_ack,
                    add_md5sig: fool.add_md5sig,
                    bad_ts: fool.bad_ts,
                    tcp_ts_up: fool.tcp_ts_up,
                    bad_checksum: fool.bad_checksum,
                },
                &mut arena.wire_buf,
            ) {
                *id_counter = id_counter.wrapping_add(1);
                arena.entries.push(ArenaEntry {
                    offset: off,
                    len,
                    keep_bad_checksum: fool.bad_checksum,
                });
            }
        }
    }

    let salt = match parsed.transport {
        TransportKind::Tcp { seq, ack, .. } => seq ^ ack.rotate_left(3),
        _ => 0x51A7_C0DE,
    };
    let use_cloned_ch = is_tls
        && strategy.clone_client_hello
        && fill_cloned_tls_client_hello(
            orig_payload,
            &strategy.fake_sni,
            salt,
            strategy.dupsid,
            &mut arena.scratch_fake,
        )
        && arena.scratch_fake.len() <= max_seg;
    let use_dupsid = !use_cloned_ch && is_tls && strategy.dupsid;
    if use_dupsid {
        fill_fake_tls_with_dupsid(
            fakes.tls_client_hello(),
            orig_payload,
            salt,
            &mut arena.scratch_fake,
        );
    }

    let repeats = strategy.fake_repeats.min(10);
    for _ in 0..repeats {
        let fake_payload: &[u8] = if use_cloned_ch || use_dupsid {
            &arena.scratch_fake
        } else if is_tls {
            fakes.tls_client_hello()
        } else {
            fakes.http_request()
        };
        let off = arena.wire_buf.len();
        if let Some(len) = build_tcp_segment_into(
            orig_packet,
            parsed,
            fake_payload,
            TcpSegmentOpts {
                seq_delta: fool.seq_delta,
                ack_delta: fool.ack_delta,
                ip_id_delta: *id_counter,
                ip_id_zero: fool.ip_id_zero,
                ttl_override: fool.ttl_override,
                clear_psh: false,
                clear_ack: fool.clear_ack,
                add_md5sig: fool.add_md5sig,
                bad_ts: fool.bad_ts,
                tcp_ts_up: fool.tcp_ts_up,
                bad_checksum: fool.bad_checksum,
            },
            &mut arena.wire_buf,
        ) {
            *id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len,
                keep_bad_checksum: fool.bad_checksum,
            });
        }
    }
}

fn fill_fake_host_bytes(fake_sni: &str, target_len: usize, out: &mut Vec<u8>) {
    out.clear();
    let src = if fake_sni.trim().is_empty() {
        b"www.google.com".as_slice()
    } else {
        fake_sni.trim().as_bytes()
    };
    if target_len <= src.len() {
        out.extend_from_slice(&src[..target_len]);
    } else {
        let pad = target_len - src.len();
        if pad >= 2 {
            out.resize(pad - 1, b'a');
            out.push(b'.');
            out.extend_from_slice(src);
        } else {
            out.push(b'a');
            out.extend_from_slice(src);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn apply_tcp_desync_into(
    orig_packet: &[u8],
    parsed: &ParsedPacket,
    strategy: &StrategyProfile,
    fakes: &PrebuiltFakes,
    tls_info: Option<&TlsClientHelloInfo>,
    http_info: Option<&HttpRequestInfo>,
    observed_hops: Option<u8>,
    observed_mss: Option<u16>,
    allow_fakes: bool,
    allow_tlsrec: bool,
    arena: &mut DesyncArena,
) -> Option<DesyncOutcome> {
    apply_tcp_desync_inner(
        orig_packet,
        None,
        parsed,
        strategy,
        fakes,
        tls_info,
        http_info,
        observed_hops,
        observed_mss,
        tls_info.is_some(),
        allow_fakes,
        allow_tlsrec,
        arena,
    )
}

/// Applies the full TCP desync pipeline to a reassembled multi-segment payload
/// (e.g. a 2-3 segment Post-Quantum ML-KEM TLS ClientHello), using `base_packet` /
/// `base_parsed` (the first segment's IP/TCP headers and initial SEQ) as the template.
#[allow(clippy::too_many_arguments)]
pub fn apply_tcp_desync_reassembled_into(
    base_packet: &[u8],
    base_parsed: &ParsedPacket,
    reassembled_payload: &[u8],
    strategy: &StrategyProfile,
    fakes: &PrebuiltFakes,
    tls_info: Option<&TlsClientHelloInfo>,
    observed_hops: Option<u8>,
    observed_mss: Option<u16>,
    allow_fakes: bool,
    allow_tlsrec: bool,
    arena: &mut DesyncArena,
) -> Option<DesyncOutcome> {
    apply_tcp_desync_inner(
        base_packet,
        Some(reassembled_payload),
        base_parsed,
        strategy,
        fakes,
        tls_info,
        None,
        observed_hops,
        observed_mss,
        true,
        allow_fakes,
        allow_tlsrec,
        arena,
    )
}

#[allow(clippy::too_many_arguments)]
fn apply_tcp_desync_inner(
    orig_packet: &[u8],
    override_payload: Option<&[u8]>,
    parsed: &ParsedPacket,
    strategy: &StrategyProfile,
    fakes: &PrebuiltFakes,
    tls_info: Option<&TlsClientHelloInfo>,
    http_info: Option<&HttpRequestInfo>,
    observed_hops: Option<u8>,
    observed_mss: Option<u16>,
    is_tls: bool,
    allow_fakes: bool,
    allow_tlsrec: bool,
    arena: &mut DesyncArena,
) -> Option<DesyncOutcome> {
    arena.reset();

    let orig_payload = match override_payload {
        Some(p) => p,
        None => orig_packet.get(parsed.payload_offset..parsed.payload_offset + parsed.payload_len)?,
    };
    if orig_payload.len() < 4 {
        return None;
    }

    let tcp_hdr_len = match parsed.transport {
        TransportKind::Tcp { header_len, .. } => header_len,
        _ => 20,
    };
    let max_seg = max_tcp_segment_payload(parsed.ip_version, observed_mss, tcp_hdr_len);
    let mut id_counter: u16 = 1;

    if allow_tlsrec
        && matches!(
            strategy.tcp_method,
            TcpDesyncMethod::TlsRecSplit | TcpDesyncMethod::FakeTlsRecSplit
        )
        && is_tls
        && orig_payload.len() >= 43
        && orig_payload[0] == 0x16
        && orig_payload[1] == 0x03
    {
        let rec_len = u16::from_be_bytes([orig_payload[3], orig_payload[4]]) as usize;
        if 5 + rec_len == orig_payload.len() && rec_len >= 12 {
            let TransportKind::Tcp { seq: orig_seq, .. } = parsed.transport else {
                return None;
            };

            let target_cut = strategy
                .split_positions
                .iter()
                .filter_map(|tok| resolve_position(tok, orig_payload.len(), tls_info, None))
                .find(|&p| p >= 6 && p < orig_payload.len())
                .or_else(|| tls_info.map(|t| t.midsld_offset).filter(|&p| p >= 6 && p < orig_payload.len()))
                .unwrap_or((orig_payload.len() / 2).clamp(6, orig_payload.len() - 1));

            let body_split = target_cut - 5;
            let body_rest = rec_len - body_split;

            if allow_fakes
                && strategy.tcp_method == TcpDesyncMethod::FakeTlsRecSplit
                && strategy.fake_repeats > 0
            {
                emit_tcp_fakes(
                    orig_packet,
                    orig_payload,
                    parsed,
                    strategy,
                    fakes,
                    true,
                    observed_hops,
                    max_seg,
                    &mut id_counter,
                    arena,
                );
            }

            arena.scratch_payload.clear();
            arena.scratch_payload.reserve(orig_payload.len() + 5);
            arena.scratch_payload.push(0x16);
            arena.scratch_payload.push(orig_payload[1]);
            arena.scratch_payload.push(orig_payload[2]);
            arena
                .scratch_payload
                .extend_from_slice(&(body_split as u16).to_be_bytes());
            arena
                .scratch_payload
                .extend_from_slice(&orig_payload[5..5 + body_split]);

            let rec1_len = arena.scratch_payload.len(); // == target_cut

            arena.scratch_payload.push(0x16);
            arena.scratch_payload.push(orig_payload[1]);
            arena.scratch_payload.push(orig_payload[2]);
            arena
                .scratch_payload
                .extend_from_slice(&(body_rest as u16).to_be_bytes());
            arena
                .scratch_payload
                .extend_from_slice(&orig_payload[5 + body_split..5 + rec_len]);

            let total_wire_len = arena.scratch_payload.len(); // == orig_payload.len() + 5

            arena.scratch_slices.clear();
            let mut cursor = 0usize;
            while cursor < rec1_len {
                let end = (cursor + max_seg).min(rec1_len);
                arena.scratch_slices.push((cursor, end));
                cursor = end;
            }
            cursor = rec1_len;
            while cursor < total_wire_len {
                let end = (cursor + max_seg).min(total_wire_len);
                arena.scratch_slices.push((cursor, end));
                cursor = end;
            }

            let total_slices = arena.scratch_slices.len();
            for idx in 0..total_slices {
                let (s, e) = arena.scratch_slices[idx];
                let is_last = idx + 1 == total_slices;
                let off = arena.wire_buf.len();
                let seg_len = build_tcp_segment_into(
                    orig_packet,
                    parsed,
                    &arena.scratch_payload[s..e],
                    TcpSegmentOpts {
                        seq_delta: s as i32,
                        ack_delta: 0,
                        ip_id_delta: id_counter,
                        ip_id_zero: strategy.ip_id_zero,
                        ttl_override: None,
                        clear_psh: !is_last,
                        clear_ack: false,
                        add_md5sig: false,
                        bad_ts: false,
                        tcp_ts_up: false,
                        bad_checksum: false,
                    },
                    &mut arena.wire_buf,
                )?;
                id_counter = id_counter.wrapping_add(1);
                arena.entries.push(ArenaEntry {
                    offset: off,
                    len: seg_len,
                    keep_bad_checksum: false,
                });
            }

            return Some(DesyncOutcome {
                #[cfg(test)]
                packet_count: arena.entries.len(),
                tlsrec_shift: Some(TlsRecShift {
                    insert_seq: orig_seq.wrapping_add(target_cut as u32),
                    ch_end_orig: orig_seq.wrapping_add(orig_payload.len() as u32),
                    delta: 5,
                }),
            });
        }
    }

    if allow_tlsrec && strategy.tcp_method == TcpDesyncMethod::OobSplit && orig_payload.len() >= 12 {
        let TransportKind::Tcp { seq: orig_seq, .. } = parsed.transport else {
            return None;
        };
        let oob_cut = strategy
            .split_positions
            .iter()
            .filter_map(|tok| resolve_position(tok, orig_payload.len(), tls_info, http_info))
            .find(|&p| p >= 1 && p < orig_payload.len())
            .or_else(|| {
                tls_info
                    .map(|t| t.midsld_offset)
                    .filter(|&p| p >= 1 && p < orig_payload.len())
            })
            .unwrap_or((orig_payload.len() / 2).max(1));

        arena.scratch_payload.clear();
        arena.scratch_payload.reserve(orig_payload.len() + 1);
        arena.scratch_payload.extend_from_slice(&orig_payload[..oob_cut]);
        arena.scratch_payload.push(0x00);
        arena.scratch_payload.extend_from_slice(&orig_payload[oob_cut..]);

        let part1_end = oob_cut + 1;
        let total_wire_len = arena.scratch_payload.len();
        arena.scratch_slices.clear();
        let mut cursor = 0usize;
        while cursor < part1_end {
            let end = (cursor + max_seg).min(part1_end);
            arena.scratch_slices.push((cursor, end));
            cursor = end;
        }
        cursor = part1_end;
        while cursor < total_wire_len {
            let end = (cursor + max_seg).min(total_wire_len);
            arena.scratch_slices.push((cursor, end));
            cursor = end;
        }

        let total_slices = arena.scratch_slices.len();
        for idx in 0..total_slices {
            let (s, e) = arena.scratch_slices[idx];
            let is_last = idx + 1 == total_slices;
            let urg_ptr = if s <= oob_cut && oob_cut < e {
                Some((oob_cut - s + 1) as u16)
            } else {
                None
            };
            let off = arena.wire_buf.len();
            let seg_len = build_tcp_segment_with_urg_into(
                orig_packet,
                parsed,
                &arena.scratch_payload[s..e],
                TcpSegmentOpts {
                    seq_delta: s as i32,
                    ack_delta: 0,
                    ip_id_delta: id_counter,
                    ip_id_zero: strategy.ip_id_zero,
                    ttl_override: None,
                    clear_psh: !is_last,
                    clear_ack: false,
                    add_md5sig: false,
                    bad_ts: false,
                    tcp_ts_up: false,
                    bad_checksum: false,
                },
                urg_ptr,
                &mut arena.wire_buf,
            )?;
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len: seg_len,
                keep_bad_checksum: false,
            });
        }

        return Some(DesyncOutcome {
            #[cfg(test)]
            packet_count: arena.entries.len(),
            tlsrec_shift: Some(TlsRecShift {
                insert_seq: orig_seq.wrapping_add(oob_cut as u32),
                ch_end_orig: orig_seq.wrapping_add(orig_payload.len() as u32),
                delta: 1,
            }),
        });
    }

    let use_mixed_http = if let Some(http) = http_info {
        if strategy.http_host_mix && http.host_header_offset + 5 <= orig_payload.len() {
            arena.scratch_payload.clear();
            arena.scratch_payload.extend_from_slice(orig_payload);
            arena.scratch_payload[http.host_header_offset..http.host_header_offset + 5]
                .copy_from_slice(b"HoSt:");
            true
        } else {
            false
        }
    } else {
        false
    };

    let payload_len = orig_payload.len();

    if strategy.tcp_method == TcpDesyncMethod::FakeOnly {
        if allow_fakes && strategy.fake_repeats > 0 {
            emit_tcp_fakes(
                orig_packet,
                orig_payload,
                parsed,
                strategy,
                fakes,
                is_tls,
                observed_hops,
                max_seg,
                &mut id_counter,
                arena,
            );
        }
        let working_ref: &[u8] = if use_mixed_http {
            &arena.scratch_payload
        } else {
            orig_payload
        };
        let mut cursor = 0usize;
        while cursor < payload_len {
            let end = (cursor + max_seg).min(payload_len);
            let is_last = end == payload_len;
            let off = arena.wire_buf.len();
            let seg_len = build_tcp_segment_into(
                orig_packet,
                parsed,
                &working_ref[cursor..end],
                TcpSegmentOpts {
                    seq_delta: cursor as i32,
                    ack_delta: 0,
                    ip_id_delta: id_counter,
                    ip_id_zero: strategy.ip_id_zero,
                    ttl_override: None,
                    clear_psh: !is_last,
                    clear_ack: false,
                    add_md5sig: false,
                    bad_ts: false,
                    tcp_ts_up: false,
                    bad_checksum: false,
                },
                &mut arena.wire_buf,
            )?;
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len: seg_len,
                keep_bad_checksum: false,
            });
            cursor = end;
        }
        return Some(DesyncOutcome {
            #[cfg(test)]
            packet_count: arena.entries.len(),
            tlsrec_shift: None,
        });
    }

    if strategy.tcp_method == TcpDesyncMethod::HostFakeSplit {
        let host_range = tls_info
            .map(|t| (t.sni_offset, t.endhost_offset))
            .or_else(|| http_info.map(|h| (h.host_value_offset, h.endhost_offset)));
        if let Some((host_start, host_end)) = host_range {
            if host_start >= 1 && host_end > host_start && host_end <= payload_len {
                let fool = resolve_fake_fooling(orig_packet, parsed, strategy, observed_hops);

                if allow_fakes && is_tls && strategy.dupsid && strategy.fake_repeats > 0 {
                    let salt = match parsed.transport {
                        TransportKind::Tcp { seq, ack, .. } => seq ^ ack.rotate_left(3),
                        _ => 0x51A7_C0DE,
                    };
                    fill_fake_tls_with_dupsid(
                        fakes.tls_client_hello(),
                        orig_payload,
                        salt,
                        &mut arena.scratch_fake,
                    );
                    let off = arena.wire_buf.len();
                    if let Some(len) = build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        &arena.scratch_fake,
                        TcpSegmentOpts {
                            seq_delta: fool.seq_delta,
                            ack_delta: fool.ack_delta,
                            ip_id_delta: id_counter,
                            ip_id_zero: fool.ip_id_zero,
                            ttl_override: fool.ttl_override,
                            clear_psh: false,
                            clear_ack: fool.clear_ack,
                            add_md5sig: fool.add_md5sig,
                            bad_ts: fool.bad_ts,
                            tcp_ts_up: fool.tcp_ts_up,
                            bad_checksum: fool.bad_checksum,
                        },
                        &mut arena.wire_buf,
                    ) {
                        id_counter = id_counter.wrapping_add(1);
                        arena.entries.push(ArenaEntry {
                            offset: off,
                            len,
                            keep_bad_checksum: fool.bad_checksum,
                        });
                    }
                }

                let midhost = strategy
                    .split_positions
                    .iter()
                    .filter_map(|tok| resolve_position(tok, payload_len, tls_info, http_info))
                    .find(|&p| p > host_start && p < host_end);

                let host_len = host_end - host_start;
                fill_fake_host_bytes(&strategy.fake_sni, host_len, &mut arena.scratch_ovl);
                let host_reps = strategy.fake_repeats.clamp(1, 4);

                let mut cursor = 0usize;
                while cursor < host_start {
                    let end = (cursor + max_seg).min(host_start);
                    let p = if use_mixed_http {
                        &arena.scratch_payload[cursor..end]
                    } else {
                        &orig_payload[cursor..end]
                    };
                    let off = arena.wire_buf.len();
                    let len = build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        p,
                        TcpSegmentOpts {
                            seq_delta: cursor as i32,
                            ack_delta: 0,
                            ip_id_delta: id_counter,
                            ip_id_zero: strategy.ip_id_zero,
                            ttl_override: None,
                            clear_psh: true,
                            clear_ack: false,
                            add_md5sig: false,
                            bad_ts: false,
                            tcp_ts_up: false,
                            bad_checksum: false,
                        },
                        &mut arena.wire_buf,
                    )?;
                    id_counter = id_counter.wrapping_add(1);
                    arena.entries.push(ArenaEntry {
                        offset: off,
                        len,
                        keep_bad_checksum: false,
                    });
                    cursor = end;
                }

                if allow_fakes && host_len > 0 {
                    for _ in 0..host_reps {
                        let off = arena.wire_buf.len();
                        if let Some(len) = build_tcp_segment_into(
                            orig_packet,
                            parsed,
                            &arena.scratch_ovl,
                            TcpSegmentOpts {
                                seq_delta: (host_start as i32).wrapping_add(fool.seq_delta),
                                ack_delta: fool.ack_delta,
                                ip_id_delta: id_counter,
                                ip_id_zero: fool.ip_id_zero,
                                ttl_override: fool.ttl_override,
                                clear_psh: true,
                                clear_ack: fool.clear_ack,
                                add_md5sig: fool.add_md5sig,
                                bad_ts: fool.bad_ts,
                                tcp_ts_up: fool.tcp_ts_up,
                                bad_checksum: fool.bad_checksum,
                            },
                            &mut arena.wire_buf,
                        ) {
                            id_counter = id_counter.wrapping_add(1);
                            arena.entries.push(ArenaEntry {
                                offset: off,
                                len,
                                keep_bad_checksum: fool.bad_checksum,
                            });
                        }
                    }
                }

                let host_parts: [(usize, usize); 2] = if let Some(mid) = midhost {
                    [(host_start, mid), (mid, host_end)]
                } else {
                    [(host_start, host_end), (host_end, host_end)]
                };
                for (hs, he) in host_parts {
                    if hs >= he {
                        continue;
                    }
                    let p = if use_mixed_http {
                        &arena.scratch_payload[hs..he]
                    } else {
                        &orig_payload[hs..he]
                    };
                    let is_last = he == payload_len;
                    let off = arena.wire_buf.len();
                    let len = build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        p,
                        TcpSegmentOpts {
                            seq_delta: hs as i32,
                            ack_delta: 0,
                            ip_id_delta: id_counter,
                            ip_id_zero: strategy.ip_id_zero,
                            ttl_override: None,
                            clear_psh: !is_last,
                            clear_ack: false,
                            add_md5sig: false,
                            bad_ts: false,
                            tcp_ts_up: false,
                            bad_checksum: false,
                        },
                        &mut arena.wire_buf,
                    )?;
                    id_counter = id_counter.wrapping_add(1);
                    arena.entries.push(ArenaEntry {
                        offset: off,
                        len,
                        keep_bad_checksum: false,
                    });
                }

                if allow_fakes && host_len > 0 {
                    for _ in 0..host_reps {
                        let off = arena.wire_buf.len();
                        if let Some(len) = build_tcp_segment_into(
                            orig_packet,
                            parsed,
                            &arena.scratch_ovl,
                            TcpSegmentOpts {
                                seq_delta: (host_start as i32).wrapping_add(fool.seq_delta),
                                ack_delta: fool.ack_delta,
                                ip_id_delta: id_counter,
                                ip_id_zero: fool.ip_id_zero,
                                ttl_override: fool.ttl_override,
                                clear_psh: true,
                                clear_ack: fool.clear_ack,
                                add_md5sig: fool.add_md5sig,
                                bad_ts: fool.bad_ts,
                                tcp_ts_up: fool.tcp_ts_up,
                                bad_checksum: fool.bad_checksum,
                            },
                            &mut arena.wire_buf,
                        ) {
                            id_counter = id_counter.wrapping_add(1);
                            arena.entries.push(ArenaEntry {
                                offset: off,
                                len,
                                keep_bad_checksum: fool.bad_checksum,
                            });
                        }
                    }
                }

                let mut cursor = host_end;
                while cursor < payload_len {
                    let end = (cursor + max_seg).min(payload_len);
                    let is_last = end == payload_len;
                    let p = if use_mixed_http {
                        &arena.scratch_payload[cursor..end]
                    } else {
                        &orig_payload[cursor..end]
                    };
                    let off = arena.wire_buf.len();
                    let len = build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        p,
                        TcpSegmentOpts {
                            seq_delta: cursor as i32,
                            ack_delta: 0,
                            ip_id_delta: id_counter,
                            ip_id_zero: strategy.ip_id_zero,
                            ttl_override: None,
                            clear_psh: !is_last,
                            clear_ack: false,
                            add_md5sig: false,
                            bad_ts: false,
                            tcp_ts_up: false,
                            bad_checksum: false,
                        },
                        &mut arena.wire_buf,
                    )?;
                    id_counter = id_counter.wrapping_add(1);
                    arena.entries.push(ArenaEntry {
                        offset: off,
                        len,
                        keep_bad_checksum: false,
                    });
                    cursor = end;
                }

                return Some(DesyncOutcome {
                    #[cfg(test)]
                    packet_count: arena.entries.len(),
                    tlsrec_shift: None,
                });
            }
        }
    }

    arena.scratch_cuts.clear();
    for tok in &strategy.split_positions {
        if let Some(p) = resolve_position(tok, payload_len, tls_info, http_info) {
            if p >= 1 && p < payload_len {
                arena.scratch_cuts.push(p);
            }
        }
    }
    if let Some(tls) = tls_info {
        if tls.has_ech {
            if let Some(ech_off) = tls.ech_ext_offset {
                let ech_cut = ech_off.saturating_add(2);
                if ech_cut >= 1 && ech_cut < payload_len {
                    arena.scratch_cuts.push(ech_cut);
                }
            }
        }
    }

    arena.scratch_cuts.sort_unstable();
    arena.scratch_cuts.dedup();
    if arena.scratch_cuts.is_empty() {
        arena.scratch_cuts.push((payload_len / 2).max(1));
    }

    let is_multi = matches!(
        strategy.tcp_method,
        TcpDesyncMethod::MultiSplit
            | TcpDesyncMethod::Disorder2
            | TcpDesyncMethod::MultiDisorder
            | TcpDesyncMethod::FakeMultiSplit
            | TcpDesyncMethod::FakeMultiDisorder
            | TcpDesyncMethod::SeqOvlSplit
            | TcpDesyncMethod::FakeSeqOvl
            | TcpDesyncMethod::FakedSplit
            | TcpDesyncMethod::FakedDisorder
            | TcpDesyncMethod::HostFakeSplit
            | TcpDesyncMethod::TlsRecSplit
            | TcpDesyncMethod::FakeTlsRecSplit
    );
    if !is_multi && arena.scratch_cuts.len() > 1 {
        arena.scratch_cuts.truncate(1);
    }

    let is_seqovl = matches!(
        strategy.tcp_method,
        TcpDesyncMethod::SeqOvlSplit | TcpDesyncMethod::FakeSeqOvl
    );
    let is_fakedsplit = strategy.tcp_method == TcpDesyncMethod::FakedSplit;
    let is_fakeddisorder = strategy.tcp_method == TcpDesyncMethod::FakedDisorder;
    let is_disorder2 = strategy.tcp_method == TcpDesyncMethod::Disorder2;
    let is_disorder = matches!(
        strategy.tcp_method,
        TcpDesyncMethod::Disorder
            | TcpDesyncMethod::Disorder2
            | TcpDesyncMethod::MultiDisorder
            | TcpDesyncMethod::FakeDisorder
            | TcpDesyncMethod::FakeMultiDisorder
    );

    arena.scratch_slices.clear();
    let mut start = 0usize;
    let cut_count = arena.scratch_cuts.len();
    for ci in 0..cut_count {
        let cut = arena.scratch_cuts[ci];
        if cut > start && cut < payload_len {
            let mut cursor = start;
            while cursor < cut {
                let end = (cursor + max_seg).min(cut);
                arena.scratch_slices.push((cursor, end));
                cursor = end;
            }
            start = cut;
        }
    }
    if start < payload_len {
        let mut cursor = start;
        while cursor < payload_len {
            let end = (cursor + max_seg).min(payload_len);
            arena.scratch_slices.push((cursor, end));
            cursor = end;
        }
    }
    if arena.scratch_slices.is_empty() {
        return None;
    }

    let use_fake = allow_fakes
        && matches!(
            strategy.tcp_method,
            TcpDesyncMethod::FakeSplit
                | TcpDesyncMethod::FakeMultiSplit
                | TcpDesyncMethod::FakeDisorder
                | TcpDesyncMethod::FakeMultiDisorder
                | TcpDesyncMethod::FakeSeqOvl
                | TcpDesyncMethod::FakedSplit
                | TcpDesyncMethod::FakedDisorder
                | TcpDesyncMethod::FakeTlsRecSplit
        )
        && strategy.fake_repeats > 0;

    if use_fake {
        emit_tcp_fakes(
            orig_packet,
            orig_payload,
            parsed,
            strategy,
            fakes,
            is_tls,
            observed_hops,
            max_seg,
            &mut id_counter,
            arena,
        );
    }

    let total_slices = arena.scratch_slices.len();

    if strategy.tcpseg_repeats > 0 && total_slices > 0 {
        let (s0, e0) = arena.scratch_slices[0];
        if s0 == 0 && e0 > 0 {
            let working_ref: &[u8] = if use_mixed_http {
                &arena.scratch_payload
            } else {
                orig_payload
            };
            let prefix_end = e0.min(64);
            let prefix = &working_ref[0..prefix_end];
            let seg_reps = strategy.tcpseg_repeats.min(16);
            for k in 0..seg_reps {
                let off = arena.wire_buf.len();
                let rnd_id = id_counter
                    .wrapping_add((k as u16).wrapping_mul(73))
                    .wrapping_add(17);
                if let Some(len) = build_tcp_segment_into(
                    orig_packet,
                    parsed,
                    prefix,
                    TcpSegmentOpts {
                        seq_delta: 0,
                        ack_delta: 0,
                        ip_id_delta: rnd_id,
                        ip_id_zero: false,
                        ttl_override: None,
                        clear_psh: true,
                        clear_ack: false,
                        add_md5sig: false,
                        bad_ts: false,
                        tcp_ts_up: false,
                        bad_checksum: false,
                    },
                    &mut arena.wire_buf,
                ) {
                    id_counter = id_counter.wrapping_add(1);
                    arena.entries.push(ArenaEntry {
                        offset: off,
                        len,
                        keep_bad_checksum: false,
                    });
                }
            }
        }
    }

    if is_seqovl && total_slices >= 2 && allow_fakes && arena.scratch_slices[0].0 == 0 {
        // True RFC 793 / RFC 9293 Section 3.10.7.4 negative-SEQ overlap (`seqovl`):
        // Prepend a valid fake TLS/HTTP pattern BEFORE RCV.NXT (`seq = orig_seq - ovl_len`)
        // concatenated with slice 0 (`[0..e0]`). The server trims pre-RCV.NXT bytes and
        // accepts `[0..e0]`, while DPI parses the decoy header instead of the real SNI.
        let (s0, e0) = arena.scratch_slices[0];
        let working_ref: &[u8] = if use_mixed_http {
            &arena.scratch_payload
        } else {
            orig_payload
        };
        let decoy_src: &[u8] = if is_tls {
            fakes.tls_client_hello()
        } else {
            fakes.http_request()
        };
        let p0 = &working_ref[s0..e0];
        let target_ovl = if strategy.seqovl_len > 0 {
            strategy.seqovl_len as usize
        } else {
            652usize
        };
        let max_ovl = target_ovl.min(max_seg.saturating_sub(p0.len()));
        let ovl_len = if decoy_src.is_empty() {
            0
        } else if is_tls {
            max_ovl
        } else {
            decoy_src.len().min(max_ovl)
        };

        if ovl_len > 0 {
            arena.scratch_ovl.clear();
            if decoy_src.len() >= ovl_len {
                arena.scratch_ovl.extend_from_slice(&decoy_src[..ovl_len]);
            } else {
                arena.scratch_ovl.extend_from_slice(decoy_src);
                arena.scratch_ovl.resize(ovl_len, 0u8);
            }
            arena.scratch_ovl.extend_from_slice(p0);

            let off0 = arena.wire_buf.len();
            let len0 = build_tcp_segment_into(
                orig_packet,
                parsed,
                &arena.scratch_ovl,
                TcpSegmentOpts {
                    seq_delta: -(ovl_len as i32),
                    ack_delta: 0,
                    ip_id_delta: id_counter,
                    ip_id_zero: strategy.ip_id_zero,
                    ttl_override: None,
                    clear_psh: true,
                    clear_ack: false,
                    add_md5sig: false,
                    bad_ts: false,
                    tcp_ts_up: false,
                    bad_checksum: false,
                },
                &mut arena.wire_buf,
            )?;
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off0,
                len: len0,
                keep_bad_checksum: false,
            });
        } else {
            let off0 = arena.wire_buf.len();
            let len0 = build_tcp_segment_into(
                orig_packet,
                parsed,
                p0,
                TcpSegmentOpts {
                    seq_delta: 0,
                    ack_delta: 0,
                    ip_id_delta: id_counter,
                    ip_id_zero: strategy.ip_id_zero,
                    ttl_override: None,
                    clear_psh: true,
                    clear_ack: false,
                    add_md5sig: false,
                    bad_ts: false,
                    tcp_ts_up: false,
                    bad_checksum: false,
                },
                &mut arena.wire_buf,
            )?;
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off0,
                len: len0,
                keep_bad_checksum: false,
            });
        }

        for idx in 1..total_slices {
            let (s, e) = arena.scratch_slices[idx];
            let is_last = idx + 1 == total_slices;
            let p = &working_ref[s..e];
            let off = arena.wire_buf.len();
            let len = build_tcp_segment_into(
                orig_packet,
                parsed,
                p,
                TcpSegmentOpts {
                    seq_delta: s as i32,
                    ack_delta: 0,
                    ip_id_delta: id_counter,
                    ip_id_zero: strategy.ip_id_zero,
                    ttl_override: None,
                    clear_psh: !is_last,
                    clear_ack: false,
                    add_md5sig: false,
                    bad_ts: false,
                    tcp_ts_up: false,
                    bad_checksum: false,
                },
                &mut arena.wire_buf,
            )?;
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len,
                keep_bad_checksum: false,
            });
        }
    } else if is_disorder && total_slices > 1 {
        for idx in (0..total_slices).rev() {
            let (s, e) = arena.scratch_slices[idx];
            let is_last_logical = idx + 1 == total_slices;
            let keep_psh = idx == 0 || is_last_logical;
            let p = if use_mixed_http {
                &arena.scratch_payload[s..e]
            } else {
                &orig_payload[s..e]
            };
            let off = arena.wire_buf.len();
            let use_disorder2_seqovl =
                is_disorder2 && allow_fakes && idx == 0 && s == 0 && strategy.seqovl_len > 0;
            let len = if use_disorder2_seqovl {
                let decoy_src: &[u8] = if is_tls {
                    fakes.tls_client_hello()
                } else {
                    fakes.http_request()
                };
                let target_ovl = strategy.seqovl_len as usize;
                let max_ovl = target_ovl.min(max_seg.saturating_sub(p.len()));
                let ovl_len = if decoy_src.is_empty() {
                    0
                } else if is_tls {
                    max_ovl
                } else {
                    decoy_src.len().min(max_ovl)
                };
                if ovl_len > 0 {
                    arena.scratch_ovl.clear();
                    if decoy_src.len() >= ovl_len {
                        arena.scratch_ovl.extend_from_slice(&decoy_src[..ovl_len]);
                    } else {
                        arena.scratch_ovl.extend_from_slice(decoy_src);
                        arena.scratch_ovl.resize(ovl_len, 0u8);
                    }
                    arena.scratch_ovl.extend_from_slice(p);
                    build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        &arena.scratch_ovl,
                        TcpSegmentOpts {
                            seq_delta: -(ovl_len as i32),
                            ack_delta: 0,
                            ip_id_delta: id_counter,
                            ip_id_zero: strategy.ip_id_zero,
                            ttl_override: None,
                            clear_psh: !keep_psh,
                            clear_ack: false,
                            add_md5sig: false,
                            bad_ts: false,
                            tcp_ts_up: false,
                            bad_checksum: false,
                        },
                        &mut arena.wire_buf,
                    )?
                } else {
                    build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        p,
                        TcpSegmentOpts {
                            seq_delta: s as i32,
                            ack_delta: 0,
                            ip_id_delta: id_counter,
                            ip_id_zero: strategy.ip_id_zero,
                            ttl_override: None,
                            clear_psh: !keep_psh,
                            clear_ack: false,
                            add_md5sig: false,
                            bad_ts: false,
                            tcp_ts_up: false,
                            bad_checksum: false,
                        },
                        &mut arena.wire_buf,
                    )?
                }
            } else {
                build_tcp_segment_into(
                    orig_packet,
                    parsed,
                    p,
                    TcpSegmentOpts {
                        seq_delta: s as i32,
                        ack_delta: 0,
                        ip_id_delta: id_counter,
                        ip_id_zero: strategy.ip_id_zero,
                        ttl_override: None,
                        clear_psh: !keep_psh,
                        clear_ack: false,
                        add_md5sig: false,
                        bad_ts: false,
                        tcp_ts_up: false,
                        bad_checksum: false,
                    },
                    &mut arena.wire_buf,
                )?
            };
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len,
                keep_bad_checksum: false,
            });
        }
    } else if is_fakedsplit || is_fakeddisorder {
        let fool = resolve_fake_fooling(orig_packet, parsed, strategy, observed_hops);
        for step in 0..total_slices {
            let idx = if is_fakeddisorder {
                total_slices - 1 - step
            } else {
                step
            };
            let (s, e) = arena.scratch_slices[idx];
            let is_last_logical = idx + 1 == total_slices;
            let keep_psh = if is_fakeddisorder {
                idx == 0 || is_last_logical
            } else {
                is_last_logical
            };
            let seg_len = e - s;
            let p = if use_mixed_http {
                &arena.scratch_payload[s..e]
            } else {
                &orig_payload[s..e]
            };

            if allow_fakes && seg_len > 0 {
                arena.scratch_ovl.clear();
                arena.scratch_ovl.resize(seg_len, 0x00);
                let off = arena.wire_buf.len();
                if let Some(len) = build_tcp_segment_into(
                    orig_packet,
                    parsed,
                    &arena.scratch_ovl,
                    TcpSegmentOpts {
                        seq_delta: (s as i32).wrapping_add(fool.seq_delta),
                        ack_delta: fool.ack_delta,
                        ip_id_delta: id_counter,
                        ip_id_zero: fool.ip_id_zero,
                        ttl_override: fool.ttl_override,
                        clear_psh: !keep_psh,
                        clear_ack: fool.clear_ack,
                        add_md5sig: fool.add_md5sig,
                        bad_ts: fool.bad_ts,
                        tcp_ts_up: fool.tcp_ts_up,
                        bad_checksum: fool.bad_checksum,
                    },
                    &mut arena.wire_buf,
                ) {
                    id_counter = id_counter.wrapping_add(1);
                    arena.entries.push(ArenaEntry {
                        offset: off,
                        len,
                        keep_bad_checksum: fool.bad_checksum,
                    });
                }
            }

            let off = arena.wire_buf.len();
            // In FakedSplit, seqovl prepends before slice 0 (seq = orig_seq - ovl_len).
            // In FakedDisorder, seqovl applies to logical slice 1 (sent before slice 0)
            // only when seqovl < split_pos so slice 0 cleanly overwrites it.
            let used_seqovl_on_split0 = !is_fakeddisorder
                && allow_fakes
                && idx == 0
                && s == 0
                && strategy.seqovl_len > 0
                && total_slices >= 2;
            let used_seqovl_on_disorder1 = is_fakeddisorder
                && allow_fakes
                && idx == 1
                && strategy.seqovl_len > 0
                && (strategy.seqovl_len as usize) < s
                && total_slices >= 2;
            let used_seqovl = used_seqovl_on_split0 || used_seqovl_on_disorder1;
            let len = if used_seqovl {
                let decoy_src: &[u8] = if is_tls {
                    fakes.tls_client_hello()
                } else {
                    fakes.http_request()
                };
                let target_ovl = strategy.seqovl_len as usize;
                let max_ovl = target_ovl.min(max_seg.saturating_sub(p.len()));
                let ovl_len = if decoy_src.is_empty() {
                    0
                } else if is_tls {
                    max_ovl
                } else {
                    decoy_src.len().min(max_ovl)
                };
                let ovl_len = if used_seqovl_on_disorder1 {
                    ovl_len.min(s.saturating_sub(1))
                } else {
                    ovl_len
                };
                if ovl_len > 0 {
                    arena.scratch_ovl.clear();
                    if decoy_src.len() >= ovl_len {
                        arena.scratch_ovl.extend_from_slice(&decoy_src[..ovl_len]);
                    } else {
                        arena.scratch_ovl.extend_from_slice(decoy_src);
                        arena.scratch_ovl.resize(ovl_len, 0u8);
                    }
                    arena.scratch_ovl.extend_from_slice(p);
                    build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        &arena.scratch_ovl,
                        TcpSegmentOpts {
                            seq_delta: (s as i32).wrapping_sub(ovl_len as i32),
                            ack_delta: 0,
                            ip_id_delta: id_counter,
                            ip_id_zero: strategy.ip_id_zero,
                            ttl_override: None,
                            clear_psh: !keep_psh,
                            clear_ack: false,
                            add_md5sig: false,
                            bad_ts: false,
                            tcp_ts_up: false,
                            bad_checksum: false,
                        },
                        &mut arena.wire_buf,
                    )?
                } else {
                    build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        p,
                        TcpSegmentOpts {
                            seq_delta: s as i32,
                            ack_delta: 0,
                            ip_id_delta: id_counter,
                            ip_id_zero: strategy.ip_id_zero,
                            ttl_override: None,
                            clear_psh: !keep_psh,
                            clear_ack: false,
                            add_md5sig: false,
                            bad_ts: false,
                            tcp_ts_up: false,
                            bad_checksum: false,
                        },
                        &mut arena.wire_buf,
                    )?
                }
            } else {
                build_tcp_segment_into(
                    orig_packet,
                    parsed,
                    p,
                    TcpSegmentOpts {
                        seq_delta: s as i32,
                        ack_delta: 0,
                        ip_id_delta: id_counter,
                        ip_id_zero: strategy.ip_id_zero,
                        ttl_override: None,
                        clear_psh: !keep_psh,
                        clear_ack: false,
                        add_md5sig: false,
                        bad_ts: false,
                        tcp_ts_up: false,
                        bad_checksum: false,
                    },
                    &mut arena.wire_buf,
                )?
            };
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len,
                keep_bad_checksum: false,
            });

            let skip_trailing_fake = strategy.nofake4 && step + 1 == total_slices;
            if allow_fakes && seg_len > 0 && !skip_trailing_fake {
                if used_seqovl {
                    arena.scratch_ovl.clear();
                    arena.scratch_ovl.resize(seg_len, 0x00);
                }
                let off = arena.wire_buf.len();
                if let Some(len) = build_tcp_segment_into(
                    orig_packet,
                    parsed,
                    &arena.scratch_ovl,
                    TcpSegmentOpts {
                        seq_delta: (s as i32).wrapping_add(fool.seq_delta),
                        ack_delta: fool.ack_delta,
                        ip_id_delta: id_counter,
                        ip_id_zero: fool.ip_id_zero,
                        ttl_override: fool.ttl_override,
                        clear_psh: !keep_psh,
                        clear_ack: fool.clear_ack,
                        add_md5sig: fool.add_md5sig,
                        bad_ts: fool.bad_ts,
                        tcp_ts_up: fool.tcp_ts_up,
                        bad_checksum: fool.bad_checksum,
                    },
                    &mut arena.wire_buf,
                ) {
                    id_counter = id_counter.wrapping_add(1);
                    arena.entries.push(ArenaEntry {
                        offset: off,
                        len,
                        keep_bad_checksum: fool.bad_checksum,
                    });
                }
            }
        }
    } else {
        let stutter_fool = if strategy.fake_stutter && allow_fakes {
            Some(resolve_fake_fooling(
                orig_packet,
                parsed,
                strategy,
                observed_hops,
            ))
        } else {
            None
        };
        let stutter_seed = match parsed.transport {
            TransportKind::Tcp { seq, ack, .. } => seq ^ ack,
            _ => 0x1357_9BDF,
        };
        for idx in 0..total_slices {
            let (s, e) = arena.scratch_slices[idx];
            let is_last_logical = idx + 1 == total_slices;
            let real_first = ((stutter_seed.wrapping_add(idx as u32)) & 1) == 0;

            if !real_first {
                if let Some(fool) = stutter_fool {
                    let p = if use_mixed_http {
                        &arena.scratch_payload[s..e]
                    } else {
                        &orig_payload[s..e]
                    };
                    let off = arena.wire_buf.len();
                    if let Some(len) = build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        p,
                        TcpSegmentOpts {
                            seq_delta: (s as i32).wrapping_add(fool.seq_delta),
                            ack_delta: fool.ack_delta,
                            ip_id_delta: id_counter,
                            ip_id_zero: fool.ip_id_zero,
                            ttl_override: fool.ttl_override,
                            clear_psh: !is_last_logical,
                            clear_ack: fool.clear_ack,
                            add_md5sig: fool.add_md5sig,
                            bad_ts: fool.bad_ts,
                            tcp_ts_up: fool.tcp_ts_up,
                            bad_checksum: fool.bad_checksum,
                        },
                        &mut arena.wire_buf,
                    ) {
                        id_counter = id_counter.wrapping_add(1);
                        arena.entries.push(ArenaEntry {
                            offset: off,
                            len,
                            keep_bad_checksum: fool.bad_checksum,
                        });
                    }
                }
            }
            let p = if use_mixed_http {
                &arena.scratch_payload[s..e]
            } else {
                &orig_payload[s..e]
            };
            let off = arena.wire_buf.len();
            let len = build_tcp_segment_into(
                orig_packet,
                parsed,
                p,
                TcpSegmentOpts {
                    seq_delta: s as i32,
                    ack_delta: 0,
                    ip_id_delta: id_counter,
                    ip_id_zero: strategy.ip_id_zero,
                    ttl_override: None,
                    clear_psh: !is_last_logical,
                    clear_ack: false,
                    add_md5sig: false,
                    bad_ts: false,
                    tcp_ts_up: false,
                    bad_checksum: false,
                },
                &mut arena.wire_buf,
            )?;
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len,
                keep_bad_checksum: false,
            });
            if real_first {
                if let Some(fool) = stutter_fool {
                    let p = if use_mixed_http {
                        &arena.scratch_payload[s..e]
                    } else {
                        &orig_payload[s..e]
                    };
                    let off = arena.wire_buf.len();
                    if let Some(len) = build_tcp_segment_into(
                        orig_packet,
                        parsed,
                        p,
                        TcpSegmentOpts {
                            seq_delta: (s as i32).wrapping_add(fool.seq_delta),
                            ack_delta: fool.ack_delta,
                            ip_id_delta: id_counter,
                            ip_id_zero: fool.ip_id_zero,
                            ttl_override: fool.ttl_override,
                            clear_psh: !is_last_logical,
                            clear_ack: fool.clear_ack,
                            add_md5sig: fool.add_md5sig,
                            bad_ts: fool.bad_ts,
                            tcp_ts_up: fool.tcp_ts_up,
                            bad_checksum: fool.bad_checksum,
                        },
                        &mut arena.wire_buf,
                    ) {
                        id_counter = id_counter.wrapping_add(1);
                        arena.entries.push(ArenaEntry {
                            offset: off,
                            len,
                            keep_bad_checksum: fool.bad_checksum,
                        });
                    }
                }
            }
        }
    }

    Some(DesyncOutcome {
        #[cfg(test)]
        packet_count: arena.entries.len(),
        tlsrec_shift: None,
    })
}

/// Builds a 1200-byte QUIC v2 Long Header decoy reusing the real packet's DCID/SCID.
pub fn build_quic_upgrade_decoy(orig_quic_payload: &[u8], out: &mut Vec<u8>) -> bool {
    const QUIC_V1: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
    const QUIC_V2_LONG_HDR: [u8; 5] = [0xd0, 0x6b, 0x33, 0x43, 0xcf];
    if orig_quic_payload.len() < 7 || orig_quic_payload[1..5] != QUIC_V1 {
        return false;
    }
    let dcid_len = orig_quic_payload[5] as usize;
    if !(8..=20).contains(&dcid_len) {
        return false;
    }
    let scid_len_pos = 6 + dcid_len;
    let Some(&scid_len_u8) = orig_quic_payload.get(scid_len_pos) else {
        return false;
    };
    let scid_len = scid_len_u8 as usize;
    if scid_len > 20 {
        return false;
    }
    let header_end = scid_len_pos + 1 + scid_len;
    if orig_quic_payload.len() < header_end {
        return false;
    }
    out.clear();
    out.reserve(1200);
    out.extend_from_slice(&QUIC_V2_LONG_HDR);
    out.extend_from_slice(&orig_quic_payload[5..header_end]);
    if out.len() < 1200 {
        out.resize(1200, 0u8);
    }
    true
}

/// Pads a QUIC Initial UDP datagram (1200..=1300B) with trailing zero PADDING bytes
/// (`+increment`, capped at 1232B on IPv6 to stay within 1280B minimum MTU and 1300B on IPv4).
/// Never pads short non-QUIC packets (such as 74B Discord Voice IP Discovery or STUN).
pub fn build_udplen_padded_into(
    orig_packet: &[u8],
    parsed: &ParsedPacket,
    pad_param: u16,
    scratch_payload: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Option<usize> {
    if pad_param == 0 {
        return None;
    }
    let orig_payload =
        orig_packet.get(parsed.payload_offset..parsed.payload_offset + parsed.payload_len)?;
    // Only pad QUIC-sized packets (1200..=1300B), matching RFC 9000 Initial datagrams.
    if orig_payload.len() < 1200 || orig_payload.len() >= 1300 {
        return None;
    }
    let increment = if pad_param >= 1200 {
        32usize
    } else {
        (pad_param as usize).clamp(4, 64)
    };
    let max_udp_payload = if parsed.ip_version == 6 {
        1232usize // 40B IPv6 + 8B UDP + 1232B = 1280B RFC 8200 min MTU
    } else {
        1300usize
    };
    let target = orig_payload.len().saturating_add(increment).min(max_udp_payload);
    if target <= orig_payload.len() {
        return None;
    }
    scratch_payload.clear();
    scratch_payload.extend_from_slice(orig_payload);
    scratch_payload.resize(target, 0u8);
    out.clear();
    build_udp_packet_into(orig_packet, parsed, scratch_payload, 0, None, false, out)
}

pub fn apply_udp_desync_into(
    orig_packet: &[u8],
    parsed: &ParsedPacket,
    strategy: &StrategyProfile,
    fakes: &PrebuiltFakes,
    kind: UdpDesyncKind,
    arena: &mut DesyncArena,
) -> Option<usize> {
    arena.reset();
    if !strategy.udp_fake_enabled || strategy.udp_fake_repeats == 0 {
        return None;
    }

    let (fake_payload, repeats, use_badsum, ttl_override): (&[u8], u8, bool, Option<u8>) =
        match kind {
            UdpDesyncKind::DiscordVoice => (
                fakes.discord_voice(),
                strategy.udp_fake_repeats.clamp(6, 8),
                false,
                None,
            ),
            UdpDesyncKind::Quic => (
                fakes.quic_initial(),
                strategy.udp_fake_repeats.clamp(6, 10),
                strategy.fooling.contains(&FoolingMode::BadSum),
                if strategy.fooling.contains(&FoolingMode::LowTtl) {
                    Some(strategy.fake_ttl.clamp(3, 10).saturating_add(1))
                } else {
                    None
                },
            ),
            UdpDesyncKind::Game => (
                fakes.quic_initial(),
                12,
                false,
                None,
            ),
            UdpDesyncKind::Roblox => (
                fakes.quic_initial(),
                3,
                false,
                Some(strategy.fake_ttl.clamp(4, 6)),
            ),
        };

    let mut id_counter: u16 = 1;
    if kind == UdpDesyncKind::Quic && strategy.quic_upgrade {
        if let Some(orig_pl) =
            orig_packet.get(parsed.payload_offset..parsed.payload_offset + parsed.payload_len)
        {
            if build_quic_upgrade_decoy(orig_pl, &mut arena.scratch_fake) {
                let off = arena.wire_buf.len();
                if let Some(len) = build_udp_packet_into(
                    orig_packet,
                    parsed,
                    &arena.scratch_fake,
                    id_counter,
                    ttl_override,
                    use_badsum,
                    &mut arena.wire_buf,
                ) {
                    id_counter = id_counter.wrapping_add(1);
                    arena.entries.push(ArenaEntry {
                        offset: off,
                        len,
                        keep_bad_checksum: use_badsum,
                    });
                }
            }
        }
    }

    for _ in 0..repeats {
        let off = arena.wire_buf.len();
        if let Some(len) = build_udp_packet_into(
            orig_packet,
            parsed,
            fake_payload,
            id_counter,
            ttl_override,
            use_badsum,
            &mut arena.wire_buf,
        ) {
            id_counter = id_counter.wrapping_add(1);
            arena.entries.push(ArenaEntry {
                offset: off,
                len,
                keep_bad_checksum: use_badsum,
            });
        }
    }

    if arena.entries.is_empty() {
        None
    } else {
        Some(arena.entries.len())
    }
}

pub fn apply_tcp_syndata_into(
    orig_packet: &[u8],
    parsed: &ParsedPacket,
    strategy: &StrategyProfile,
    fakes: &PrebuiltFakes,
    arena: &mut DesyncArena,
) -> Option<usize> {
    arena.reset();
    let TransportKind::Tcp { flags, .. } = parsed.transport else {
        return None;
    };
    if (flags & crate::engine::packet::TCP_FLAG_SYN) == 0
        || (flags & crate::engine::packet::TCP_FLAG_ACK) != 0
        || parsed.payload_len != 0
    {
        return None;
    }

    let decoy_src = fakes.tls_client_hello();
    let syn_payload_len = decoy_src.len().min(32);
    if syn_payload_len < 5 {
        return None;
    }

    let off = arena.wire_buf.len();
    let len = build_tcp_segment_into(
        orig_packet,
        parsed,
        &decoy_src[..syn_payload_len],
        TcpSegmentOpts {
            seq_delta: 0,
            ack_delta: 0,
            ip_id_delta: 0,
            ip_id_zero: strategy.ip_id_zero,
            ttl_override: None,
            clear_psh: true,
            clear_ack: false,
            add_md5sig: false,
            bad_ts: false,
            tcp_ts_up: false,
            bad_checksum: false,
        },
        &mut arena.wire_buf,
    )?;

    arena.entries.push(ArenaEntry {
        offset: off,
        len,
        keep_bad_checksum: false,
    });
    Some(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::default_strategies;
    use crate::engine::packet::{
        parse_packet, recalc_checksums, rewrite_tcp_ack_and_sack_in_place,
        rewrite_tcp_seq_in_place, TransportKind, PROTO_TCP, TCP_FLAG_ACK, TCP_FLAG_PSH,
    };
    use crate::engine::proto::parse_tls_client_hello;

    fn make_ipv4_tcp_pkt(seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 2]);
        pkt[16..20].copy_from_slice(&[142, 250, 74, 14]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = TCP_FLAG_PSH | TCP_FLAG_ACK;
        pkt[40..].copy_from_slice(payload);
        recalc_checksums(&mut pkt, false);
        pkt
    }

    #[test]
    fn preserves_exact_tcp_payload_length_across_segments_in_arena() {
        let ch = build_fake_tls_client_hello("www.youtube.com");
        let pkt = make_ipv4_tcp_pkt(5000, 1000, &ch);
        let parsed = parse_packet(&pkt).expect("valid packet");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");

        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-multisplit")
            .expect("multisplit exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("arena populated");
        assert_eq!(outcome.packet_count, 3);
        assert!(outcome.tlsrec_shift.is_none());

        let reassembled_len: usize = arena
            .entries
            .iter()
            .map(|e| parse_packet(arena.packet_slice(*e)).expect("seg valid").payload_len)
            .sum();
        assert_eq!(reassembled_len, ch.len());
    }

    #[test]
    fn chunks_oversized_lso_pq_client_hello_under_mtu() {
        let mut ch = build_fake_tls_client_hello("discord.com");
        ch.resize(1900, 0x42);
        let pkt = make_ipv4_tcp_pkt(9000, 1000, &ch);

        let parsed = parse_packet(&pkt).expect("valid lso packet");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");
        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-disorder")
            .expect("disorder exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("arena populated");

        assert!(outcome.packet_count >= 4);
        let mut total_payload = 0usize;
        for &e in &arena.entries {
            let slice = arena.packet_slice(e);
            assert!(
                slice.len() <= 1460,
                "segment {} bytes exceeds safe MTU!",
                slice.len()
            );
            total_payload += parse_packet(slice).expect("seg valid").payload_len;
        }
        assert_eq!(total_payload, ch.len());
    }

    #[test]
    fn seqovl_preserves_in_window_tcp_coverage_under_mtu() {
        let ch = build_fake_tls_client_hello("discord.com");
        let base_seq = 10_000u32;
        let pkt = make_ipv4_tcp_pkt(base_seq, 2000, &ch);

        let parsed = parse_packet(&pkt).expect("valid packet");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");
        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-seqovl")
            .expect("seqovl exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("arena populated");
        assert_eq!(outcome.packet_count, 3);

        let mut reassembled = vec![0u8; ch.len()];
        let mut rcv_nxt = base_seq;
        for (idx, &e) in arena.entries.iter().enumerate() {
            let slice = arena.packet_slice(e);
            assert!(slice.len() <= 1460);
            let sp = parse_packet(slice).expect("seg valid");
            let TransportKind::Tcp { seq, .. } = sp.transport else {
                panic!("tcp expected");
            };
            if idx == 0 {
                assert!(seq < base_seq, "segment 0 must carry negative-SEQ decoy prefix");
            } else {
                assert!(seq >= base_seq, "continuation segments must stay at/after base_seq");
            }
            let payload = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
            let seg_end = seq.wrapping_add(payload.len() as u32);
            if (seg_end.wrapping_sub(rcv_nxt) as i32) > 0 {
                let trim = rcv_nxt.wrapping_sub(seq) as usize;
                let dst_off = rcv_nxt.wrapping_sub(base_seq) as usize;
                let take = payload.len() - trim;
                reassembled[dst_off..dst_off + take].copy_from_slice(&payload[trim..]);
                rcv_nxt = seg_end;
            }
        }
        assert_eq!(rcv_nxt, base_seq + ch.len() as u32);
        assert_eq!(reassembled, ch);
    }

    #[test]
    fn tlsrec_splits_into_two_valid_tls_records_and_translates_seq_ack_sack() {
        let ch = build_fake_tls_client_hello("www.youtube.com");
        let base_seq = 50_000u32;
        let pkt = make_ipv4_tcp_pkt(base_seq, 7_000, &ch);
        let parsed = parse_packet(&pkt).expect("valid pkt");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");

        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-tlsrec")
            .expect("tlsrec strategy exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            None,
            None,
            true,
            true,
            &mut arena,
        )
        .expect("tlsrec outcome");

        let shift = outcome.tlsrec_shift.expect("shift returned");
        assert_eq!(shift.delta, 5);
        assert_eq!(shift.ch_end_orig, base_seq + ch.len() as u32);
        assert_eq!(outcome.packet_count, 2);

        let mut wire_stream = Vec::new();
        let mut expected_seq = base_seq;
        for &e in &arena.entries {
            let slice = arena.packet_slice(e);
            let sp = parse_packet(slice).expect("valid seg");
            let TransportKind::Tcp { seq, .. } = sp.transport else {
                panic!("tcp");
            };
            assert_eq!(seq, expected_seq);
            let pl = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
            wire_stream.extend_from_slice(pl);
            expected_seq += pl.len() as u32;
        }
        assert_eq!(wire_stream.len(), ch.len() + 5);

        assert_eq!(wire_stream[0], 0x16);
        assert_eq!(wire_stream[1], 0x03);
        let r1_len = u16::from_be_bytes([wire_stream[3], wire_stream[4]]) as usize;
        let r2_off = 5 + r1_len;
        assert_eq!(wire_stream[r2_off], 0x16);
        assert_eq!(wire_stream[r2_off + 1], 0x03);
        let r2_len = u16::from_be_bytes([wire_stream[r2_off + 3], wire_stream[r2_off + 4]]) as usize;
        assert_eq!(r2_off + 5 + r2_len, wire_stream.len());

        let mut combined_hs = Vec::new();
        combined_hs.extend_from_slice(&wire_stream[5..5 + r1_len]);
        combined_hs.extend_from_slice(&wire_stream[r2_off + 5..]);
        assert_eq!(combined_hs, &ch[5..]);

        let mut next_out = make_ipv4_tcp_pkt(shift.ch_end_orig, 8_000, b"appdata");
        let next_parsed = parse_packet(&next_out).unwrap();
        let new_seq = shift
            .translate_outbound_seq(shift.ch_end_orig)
            .expect("should shift");
        assert_eq!(new_seq, shift.ch_end_orig + 5);
        rewrite_tcp_seq_in_place(&mut next_out, &next_parsed, new_seq);
        let next_re = parse_packet(&next_out).unwrap();
        assert!(matches!(
            next_re.transport,
            TransportKind::Tcp { seq, .. } if seq == shift.ch_end_orig + 5
        ));

        let server_ack = shift.ch_end_orig + 5;
        let sack_left = shift.ch_end_orig + 12;
        let sack_right = shift.ch_end_orig + 40;
        let mut srv_pkt = vec![0u8; 20 + 32]; // 20 IP + 20 TCP + 12 TCP options (NOP, NOP, SACK(10))
        srv_pkt[0] = 0x45;
        srv_pkt[2..4].copy_from_slice(&52u16.to_be_bytes());
        srv_pkt[8] = 64;
        srv_pkt[9] = PROTO_TCP;
        srv_pkt[12..16].copy_from_slice(&[142, 250, 74, 14]);
        srv_pkt[16..20].copy_from_slice(&[192, 168, 1, 2]);
        srv_pkt[20..22].copy_from_slice(&443u16.to_be_bytes());
        srv_pkt[22..24].copy_from_slice(&50000u16.to_be_bytes());
        srv_pkt[24..28].copy_from_slice(&7_000u32.to_be_bytes());
        srv_pkt[28..32].copy_from_slice(&server_ack.to_be_bytes());
        srv_pkt[32] = 0x80; // 32-byte TCP header
        srv_pkt[33] = TCP_FLAG_ACK;
        srv_pkt[40] = 1;
        srv_pkt[41] = 1;
        srv_pkt[42] = 5;
        srv_pkt[43] = 10;
        srv_pkt[44..48].copy_from_slice(&sack_left.to_be_bytes());
        srv_pkt[48..52].copy_from_slice(&sack_right.to_be_bytes());
        recalc_checksums(&mut srv_pkt, false);

        let srv_parsed = parse_packet(&srv_pkt).unwrap();
        let changed = rewrite_tcp_ack_and_sack_in_place(&mut srv_pkt, &srv_parsed, |a| {
            shift.translate_inbound_ack(a)
        });
        assert!(changed);
        let srv_after = parse_packet(&srv_pkt).unwrap();
        assert!(matches!(
            srv_after.transport,
            TransportKind::Tcp { ack, .. } if ack == shift.ch_end_orig
        ));
        assert_eq!(
            u32::from_be_bytes([srv_pkt[44], srv_pkt[45], srv_pkt[46], srv_pkt[47]]),
            sack_left - 5
        );
        assert_eq!(
            u32::from_be_bytes([srv_pkt[48], srv_pkt[49], srv_pkt[50], srv_pkt[51]]),
            sack_right - 5
        );
    }

    #[test]
    fn arena_reuses_capacity_without_reallocating() {
        let ch = build_fake_tls_client_hello("discord.com");
        let pkt = make_ipv4_tcp_pkt(1000, 2000, &ch);
        let parsed = parse_packet(&pkt).unwrap();
        let tls = parse_tls_client_hello(&ch).unwrap();
        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-turbo-disorder")
            .unwrap();
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();

        apply_tcp_desync_into(&pkt, &parsed, &strat, &fakes, Some(&tls), None, Some(8), None, true, false, &mut arena)
            .expect("warmup");
        let cap_before = arena.wire_buf.capacity();
        let ptr_before = arena.wire_buf.as_ptr();

        for _ in 0..50 {
            apply_tcp_desync_into(&pkt, &parsed, &strat, &fakes, Some(&tls), None, Some(8), None, true, false, &mut arena)
                .expect("iter");
        }
        assert_eq!(arena.wire_buf.capacity(), cap_before);
        assert_eq!(arena.wire_buf.as_ptr(), ptr_before);
    }

    #[test]
    fn auto_ttl_estimation_bounds() {
        assert_eq!(estimate_auto_ttl(55, 2), Some(7));
        assert_eq!(estimate_auto_ttl(63, 2), None); // 1 hop: fake_ttl would poison server
        assert_eq!(estimate_auto_ttl(62, 2), None); // 2 hops, delta 2 -> 0 -> None
        assert_eq!(estimate_auto_ttl(61, 2), Some(1)); // 3 hops, delta 2 -> 1 < 3 (safe)
        assert_eq!(estimate_auto_ttl(80, 2), None); // dead zone -> None
        assert_eq!(estimate_auto_ttl(118, 2), Some(8));
    }

    #[test]
    fn discord_voice_udp_emits_six_valid_checksum_1200b_quic_decoys() {
        use crate::engine::packet::PROTO_UDP;
        let mut ip_disc = vec![0u8; 74];
        ip_disc[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        let total = 20 + 8 + ip_disc.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_UDP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[104, 29, 136, 187]);
        pkt[20..22].copy_from_slice(&51194u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&19311u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&((8 + ip_disc.len()) as u16).to_be_bytes());
        pkt[28..].copy_from_slice(&ip_disc);
        recalc_checksums(&mut pkt, false);

        let parsed = parse_packet(&pkt).expect("valid udp");
        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fake-tls-auto")
            .unwrap();
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let count = apply_udp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            UdpDesyncKind::DiscordVoice,
            &mut arena,
        )
        .expect("voice desync");
        assert_eq!(count, 6); // 6 RFC 9001 valid-checksum 1200B QUIC decoys (orig forwarded separately with original addr)
        for i in 0..6 {
            let entry = arena.entries[i];
            assert!(
                !entry.keep_bad_checksum,
                "Discord Voice decoy must keep valid UDP checksum"
            );
            let seg = arena.packet_slice(entry);
            assert_eq!(seg[1], 0, "Synthetic UDP decoy should clear QoS/DSCP");
            assert_eq!(&seg[6..8], &[0, 0], "Synthetic UDP decoy should clear DF flag");
            let sp = parse_packet(seg).unwrap();
            assert_eq!(sp.payload_len, 1200);
            assert_eq!(sp.ttl, 64);
            let quic_pl = &seg[sp.payload_offset..sp.payload_offset + sp.payload_len];
            assert_eq!(
                crate::engine::quic::parse_quic_initial_sni(quic_pl),
                crate::engine::quic::QuicSniResult::Found("steamcommunity.com".to_string())
            );
        }
    }

    fn make_ipv4_tcp_ts_pkt(seq: u32, ack: u32, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 32 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x55AAu16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 2]);
        pkt[16..20].copy_from_slice(&[198, 51, 100, 1]); // RFC 5737 TEST-NET-2
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x80; // 32-byte TCP header
        pkt[33] = TCP_FLAG_PSH | TCP_FLAG_ACK;
        pkt[40] = 1;
        pkt[41] = 1;
        pkt[42] = 8;
        pkt[43] = 10;
        pkt[44..48].copy_from_slice(&1_000_000u32.to_be_bytes());
        pkt[48..52].copy_from_slice(&500u32.to_be_bytes());
        pkt[52..].copy_from_slice(payload);
        recalc_checksums(&mut pkt, false);
        pkt
    }

    #[test]
    fn fakedsplit_ts_emits_six_fakes_and_interleaved_zero_slices_with_paws_ts() {
        let ch = build_fake_tls_client_hello("rr1---sn-example.googlevideo.com");
        let pkt = make_ipv4_tcp_ts_pkt(10_000, 20_000, &ch);

        let parsed = parse_packet(&pkt).expect("valid");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");
        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fakedsplit-tcp")
            .expect("ow-fakedsplit-tcp exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(5),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("fakedsplit populated");

        assert_eq!(outcome.packet_count, 12);

        let mut real_reassembled = Vec::new();
        let mut fooled_count = 0usize;
        for &entry in &arena.entries {
            let seg = arena.packet_slice(entry);
            assert_eq!(&seg[4..6], &[0, 0], "ip_id_zero must clear IPv4 ID");
            let tsval = u32::from_be_bytes([seg[44], seg[45], seg[46], seg[47]]);
            let sp = parse_packet(seg).expect("seg valid");
            let pl = &seg[sp.payload_offset..sp.payload_offset + sp.payload_len];
            if tsval == 400_000 {
                fooled_count += 1;
            } else {
                assert_eq!(tsval, 1_000_000, "real segments must keep original TSval");
                real_reassembled.extend_from_slice(pl);
            }
        }
        assert_eq!(fooled_count, 10); // 6 ClientHello fakes + 4 zero-pattern interleaved fakes
        assert_eq!(real_reassembled, ch);
    }

    #[test]
    fn hostfakesplit_sandwiches_real_sni_between_fooled_decoy_host_and_reassembles_cleanly() {
        let mut ch = build_fake_tls_client_hello("rr1---sn-example.googlevideo.com");
        ch[44..76].fill(0x7E);
        let pkt = make_ipv4_tcp_ts_pkt(12_000, 34_000, &ch);
        let parsed = parse_packet(&pkt).expect("valid");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");

        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-hostfakesplit")
            .expect("ow-hostfakesplit exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(6),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("hostfakesplit populated");

        assert_eq!(outcome.packet_count, 13);

        let mut real_reassembled = Vec::new();
        let mut saw_dupsid_fake = false;
        let mut fake_host_count = 0usize;
        for &entry in &arena.entries {
            let seg = arena.packet_slice(entry);
            let tsval = u32::from_be_bytes([seg[44], seg[45], seg[46], seg[47]]);
            let sp = parse_packet(seg).expect("seg valid");
            let pl = &seg[sp.payload_offset..sp.payload_offset + sp.payload_len];
            if tsval == 400_000 {
                if pl.len() >= 76 && pl[0] == 0x16 && pl[44..76].iter().all(|&b| b == 0x7E) {
                    saw_dupsid_fake = true;
                } else if pl.len() == tls.sni.len() {
                    fake_host_count += 1;
                    assert!(pl.ends_with(b"www.google.com"));
                }
            } else {
                real_reassembled.extend_from_slice(pl);
            }
        }
        assert!(saw_dupsid_fake, "leading TLS fake must copy real Session ID (dupsid)");
        assert_eq!(fake_host_count, 8);
        assert_eq!(real_reassembled, ch);
    }

    #[test]
    fn fake_only_and_custom_badseq_delta_work() {
        let ch = build_fake_tls_client_hello("www.youtube.com");
        let pkt = make_ipv4_tcp_ts_pkt(20_000, 90_000, &ch);
        let parsed = parse_packet(&pkt).expect("valid");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");

        let strat_soft = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fake-only-ts")
            .expect("ow-fake-only-ts exists");
        let fakes = PrebuiltFakes::from_strategy(&strat_soft);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat_soft,
            &fakes,
            Some(&tls),
            None,
            None,
            None,
            true,
            false,
            &mut arena,
        )
        .expect("fake_only populated");
        assert_eq!(outcome.packet_count, 7);
        let last_seg = arena.packet_slice(*arena.entries.last().unwrap());
        let last_p = parse_packet(last_seg).unwrap();
        assert_eq!(&last_seg[last_p.payload_offset..last_p.payload_offset + last_p.payload_len], ch.as_slice());

        let strat_seq2 = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fakedsplit-seq2")
            .expect("ow-fakedsplit-seq2 exists");
        let fakes2 = PrebuiltFakes::from_strategy(&strat_seq2);
        apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat_seq2,
            &fakes2,
            Some(&tls),
            None,
            None,
            None,
            true,
            false,
            &mut arena,
        )
        .expect("fakedsplit seq2 populated");

        let first_seg = arena.packet_slice(arena.entries[0]);
        let first_p = parse_packet(first_seg).unwrap();
        assert_eq!(first_p.payload_len, 4, "first packet must be 4-byte zero4 precursor");
        if let TransportKind::Tcp { seq, ack, .. } = first_p.transport {
            assert_eq!(seq, 20_002, "bad_seq_delta=+2 must add +2 to SEQ");
            assert_eq!(ack, 90_000u32.wrapping_sub(66_000));
            assert_eq!(first_seg[40], 8, "BadAck with TS must move Timestamp option to front (tcp_ts_up)");
            assert_eq!(first_seg[41], 10);
        } else {
            panic!("expected TCP");
        }
    }

    #[test]
    fn resolve_position_supports_signed_sld_midsld_endhost_offsets() {
        let ch = build_fake_tls_client_hello("rr1---sn-example.googlevideo.com");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");
        assert_eq!(
            resolve_position("sld+1", ch.len(), Some(&tls), None),
            Some(tls.sld_offset + 1)
        );
        assert_eq!(
            resolve_position("midsld-1", ch.len(), Some(&tls), None),
            Some(tls.midsld_offset - 1)
        );
        assert_eq!(
            resolve_position("endhost-3", ch.len(), Some(&tls), None),
            Some(tls.endhost_offset - 3)
        );
    }

    #[test]
    fn prebuilt_fakes_live_in_single_64b_aligned_slab() {
        let strat = default_strategies().into_iter().next().unwrap();
        let fakes = PrebuiltFakes::from_strategy(&strat);

        let tls = fakes.tls_client_hello();
        let http = fakes.http_request();
        let quic = fakes.quic_initial();
        let discord = fakes.discord_voice();

        let parsed_tls = parse_tls_client_hello(tls).expect("valid fake TLS ClientHello");
        assert_eq!(parsed_tls.sni, strat.fake_sni);
        assert_eq!(tls.len(), build_fake_tls_client_hello(&strat.fake_sni).len());
        assert!(!tls.windows(8).any(|w| w == b"OpenWay1"));
        assert_eq!(http, build_fake_http_request(&strat.fake_sni).as_slice());
        assert_eq!(quic, build_fake_quic_initial().as_slice());
        assert_eq!(discord, build_fake_discord_voice_udp().as_slice());

        let base = fakes.slab.bytes.as_ptr() as usize;
        assert_eq!(base % DECOY_CACHE_LINE, 0, "slab base must be 64-byte aligned");
        for slice in [tls, http, quic, discord] {
            let ptr = slice.as_ptr() as usize;
            assert_eq!(
                ptr % DECOY_CACHE_LINE,
                0,
                "every cached decoy payload must start on a 64-byte cache line"
            );
            assert!(
                ptr >= base && ptr + slice.len() <= base + DECOY_SLAB_BYTES,
                "every cached decoy must reside inside the contiguous slab"
            );
        }
    }

    #[test]
    fn fakeddisorder_emits_reversed_segments_with_paws_decoys_and_reassembles_cleanly() {
        let ch = build_fake_tls_client_hello("rr1---sn-example.googlevideo.com");
        let base_seq = 30_000u32;
        let pkt = make_ipv4_tcp_ts_pkt(base_seq, 50_000, &ch);
        let parsed = parse_packet(&pkt).expect("valid");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");

        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fakeddisorder-ts")
            .expect("ow-fakeddisorder-ts exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("fakeddisorder populated");

        assert_eq!(outcome.packet_count, 18);

        let mut real_wire_seqs = Vec::new();
        let mut real_segments: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut fooled_count = 0usize;
        for &entry in &arena.entries {
            let seg = arena.packet_slice(entry);
            let tsval = u32::from_be_bytes([seg[44], seg[45], seg[46], seg[47]]);
            let sp = parse_packet(seg).expect("seg valid");
            let pl = &seg[sp.payload_offset..sp.payload_offset + sp.payload_len];
            if tsval == 400_000 {
                fooled_count += 1;
            } else {
                let TransportKind::Tcp { seq, .. } = sp.transport else {
                    panic!("tcp");
                };
                real_wire_seqs.push(seq);
                real_segments.push((seq, pl.to_vec()));
            }
        }
        assert_eq!(fooled_count, 14); // 6 leading fakes + 4*2 interleaved zero decoys
        assert_eq!(real_wire_seqs.len(), 4);
        for w in real_wire_seqs.windows(2) {
            assert!(w[0] > w[1], "fakeddisorder must send later TCP segments first");
        }
        real_segments.sort_by_key(|(seq, _)| *seq);
        let reassembled: Vec<u8> = real_segments.into_iter().flat_map(|(_, b)| b).collect();
        assert_eq!(reassembled, ch);
    }

    #[test]
    fn disorder2_sends_reverse_order_with_seqovl_on_closing_segment_zero() {
        let ch = build_fake_tls_client_hello("discord.com");
        let base_seq = 40_000u32;
        let pkt = make_ipv4_tcp_pkt(base_seq, 2000, &ch);
        let parsed = parse_packet(&pkt).expect("valid");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");

        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-disorder2")
            .expect("ow-disorder2 exists");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let outcome = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            None,
            None,
            true,
            false,
            &mut arena,
        )
        .expect("disorder2 populated");
        assert_eq!(outcome.packet_count, 3);

        let last_seg = arena.packet_slice(*arena.entries.last().unwrap());
        let last_p = parse_packet(last_seg).unwrap();
        let TransportKind::Tcp { seq: last_seq, flags: last_flags, .. } = last_p.transport else {
            panic!("tcp");
        };
        assert!(last_seq < base_seq, "closing slice 0 must carry negative-SEQ seqovl prefix");
        assert_ne!(last_flags & TCP_FLAG_PSH, 0, "closing slice 0 must keep PSH=1");

        let mut reassembled = vec![0u8; ch.len()];
        let mut written = vec![false; ch.len()];
        for &e in &arena.entries {
            let slice = arena.packet_slice(e);
            let sp = parse_packet(slice).unwrap();
            let TransportKind::Tcp { seq, .. } = sp.transport else {
                panic!("tcp");
            };
            let pl = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
            for (i, &b) in pl.iter().enumerate() {
                let byte_seq = seq.wrapping_add(i as u32);
                let rel = byte_seq.wrapping_sub(base_seq) as i32;
                if rel >= 0 && (rel as usize) < ch.len() {
                    reassembled[rel as usize] = b;
                    written[rel as usize] = true;
                }
            }
        }
        assert!(written.iter().all(|&w| w));
        assert_eq!(reassembled, ch);
    }

    #[test]
    fn calibrated_tspu_hop_ttl_clamps_autottl_and_exact_lowttl() {
        let ch = build_fake_tls_client_hello("www.youtube.com");
        let pkt = make_ipv4_tcp_pkt(1000, 2000, &ch);
        let parsed = parse_packet(&pkt).unwrap();

        let mut strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-autottl")
            .unwrap();
        strat.tspu_hop_ttl = Some(3);
        strat.auto_ttl_delta = 5;

        let f1 = resolve_fake_fooling(&pkt, &parsed, &strat, Some(10));
        assert_eq!(f1.ttl_override, Some(5));
        let f2 = resolve_fake_fooling(&pkt, &parsed, &strat, Some(6));
        assert_eq!(f2.ttl_override, Some(3));
        let f3 = resolve_fake_fooling(&pkt, &parsed, &strat, None);
        assert_eq!(f3.ttl_override, Some(3));

        // When destination is closer than or equal to floor=3 (e.g. local GGC at 2 hops),
        // AutoTTL must NOT send a TTL=3 decoy that reaches the server; fall back safely.
        let f_close = resolve_fake_fooling(&pkt, &parsed, &strat, Some(2));
        assert_eq!(f_close.ttl_override, None);
        assert_ne!(f_close.seq_delta, 0);
        assert_ne!(f_close.ack_delta, 0);

        strat.fooling = vec![FoolingMode::LowTtl];
        strat.fake_ttl = 2;
        let f4 = resolve_fake_fooling(&pkt, &parsed, &strat, None);
        assert_eq!(f4.ttl_override, Some(2));
    }

    fn make_ipv6_tcp_ts_pkt(seq: u32, ack: u32, payload: &[u8], flags: u8) -> Vec<u8> {
        let tcp_hdr_len = 32usize;
        let total = 40 + tcp_hdr_len + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&((tcp_hdr_len + payload.len()) as u16).to_be_bytes());
        pkt[6] = PROTO_TCP;
        pkt[7] = 64; // Hop Limit
        pkt[8..24].copy_from_slice(&std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        pkt[24..40].copy_from_slice(&std::net::Ipv6Addr::new(0x2a00, 0x1450, 0x4001, 0x800, 0, 0, 0, 0x200e).octets());
        pkt[40..42].copy_from_slice(&51000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&seq.to_be_bytes());
        pkt[48..52].copy_from_slice(&ack.to_be_bytes());
        pkt[52] = 0x80; // 32B TCP header
        pkt[53] = flags;
        pkt[60] = 1;
        pkt[61] = 1;
        pkt[62] = 8;
        pkt[63] = 10;
        pkt[64..68].copy_from_slice(&2_000_000u32.to_be_bytes());
        pkt[68..72].copy_from_slice(&1000u32.to_be_bytes());
        pkt[72..].copy_from_slice(payload);
        recalc_checksums(&mut pkt, false);
        pkt
    }

    #[test]
    fn ipv6_fakedsplit_and_hostfakesplit_with_badts_reassemble_cleanly() {
        let ch = build_fake_tls_client_hello("rr1---sn.googlevideo.com");
        let base_seq = 70_000u32;
        let pkt = make_ipv6_tcp_ts_pkt(base_seq, 9000, &ch, TCP_FLAG_PSH | TCP_FLAG_ACK);
        let parsed = parse_packet(&pkt).expect("valid ipv6 tcp");
        let tls = parse_tls_client_hello(&ch).expect("valid tls");

        for strat_id in ["ow-fakedsplit-ts", "ow-hostfakesplit"] {
            let strat = default_strategies()
                .into_iter()
                .find(|s| s.id == strat_id)
                .expect("strategy exists");
            let fakes = PrebuiltFakes::from_strategy(&strat);
            let mut arena = DesyncArena::new();
            let outcome = apply_tcp_desync_into(
                &pkt,
                &parsed,
                &strat,
                &fakes,
                Some(&tls),
                None,
                Some(12),
                None,
                true,
                false,
                &mut arena,
            )
            .expect("ipv6 desync succeeded");
            assert!(outcome.packet_count >= 4);

            let mut reassembled = vec![0u8; ch.len()];
            let mut written = vec![false; ch.len()];
            let mut saw_badts_decoy = false;
            for &entry in &arena.entries {
                let seg = arena.packet_slice(entry);
                let sp = parse_packet(seg).expect("valid ipv6 segment");
                assert_eq!(sp.ip_version, 6);
                let tsval = u32::from_be_bytes([seg[64], seg[65], seg[66], seg[67]]);
                if tsval != 2_000_000 {
                    saw_badts_decoy = true;
                    continue;
                }
                let TransportKind::Tcp { seq, .. } = sp.transport else {
                    panic!("expected tcp");
                };
                let pl = &seg[sp.payload_offset..sp.payload_offset + sp.payload_len];
                for (i, &b) in pl.iter().enumerate() {
                    let rel = seq.wrapping_add(i as u32).wrapping_sub(base_seq) as i32;
                    if rel >= 0 && (rel as usize) < ch.len() {
                        reassembled[rel as usize] = b;
                        written[rel as usize] = true;
                    }
                }
            }
            assert!(saw_badts_decoy, "{strat_id} must emit BadTs decoys on IPv6");
            assert!(written.iter().all(|&w| w), "{strat_id} IPv6 real segments must cover 100%");
            assert_eq!(reassembled, ch, "{strat_id} IPv6 reassembly mismatch");
        }
    }

    #[test]
    fn syndata_attaches_decoy_payload_only_to_pure_syn() {
        let syn_pkt = make_ipv6_tcp_ts_pkt(12345, 0, &[], crate::engine::packet::TCP_FLAG_SYN);
        let parsed = parse_packet(&syn_pkt).expect("valid syn");
        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-syndata")
            .expect("syndata strategy exists");
        assert!(strat.syndata_enabled);
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let cnt = apply_tcp_syndata_into(&syn_pkt, &parsed, &strat, &fakes, &mut arena)
            .expect("syndata should build packet");
        assert_eq!(cnt, 1);
        let out = arena.packet_slice(arena.entries[0]);
        let sp = parse_packet(out).expect("valid syndata packet");
        assert_eq!(sp.ip_version, 6);
        assert!(sp.payload_len >= 5 && sp.payload_len <= 32);

        let syn_ack = make_ipv6_tcp_ts_pkt(
            12345,
            1,
            &[],
            crate::engine::packet::TCP_FLAG_SYN | TCP_FLAG_ACK,
        );
        let p2 = parse_packet(&syn_ack).unwrap();
        assert!(apply_tcp_syndata_into(&syn_ack, &p2, &strat, &fakes, &mut arena).is_none());
    }

    #[test]
    fn ipv6_and_mobile_mss_cap_prevents_oversized_segments() {
        let mut ch = build_fake_tls_client_hello("rr1---sn.googlevideo.com");
        ch.resize(2100, 0x33);
        let pkt_v6 = make_ipv6_tcp_ts_pkt(10_000, 20_000, &ch, TCP_FLAG_PSH | TCP_FLAG_ACK);
        let parsed_v6 = parse_packet(&pkt_v6).unwrap();
        let tls = parse_tls_client_hello(&ch).unwrap();
        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-multisplit")
            .unwrap();
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();

        apply_tcp_desync_into(
            &pkt_v6,
            &parsed_v6,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(10),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("ipv6 multisplit");
        for &e in &arena.entries {
            let slice = arena.packet_slice(e);
            assert!(
                slice.len() <= 1280,
                "IPv6 segment {}B exceeded RFC 8200 1280B minimum MTU!",
                slice.len()
            );
        }

        // Mobile LTE IPv4 with MSS=1320 (32B TCP header -> max payload 1308B)
        let pkt_v4 = make_ipv4_tcp_ts_pkt(10_000, 20_000, &ch);
        let parsed_v4 = parse_packet(&pkt_v4).unwrap();
        apply_tcp_desync_into(
            &pkt_v4,
            &parsed_v4,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(10),
            Some(1320),
            true,
            false,
            &mut arena,
        )
        .expect("mobile mss multisplit");
        for &e in &arena.entries {
            let slice = arena.packet_slice(e);
            assert!(
                slice.len() <= 1360,
                "Mobile IPv4 segment {}B exceeded MSS=1320 envelope!",
                slice.len()
            );
        }
    }

    #[test]
    fn md5sig_compacts_nops_on_44_byte_tcp_header_instead_of_dropping_decoys() {
        let ch = build_fake_tls_client_hello("discord.com");
        // Build IPv4 TCP packet with 44B TCP header: 20B base + 24B options (NOPs + TS + SACK)
        let tcp_hdr_len = 44usize;
        let total = 20 + tcp_hdr_len + ch.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 2]);
        pkt[16..20].copy_from_slice(&[162, 159, 135, 232]);
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&2000u32.to_be_bytes());
        pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
        pkt[33] = TCP_FLAG_PSH | TCP_FLAG_ACK;
        // 24B TCP options: 4B NOP + 10B Timestamps + 10B SACK
        pkt[40..44].copy_from_slice(&[1, 1, 1, 1]);
        pkt[44..54].copy_from_slice(&[8, 10, 0, 0, 10, 0, 0, 0, 5, 0]);
        pkt[54..64].copy_from_slice(&[5, 10, 0, 0, 0, 1, 0, 0, 0, 2]);
        pkt[64..].copy_from_slice(&ch);
        recalc_checksums(&mut pkt, false);

        let parsed = parse_packet(&pkt).unwrap();
        let mut out = Vec::new();
        let len = build_tcp_segment_into(
            &pkt,
            &parsed,
            b"fake",
            TcpSegmentOpts {
                add_md5sig: true,
                bad_ts: true,
                ..Default::default()
            },
            &mut out,
        )
        .expect("NOP compaction must allow MD5SIG to fit within 60B TCP header");
        let sp = parse_packet(&out[..len]).unwrap();
        assert!(crate::engine::packet::packet_has_tcp_md5_or_ao(&out[..len], &sp));
    }

    #[test]
    fn nofake4_quic_upgrade_and_udplen_work_as_expected() {
        let ch = build_fake_tls_client_hello("rr1---sn-example.googlevideo.com");
        let pkt = make_ipv4_tcp_ts_pkt(10_000, 20_000, &ch);
        let parsed = parse_packet(&pkt).unwrap();
        let tls = parse_tls_client_hello(&ch).unwrap();

        let mut strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fakedsplit-tcp")
            .unwrap();
        strat.nofake4 = true;
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let out = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            None,
            true,
            false,
            &mut arena,
        )
        .unwrap();
        // Without nofake4 it was 12; with nofake4 it must skip the trailing fake -> 11
        assert_eq!(out.packet_count, 11);

        // QUIC upgrade decoy test
        let quic_v1 = crate::engine::proto::build_fake_quic_initial();
        let mut upg = Vec::new();
        assert!(build_quic_upgrade_decoy(&quic_v1, &mut upg));
        assert_eq!(upg.len(), 1200);
        assert_eq!(&upg[..5], &[0xd0, 0x6b, 0x33, 0x43, 0xcf]);
        assert_eq!(upg[5], quic_v1[5]); // preserved DCID length
        assert_eq!(&upg[6..6 + quic_v1[5] as usize], &quic_v1[6..6 + quic_v1[5] as usize]);

        // udplen test: pads 1200B QUIC Initial by +32B (1232B), never pads 74B Discord Voice
        let mut udp_quic = vec![0u8; 28 + 1200];
        udp_quic[0] = 0x45;
        udp_quic[2..4].copy_from_slice(&((28 + 1200) as u16).to_be_bytes());
        udp_quic[8] = 64;
        udp_quic[9] = 17;
        udp_quic[12..16].copy_from_slice(&[192, 168, 1, 2]);
        udp_quic[16..20].copy_from_slice(&[142, 250, 74, 14]);
        udp_quic[20..22].copy_from_slice(&50000u16.to_be_bytes());
        udp_quic[22..24].copy_from_slice(&443u16.to_be_bytes());
        udp_quic[24..26].copy_from_slice(&((8 + 1200) as u16).to_be_bytes());
        udp_quic[28..28 + 1200].copy_from_slice(&quic_v1);
        let up = parse_packet(&udp_quic).unwrap();
        let mut pad_pl = Vec::new();
        let mut pad_out = Vec::new();
        let padded_len = build_udplen_padded_into(&udp_quic, &up, 32, &mut pad_pl, &mut pad_out)
            .expect("QUIC Initial 1200B must pad by +32B");
        assert_eq!(padded_len, 28 + 1232);

        let mut udp_voice = vec![0u8; 28 + 74];
        udp_voice[0] = 0x45;
        udp_voice[2..4].copy_from_slice(&((28 + 74) as u16).to_be_bytes());
        udp_voice[8] = 64;
        udp_voice[9] = 17;
        udp_voice[12..16].copy_from_slice(&[192, 168, 1, 2]);
        udp_voice[16..20].copy_from_slice(&[66, 22, 196, 1]);
        udp_voice[20..22].copy_from_slice(&50001u16.to_be_bytes());
        udp_voice[22..24].copy_from_slice(&50002u16.to_be_bytes());
        udp_voice[24..26].copy_from_slice(&((8 + 74) as u16).to_be_bytes());
        let vp = parse_packet(&udp_voice).unwrap();
        assert!(
            build_udplen_padded_into(&udp_voice, &vp, 32, &mut pad_pl, &mut pad_out).is_none(),
            "74B Discord Voice packet must never be padded"
        );
    }

    #[test]
    fn pq_reassembled_client_hello_works_with_hostfakesplit_and_fakeddisorder_seqovl() {
        // Simulate a 2000B Post-Quantum ML-KEM ClientHello split across 2 TCP segments
        let mut ch = build_fake_tls_client_hello("rr2---sn-pq.googlevideo.com");
        ch.resize(2000, 0x5A);
        let seg1_pkt = make_ipv4_tcp_ts_pkt(50_000, 70_000, &ch[..1400]);
        let seg1_parsed = parse_packet(&seg1_pkt).unwrap();
        let tls = parse_tls_client_hello(&ch).unwrap();

        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-hostfakesplit")
            .unwrap();
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        apply_tcp_desync_reassembled_into(
            &seg1_pkt,
            &seg1_parsed,
            &ch,
            &strat,
            &fakes,
            Some(&tls),
            Some(9),
            Some(1340),
            true,
            false,
            &mut arena,
        )
        .expect("reassembled PQ HostFakeSplit must succeed");

        let mut real = vec![0u8; ch.len()];
        let mut covered = vec![false; ch.len()];
        for &e in &arena.entries {
            let slice = arena.packet_slice(e);
            assert!(slice.len() <= 1380, "segment {}B exceeded mobile MSS", slice.len());
            let tsval = u32::from_be_bytes([slice[44], slice[45], slice[46], slice[47]]);
            if tsval != 1_000_000 {
                continue;
            }
            let sp = parse_packet(slice).unwrap();
            let TransportKind::Tcp { seq, .. } = sp.transport else {
                panic!("tcp");
            };
            let pl = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
            for (i, &b) in pl.iter().enumerate() {
                let rel = seq.wrapping_add(i as u32).wrapping_sub(50_000) as usize;
                if rel < ch.len() {
                    real[rel] = b;
                    covered[rel] = true;
                }
            }
        }
        assert!(covered.iter().all(|&c| c));
        assert_eq!(real, ch);

        // Verify FakedDisorder + seqovl < split_pos overlaps slice 1 without underflowing below base_seq
        let mut fd_strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fakeddisorder-ts")
            .unwrap();
        fd_strat.split_positions = vec!["10".to_string()];
        fd_strat.seqovl_len = 6; // strictly < split_pos=10
        let fd_fakes = PrebuiltFakes::from_strategy(&fd_strat);
        let small_ch = build_fake_tls_client_hello("discord.com");
        let small_pkt = make_ipv4_tcp_ts_pkt(80_000, 90_000, &small_ch);
        let small_parsed = parse_packet(&small_pkt).unwrap();
        let small_tls = parse_tls_client_hello(&small_ch).unwrap();
        apply_tcp_desync_into(
            &small_pkt,
            &small_parsed,
            &fd_strat,
            &fd_fakes,
            Some(&small_tls),
            None,
            Some(8),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("fakeddisorder seqovl");

        for &e in &arena.entries {
            let slice = arena.packet_slice(e);
            let tsval = u32::from_be_bytes([slice[44], slice[45], slice[46], slice[47]]);
            if tsval != 1_000_000 {
                continue;
            }
            let sp = parse_packet(slice).unwrap();
            let TransportKind::Tcp { seq, .. } = sp.transport else {
                panic!("tcp");
            };
            assert!(
                seq >= 80_000,
                "FakedDisorder seqovl must never underflow below base_seq (got {seq})"
            );
        }
    }

    #[test]
    fn all_builtin_strategies_reassemble_cleanly_across_ipv4_ipv6_no_ts_and_mobile_mss() {
        let ch = build_fake_tls_client_hello("rr1---sn-check.googlevideo.com");
        let tls = parse_tls_client_hello(&ch).unwrap();
        let pkt_v4_ts = make_ipv4_tcp_ts_pkt(100_000, 200_000, &ch);
        let parsed_v4_ts = parse_packet(&pkt_v4_ts).unwrap();

        // Plain 20B TCP header without TCP Timestamps option (BadTs fallback)
        let mut pkt_v4_nots = vec![0u8; 40 + ch.len()];
        pkt_v4_nots[0] = 0x45;
        let pkt_v4_nots_len = (40 + ch.len()) as u16;
        pkt_v4_nots[2..4].copy_from_slice(&pkt_v4_nots_len.to_be_bytes());
        pkt_v4_nots[8] = 64;
        pkt_v4_nots[9] = 6;
        pkt_v4_nots[12..16].copy_from_slice(&[192, 168, 1, 2]);
        pkt_v4_nots[16..20].copy_from_slice(&[142, 250, 74, 14]);
        pkt_v4_nots[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt_v4_nots[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt_v4_nots[24..28].copy_from_slice(&100_000u32.to_be_bytes());
        pkt_v4_nots[28..32].copy_from_slice(&200_000u32.to_be_bytes());
        pkt_v4_nots[32] = 0x50;
        pkt_v4_nots[33] = 0x18;
        pkt_v4_nots[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt_v4_nots[40..].copy_from_slice(&ch);
        let parsed_v4_nots = parse_packet(&pkt_v4_nots).unwrap();

        // IPv6 with TCP Timestamps
        let mut pkt_v6 = vec![0u8; 40 + 32 + ch.len()];
        pkt_v6[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
        pkt_v6[4..6].copy_from_slice(&((32 + ch.len()) as u16).to_be_bytes());
        pkt_v6[6] = 6;
        pkt_v6[7] = 64;
        pkt_v6[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt_v6[24..40].copy_from_slice(&[0x2a, 0x00, 0x14, 0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt_v6[40..42].copy_from_slice(&51234u16.to_be_bytes());
        pkt_v6[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt_v6[44..48].copy_from_slice(&100_000u32.to_be_bytes());
        pkt_v6[48..52].copy_from_slice(&200_000u32.to_be_bytes());
        pkt_v6[52] = 0x80; // 32B TCP header
        pkt_v6[53] = 0x18;
        pkt_v6[54..56].copy_from_slice(&64240u16.to_be_bytes());
        pkt_v6[60..72].copy_from_slice(&[1, 1, 8, 10, 0, 0x0F, 0x42, 0x40, 0, 0, 0, 1]);
        pkt_v6[72..].copy_from_slice(&ch);
        let parsed_v6 = parse_packet(&pkt_v6).unwrap();

        let mut arena = DesyncArena::new();
        for strat in default_strategies() {
            let fakes = PrebuiltFakes::from_strategy(&strat);
            for (label, pkt, parsed, hops, mss, allow_tlsrec) in [
                ("v4_ts", &pkt_v4_ts, &parsed_v4_ts, Some(8u8), Some(1340u16), strat.tcp_method.uses_tlsrec()),
                ("v4_close_host", &pkt_v4_ts, &parsed_v4_ts, Some(2u8), Some(1280u16), strat.tcp_method.uses_tlsrec()),
                ("v4_no_ts", &pkt_v4_nots, &parsed_v4_nots, Some(8u8), Some(1340u16), strat.tcp_method.uses_tlsrec()),
                ("v6_ts", &pkt_v6, &parsed_v6, Some(8u8), Some(1220u16), strat.tcp_method.uses_tlsrec()),
            ] {
                let outcome = apply_tcp_desync_into(
                    pkt,
                    parsed,
                    &strat,
                    &fakes,
                    Some(&tls),
                    None,
                    hops,
                    mss,
                    true,
                    allow_tlsrec,
                    &mut arena,
                )
                .unwrap_or_else(|| panic!("strategy {} failed on {}", strat.id, label));
                assert!(outcome.packet_count > 0, "{} produced 0 packets on {}", strat.id, label);

                if outcome.tlsrec_shift.is_some() {
                    continue; // TLSRec intentionally inserts +5B TLS record header (tested separately)
                }

                let mut real = vec![0u8; ch.len()];
                let mut covered = vec![false; ch.len()];
                for &e in &arena.entries {
                    let slice = arena.packet_slice(e);
                    if parsed.ip_version == 6 {
                        assert!(
                            slice.len() <= 1280,
                            "{} emitted oversized {}B IPv6 segment on {}",
                            strat.id,
                            slice.len(),
                            label
                        );
                    }
                    let sp = parse_packet(slice).expect("valid emitted IP/TCP packet");
                    let TransportKind::Tcp { seq, ack, header_len, .. } = sp.transport else {
                        panic!("tcp");
                    };
                    // Detect whether this segment is a fooled decoy that the server will discard
                    let is_bad_ts = parsed.ip_version == 4
                        && label != "v4_no_ts"
                        && slice.len() >= 48
                        && header_len >= 32
                        && u32::from_be_bytes([slice[44], slice[45], slice[46], slice[47]]) != 1_000_000;
                    let is_bad_ts_v6 = parsed.ip_version == 6
                        && slice.len() >= 68
                        && header_len >= 32
                        && u32::from_be_bytes([slice[64], slice[65], slice[66], slice[67]]) != 1_000_000;
                    let is_md5 = crate::engine::packet::packet_has_tcp_md5_or_ao(slice, &sp);
                    let is_low_ttl = hops.is_some_and(|h| sp.ttl < h);
                    let is_bad_ack = ack != 200_000;
                    let is_fooled_fake = e.keep_bad_checksum || is_bad_ts || is_bad_ts_v6 || is_md5 || is_low_ttl || is_bad_ack;
                    if is_fooled_fake {
                        continue;
                    }
                    let pl = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
                    for (i, &b) in pl.iter().enumerate() {
                        let rel = seq.wrapping_add(i as u32).wrapping_sub(100_000) as usize;
                        if rel < ch.len() {
                            // Never overwrite an already-written real byte with a different byte
                            // (unless FakedDisorder/seqovl where slice 0 cleanly overwrites earlier bytes).
                            real[rel] = b;
                            covered[rel] = true;
                        }
                    }
                }
                assert!(
                    covered.iter().all(|&c| c),
                    "strategy {} left uncovered bytes on {}",
                    strat.id,
                    label
                );
                assert_eq!(
                    real, ch,
                    "strategy {} corrupted ClientHello payload on {}",
                    strat.id, label
                );
            }
        }
    }

    #[test]
    fn datanoack_and_stun_precursor_emit_expected_decoys_without_corrupting_real_segments() {
        let ch = build_fake_tls_client_hello("discord.com");
        let pkt = make_ipv4_tcp_ts_pkt(20_000, 30_000, &ch);
        let parsed = parse_packet(&pkt).unwrap();
        let tls = parse_tls_client_hello(&ch).unwrap();

        let mut strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-fakedsplit-tcp")
            .unwrap();
        strat.tcp_method = TcpDesyncMethod::FakeMultiSplit;
        strat.split_positions = vec!["1".to_string(), "host+1".to_string()];
        strat.fooling = vec![FoolingMode::DataNoAck];
        strat.fake_repeats = 3;
        strat.send_precursor_stun = true;

        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let out = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            None,
            true,
            false,
            &mut arena,
        )
        .expect("desync outcome");

        assert_eq!(out.packet_count, 2 + 3 + 3);
        let mut stun_seen = 0usize;
        let mut real_bytes = Vec::new();
        for &entry in &arena.entries {
            let slice = arena.packet_slice(entry);
            let sp = parse_packet(slice).unwrap();
            let TransportKind::Tcp { flags, .. } = sp.transport else {
                panic!("tcp expected");
            };
            let pl = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
            if (flags & TCP_FLAG_ACK) == 0 {
                if pl.len() == 100 && pl[4..8] == [0x21, 0x12, 0xA4, 0x42] {
                    stun_seen += 1;
                }
            } else {
                real_bytes.extend_from_slice(pl);
            }
        }
        assert_eq!(stun_seen, 2);
        assert_eq!(real_bytes, ch);
    }

    #[test]
    fn cloned_client_hello_fake_swaps_sni_and_preserves_valid_tls() {
        let orig = build_fake_tls_client_hello("www.youtube.com");
        let mut cloned_short = Vec::new();
        assert!(fill_cloned_tls_client_hello(
            &orig,
            "ya.ru",
            0x1234_5678,
            true,
            &mut cloned_short,
        ));
        let info_short = crate::engine::proto::parse_tls_client_hello(&cloned_short).expect("valid short cloned CH");
        assert_eq!(info_short.sni, "ya.ru");
        assert_ne!(&cloned_short[11..43], &orig[11..43]);

        let mut cloned_long = Vec::new();
        assert!(fill_cloned_tls_client_hello(
            &orig,
            "static.yastatic.net",
            0x8765_4321,
            false,
            &mut cloned_long,
        ));
        let info_long = crate::engine::proto::parse_tls_client_hello(&cloned_long).expect("valid long cloned CH");
        assert_eq!(info_long.sni, "static.yastatic.net");
    }

    #[test]
    fn fake_stutter_and_tcpseg_reassemble_cleanly() {
        let ch = build_fake_tls_client_hello("www.youtube.com");
        let tls = crate::engine::proto::parse_tls_client_hello(&ch).unwrap();
        let pkt = make_ipv4_tcp_ts_pkt(100_000, 200_000, &ch);
        let parsed = parse_packet(&pkt).unwrap();

        let mut strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-multisplit")
            .unwrap();
        strat.split_positions = vec!["1".into(), "host".into(), "midsld".into(), "endhost-1".into()];
        strat.fooling = vec![FoolingMode::DataNoAck];
        strat.fake_stutter = true;
        strat.tcpseg_repeats = 4;

        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let out = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            Some(1340),
            true,
            false,
            &mut arena,
        )
        .expect("desync outcome");
        assert!(out.packet_count >= 4 + 5 * 2);

        let mut reassembled = vec![0u8; ch.len()];
        let mut covered = vec![false; ch.len()];
        let mut stutter_fakes = 0usize;
        for &entry in &arena.entries {
            let slice = arena.packet_slice(entry);
            let sp = parse_packet(slice).unwrap();
            let TransportKind::Tcp { seq, flags, .. } = sp.transport else {
                panic!("tcp");
            };
            if (flags & TCP_FLAG_ACK) == 0 {
                stutter_fakes += 1;
                continue;
            }
            let pl = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
            let rel = seq.wrapping_sub(100_000) as usize;
            for (i, &b) in pl.iter().enumerate() {
                reassembled[rel + i] = b;
                covered[rel + i] = true;
            }
        }
        assert!(stutter_fakes >= 5);
        assert!(covered.iter().all(|&c| c));
        assert_eq!(reassembled, ch);
    }

    #[test]
    fn oob_split_inserts_single_urgent_byte_and_shifts_seq_by_one() {
        let ch = build_fake_tls_client_hello("www.youtube.com");
        let tls = crate::engine::proto::parse_tls_client_hello(&ch).unwrap();
        let pkt = make_ipv4_tcp_ts_pkt(100_000, 200_000, &ch);
        let parsed = parse_packet(&pkt).unwrap();

        let strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-oob")
            .expect("ow-oob strategy");
        let fakes = PrebuiltFakes::from_strategy(&strat);
        let mut arena = DesyncArena::new();
        let out = apply_tcp_desync_into(
            &pkt,
            &parsed,
            &strat,
            &fakes,
            Some(&tls),
            None,
            Some(8),
            Some(1340),
            true,
            true,
            &mut arena,
        )
        .expect("oob outcome");

        let shift = out.tlsrec_shift.expect("oob must return +1 seq shift");
        assert_eq!(shift.delta, 1);
        assert_eq!(shift.insert_seq, 100_000 + tls.midsld_offset as u32);
        assert_eq!(shift.ch_end_orig, 100_000 + ch.len() as u32);
        assert_eq!(
            shift.translate_outbound_seq(100_000 + ch.len() as u32),
            Some(100_000 + ch.len() as u32 + 1)
        );
        assert_eq!(
            shift.translate_inbound_ack(100_000 + ch.len() as u32 + 1),
            100_000 + ch.len() as u32
        );

        let mut urg_segments = 0usize;
        let mut wire_bytes = Vec::new();
        for &entry in &arena.entries {
            let slice = arena.packet_slice(entry);
            let sp = parse_packet(slice).unwrap();
            let TransportKind::Tcp { flags, .. } = sp.transport else {
                panic!("tcp");
            };
            if (flags & crate::engine::packet::TCP_FLAG_URG) != 0 {
                urg_segments += 1;
                let urp = u16::from_be_bytes([
                    slice[sp.ip_header_len + 18],
                    slice[sp.ip_header_len + 19],
                ]);
                assert_eq!(urp as usize, tls.midsld_offset + 1);
            }
            wire_bytes.extend_from_slice(&slice[sp.payload_offset..sp.payload_offset + sp.payload_len]);
        }
        assert_eq!(urg_segments, 1);
        assert_eq!(wire_bytes.len(), ch.len() + 1);
        assert_eq!(&wire_bytes[..tls.midsld_offset], &ch[..tls.midsld_offset]);
        assert_eq!(wire_bytes[tls.midsld_offset], 0x00);
        assert_eq!(&wire_bytes[tls.midsld_offset + 1..], &ch[tls.midsld_offset..]);
    }

    #[test]
    fn all_default_strategies_reassemble_tls13_hrr_ccs_client_hello_cleanly() {
        let ch = build_fake_tls_client_hello("rr3---sn-example.googlevideo.com");
        let mut hrr = Vec::with_capacity(6 + ch.len());
        hrr.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        hrr.extend_from_slice(&ch);
        let tls = crate::engine::proto::parse_tls_client_hello(&hrr).expect("HRR CH must parse");

        let base_seq = 500_000u32;
        let base_ack = 90_000u32;
        let pkt = make_ipv4_tcp_ts_pkt(base_seq, base_ack, &hrr);
        let parsed = parse_packet(&pkt).unwrap();

        let mut arena = DesyncArena::new();
        for strat in default_strategies() {
            let fakes = PrebuiltFakes::from_strategy(&strat);
            // Note: on a post-HRR second ClientHello, allow_tlsrec is false if flow was already shifted
            // (and TlsRecSplit skips 0x14 anyway). Verify clean byte-for-byte reassembly on all strategies.
            let outcome = apply_tcp_desync_into(
                &pkt,
                &parsed,
                &strat,
                &fakes,
                Some(&tls),
                None,
                Some(5),
                Some(1340),
                true,
                false,
                &mut arena,
            )
            .unwrap_or_else(|| panic!("strategy {} failed on HRR CCS+CH", strat.id));
            assert!(outcome.packet_count > 0);
            assert!(outcome.tlsrec_shift.is_none());

            let mut real = vec![0u8; hrr.len()];
            let mut covered = vec![false; hrr.len()];
            for &e in &arena.entries {
                let slice = arena.packet_slice(e);
                let sp = parse_packet(slice).unwrap();
                let TransportKind::Tcp { seq, ack, header_len, flags, .. } = sp.transport else {
                    panic!("tcp");
                };
                let is_bad_ts = slice.len() >= 48
                    && header_len >= 32
                    && u32::from_be_bytes([slice[44], slice[45], slice[46], slice[47]]) != 1_000_000;
                let is_md5 = crate::engine::packet::packet_has_tcp_md5_or_ao(slice, &sp);
                let is_fooled = sp.ttl < 5
                    || ack != base_ack
                    || e.keep_bad_checksum
                    || is_bad_ts
                    || is_md5
                    || (flags & TCP_FLAG_ACK) == 0;
                if is_fooled {
                    continue;
                }
                let rel = seq.wrapping_sub(base_seq) as i32;
                let payload = &slice[sp.payload_offset..sp.payload_offset + sp.payload_len];
                for (i, &b) in payload.iter().enumerate() {
                    let dst = rel + i as i32;
                    if dst >= 0 && (dst as usize) < hrr.len() {
                        let d = dst as usize;
                        real[d] = b;
                        covered[d] = true;
                    }
                }
            }
            assert!(
                covered.iter().all(|&c| c),
                "strategy {} left uncovered bytes on HRR CCS+CH",
                strat.id
            );
            assert_eq!(
                real, hrr,
                "strategy {} corrupted HRR CCS+CH bytes",
                strat.id
            );
        }
    }

    #[test]
    fn autottl_cold_cache_without_calibrated_floor_falls_back_safely_without_raw_ttl5() {
        let ch = build_fake_tls_client_hello("rr1---sn.googlevideo.com");
        let pkt_no_ts = make_ipv4_tcp_pkt(1000, 2000, &ch);
        let parsed_no_ts = parse_packet(&pkt_no_ts).unwrap();
        let pkt_ts = make_ipv6_tcp_ts_pkt(1000, 2000, &ch, TCP_FLAG_PSH | TCP_FLAG_ACK);
        let parsed_ts = parse_packet(&pkt_ts).unwrap();

        let mut strat = default_strategies()
            .into_iter()
            .find(|s| s.id == "ow-autottl")
            .unwrap();
        strat.tspu_hop_ttl = None;

        // Without observed hops and without calibrated floor, must NOT send raw TTL=5 seq_delta=0 fakes.
        let f_no_ts = resolve_fake_fooling(&pkt_no_ts, &parsed_no_ts, &strat, None);
        assert_eq!(f_no_ts.ttl_override, None);
        assert_ne!(f_no_ts.seq_delta, 0);
        assert_ne!(f_no_ts.ack_delta, 0);

        let f_ts = resolve_fake_fooling(&pkt_ts, &parsed_ts, &strat, None);
        assert_eq!(f_ts.ttl_override, None);
        assert!(f_ts.bad_ts);
    }
}
