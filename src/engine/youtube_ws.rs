use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::engine::fast_hash::FastHashMap;
use crate::engine::packet::{
    packet_has_tcp_md5_or_ao, packet_is_ip_fragment, parse_tcp_wscale_option, read_tcp_window,
    rewrite_tcp_window_and_scale_in_place_opts, ParsedPacket, TransportKind, TCP_FLAG_ACK,
    TCP_FLAG_RST, TCP_FLAG_SYN,
};

const TCP_FLAG_FIN: u8 = 0x01;
const GOOGLEVIDEO_IP_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_GOOGLEVIDEO_IPS: usize = 2048;
const FLOW_IDLE_TTL: Duration = Duration::from_secs(120);
const WS_ACTIVE_FLOW_IDLE_TTL: Duration = Duration::from_secs(600);
const MAX_WS_FLOWS: usize = 2048;
/// Target TCP Window Scale shift (`wssize=1:6` -> 64B initial window, up to ~4 MB max window).
const WS_TARGET_SCALE: u8 = 6;

const RESET_LIMIT_PER_DEST: u8 = 8;
const RESET_PERIOD: Duration = Duration::from_secs(10);
const MAX_RESET_DESTINATIONS: usize = 256;
const RESET_RETRY_GUARD: Duration = Duration::from_secs(2);

#[inline]
pub fn is_googlevideo_domain(domain: &str) -> bool {
    let b = domain.trim().trim_end_matches('.').as_bytes();
    b.eq_ignore_ascii_case(b"googlevideo.com")
        || (b.len() > 16 && b[b.len() - 16..].eq_ignore_ascii_case(b".googlevideo.com"))
}

#[derive(Debug, Clone, Copy)]
struct WsFlowEntry {
    syn_seq: u32,
    multiplier: u32,
    wssize_applied: bool,
    scaling_negotiated: bool,
    past_cutoff: bool,
    ch_seen_seq: Option<u32>,
    reset_sent_at: Option<Instant>,
    reset_failed: bool,
    updated_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct ResetBudgetEntry {
    window_start: Instant,
    count: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientHelloWsAction {
    /// No special WS action needed (not googlevideo, or already handled cleanly).
    Continue,
    /// Cold IP cache: SYN went out without wssize; send bidirectional RST and drop this ClientHello
    /// so the client reconnects immediately with wssize active from SYN.
    ResetAndDrop,
}

/// Per-flow TCP window size adjustment and scaling compensation,
/// scoped to `googlevideo.com` TCP/443 connections.
pub struct YoutubeWsManager {
    googlevideo_ips: FastHashMap<IpAddr, Instant>,
    flows: FastHashMap<(IpAddr, u16, u16), WsFlowEntry>,
    reset_budgets: FastHashMap<(IpAddr, u16), ResetBudgetEntry>,
}

impl Default for YoutubeWsManager {
    fn default() -> Self {
        Self::new()
    }
}

impl YoutubeWsManager {
    pub fn new() -> Self {
        Self {
            googlevideo_ips: FastHashMap::default(),
            flows: FastHashMap::default(),
            reset_budgets: FastHashMap::default(),
        }
    }

    pub fn clear(&mut self) {
        self.googlevideo_ips.clear();
        self.flows.clear();
        self.reset_budgets.clear();
    }

    pub fn record_googlevideo_ip(&mut self, ip: IpAddr) {
        self.record_googlevideo_ip_at(ip, Instant::now());
    }

    fn record_googlevideo_ip_at(&mut self, ip: IpAddr, now: Instant) {
        if self.googlevideo_ips.len() >= MAX_GOOGLEVIDEO_IPS {
            self.googlevideo_ips
                .retain(|_, ts| now.duration_since(*ts) < GOOGLEVIDEO_IP_TTL);
            if self.googlevideo_ips.len() >= MAX_GOOGLEVIDEO_IPS {
                self.googlevideo_ips.clear();
            }
        }
        self.googlevideo_ips.insert(ip, now);
    }

    #[inline]
    fn is_googlevideo_ip_at(&mut self, ip: IpAddr, now: Instant) -> bool {
        if let Some(&ts) = self.googlevideo_ips.get(&ip) {
            if now.duration_since(ts) < GOOGLEVIDEO_IP_TTL {
                return true;
            }
            self.googlevideo_ips.remove(&ip);
        }
        false
    }

    pub fn remove_flow(&mut self, flow_key: (IpAddr, u16, u16)) {
        self.flows.remove(&flow_key);
    }

    /// Called on every inbound TCP SYN-ACK from port 443 (from `inbound_sniff_loop`).
    /// Records whether the server negotiated TCP Window Scaling for a tracked `wssize` flow.
    pub fn on_inbound_syn_ack(&mut self, pkt: &[u8], parsed: &ParsedPacket) {
        self.on_inbound_syn_ack_at(pkt, parsed, Instant::now());
    }

    fn on_inbound_syn_ack_at(&mut self, pkt: &[u8], parsed: &ParsedPacket, now: Instant) {
        let TransportKind::Tcp {
            src_port,
            dst_port,
            ack,
            flags,
            ..
        } = parsed.transport
        else {
            return;
        };
        if src_port != 443
            || (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST))
                != (TCP_FLAG_SYN | TCP_FLAG_ACK)
            || packet_is_ip_fragment(pkt)
            || packet_has_tcp_md5_or_ao(pkt, parsed)
        {
            return;
        }
        let flow_key = (parsed.src_ip, dst_port, src_port);
        if let Some(entry) = self.flows.get_mut(&flow_key) {
            if entry.wssize_applied && ack == entry.syn_seq.wrapping_add(1) {
                let server_scale = parse_tcp_wscale_option(pkt, parsed);
                entry.scaling_negotiated = server_scale.is_some();
                entry.updated_at = now;
                if !entry.scaling_negotiated {
                    self.flows.remove(&flow_key);
                }
            }
        }
    }

    /// Called on outbound TCP/443 packets BEFORE normal desync:
    /// 1) Pure SYN to a known `googlevideo.com` IP -> rewrites `wsize=1, scale=WS_TARGET_SCALE`
    ///    (clamped to client's shift) and records multiplier `2^(shift - target_scale)`.
    /// 2) Pre-cutoff empty ACK on an active `wssize` flow -> keeps `wsize=1`.
    /// 3) Post-cutoff ACK on a compensated `wssize` flow -> multiplies `th_win` by `multiplier`
    ///    (clamped to 65535) so full video download throughput is preserved.
    ///
    /// Returns `true` if `pkt` was modified in-place.
    #[cfg(test)]
    pub fn process_outbound_tcp_in_place(
        &mut self,
        pkt: &mut [u8],
        parsed: &ParsedPacket,
        force_pre_cutoff: bool,
    ) -> bool {
        self.process_outbound_tcp_in_place_opts(pkt, parsed, force_pre_cutoff, true)
    }

    pub fn process_outbound_tcp_in_place_opts(
        &mut self,
        pkt: &mut [u8],
        parsed: &ParsedPacket,
        force_pre_cutoff: bool,
        recalc_csum: bool,
    ) -> bool {
        self.process_outbound_tcp_in_place_at(
            pkt,
            parsed,
            force_pre_cutoff,
            recalc_csum,
            Instant::now(),
        )
    }

    fn process_outbound_tcp_in_place_at(
        &mut self,
        pkt: &mut [u8],
        parsed: &ParsedPacket,
        force_pre_cutoff: bool,
        recalc_csum: bool,
        now: Instant,
    ) -> bool {
        let TransportKind::Tcp {
            src_port,
            dst_port,
            seq,
            flags,
            ..
        } = parsed.transport
        else {
            return false;
        };
        if dst_port != 443 || packet_is_ip_fragment(pkt) {
            return false;
        }

        let core_flags = flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST);
        let flow_key = (parsed.dst_ip, src_port, dst_port);

        if core_flags == TCP_FLAG_SYN {
            if parsed.payload_len > 0 || packet_has_tcp_md5_or_ao(pkt, parsed) {
                self.flows.remove(&flow_key);
                return false;
            }
            if !self.is_googlevideo_ip_at(parsed.dst_ip, now) {
                // Record that SYN went out before this IP was known to be googlevideo.com
                // so a cold-cache first retry can fire if ClientHello reveals googlevideo.com.
                self.insert_flow(
                    flow_key,
                    WsFlowEntry {
                        syn_seq: seq,
                        multiplier: 1,
                        wssize_applied: false,
                        scaling_negotiated: false,
                        past_cutoff: false,
                        ch_seen_seq: None,
                        reset_sent_at: None,
                        reset_failed: false,
                        updated_at: now,
                    },
                    now,
                );
                return false;
            }

            let orig_shift = parse_tcp_wscale_option(pkt, parsed);
            let target_scale = orig_shift
                .map(|s| s.min(WS_TARGET_SCALE))
                .unwrap_or(WS_TARGET_SCALE);
            let multiplier = match orig_shift {
                Some(shift) if shift > target_scale => 1u32 << (shift - target_scale),
                _ => 1,
            };
            let modified = rewrite_tcp_window_and_scale_in_place_opts(
                pkt,
                parsed,
                Some(1),
                Some(target_scale),
                recalc_csum,
            );
            self.insert_flow(
                flow_key,
                WsFlowEntry {
                    syn_seq: seq,
                    multiplier,
                    wssize_applied: true,
                    scaling_negotiated: false,
                    past_cutoff: false,
                    ch_seen_seq: None,
                    reset_sent_at: None,
                    reset_failed: false,
                    updated_at: now,
                },
                now,
            );
            return modified;
        }

        let Some(entry) = self.flows.get_mut(&flow_key) else {
            return false;
        };
        if !entry.wssize_applied {
            return false;
        }

        let is_hrr_ch_start = entry.past_cutoff
            && parsed.payload_len >= 43
            && crate::engine::proto::is_tls_client_hello_start(
                &pkt[parsed.payload_offset..parsed.payload_offset + parsed.payload_len],
            );

        if force_pre_cutoff || !entry.past_cutoff || is_hrr_ch_start {
            if parsed.payload_len > 0 {
                if !packet_has_tcp_md5_or_ao(pkt, parsed) {
                    entry.past_cutoff = true;
                    if entry.ch_seen_seq.is_none() || is_hrr_ch_start {
                        entry.ch_seen_seq = Some(seq);
                    }
                    entry.updated_at = now;
                    return rewrite_tcp_window_and_scale_in_place_opts(
                        pkt,
                        parsed,
                        Some(1),
                        None,
                        recalc_csum,
                    );
                }
                return false;
            }
            if (core_flags & (TCP_FLAG_ACK | TCP_FLAG_SYN | TCP_FLAG_RST)) == TCP_FLAG_ACK
                && !packet_has_tcp_md5_or_ao(pkt, parsed)
            {
                entry.updated_at = now;
                return rewrite_tcp_window_and_scale_in_place_opts(
                    pkt,
                    parsed,
                    Some(1),
                    None,
                    recalc_csum,
                );
            }
            return false;
        }

        if !entry.scaling_negotiated
            || entry.multiplier <= 1
            || (core_flags & (TCP_FLAG_ACK | TCP_FLAG_SYN | TCP_FLAG_RST)) != TCP_FLAG_ACK
        {
            return false;
        }
        let Some(cur_win) = read_tcp_window(pkt, parsed) else {
            return false;
        };
        if cur_win == 0 || cur_win == 65535 || packet_has_tcp_md5_or_ao(pkt, parsed) {
            return false;
        }
        let compensated = (u32::from(cur_win).saturating_mul(entry.multiplier)).min(65535) as u16;
        if compensated != cur_win {
            entry.updated_at = now;
            return rewrite_tcp_window_and_scale_in_place_opts(
                pkt,
                parsed,
                Some(compensated),
                None,
                recalc_csum,
            );
        }
        false
    }

    /// Called when a TLS ClientHello for `domain` is seen on TCP/443.
    /// If `domain` is `googlevideo.com`:
    /// - Caches `dst_ip` for future connections.
    /// - If this connection did NOT get `wssize` at SYN (cold cache) and budget allows,
    ///   returns `ClientHelloWsAction::ResetAndDrop` so the caller sends bidirectional RST.
    pub fn on_outbound_client_hello(
        &mut self,
        pkt: &[u8],
        parsed: &ParsedPacket,
        domain: &str,
    ) -> ClientHelloWsAction {
        self.on_outbound_client_hello_at(pkt, parsed, domain, Instant::now())
    }

    fn on_outbound_client_hello_at(
        &mut self,
        pkt: &[u8],
        parsed: &ParsedPacket,
        domain: &str,
        now: Instant,
    ) -> ClientHelloWsAction {
        if !is_googlevideo_domain(domain) {
            return ClientHelloWsAction::Continue;
        }
        let TransportKind::Tcp {
            src_port,
            dst_port,
            seq,
            flags,
            ..
        } = parsed.transport
        else {
            return ClientHelloWsAction::Continue;
        };
        if dst_port != 443
            || parsed.payload_len == 0
            || (flags & (TCP_FLAG_SYN | TCP_FLAG_ACK | TCP_FLAG_FIN | TCP_FLAG_RST)) != TCP_FLAG_ACK
            || packet_is_ip_fragment(pkt)
            || packet_has_tcp_md5_or_ao(pkt, parsed)
        {
            return ClientHelloWsAction::Continue;
        }

        // Cache this IP so the immediate browser retry gets wssize right from SYN.
        self.record_googlevideo_ip_at(parsed.dst_ip, now);

        let flow_key = (parsed.dst_ip, src_port, dst_port);
        if let Some(e) = self.flows.get_mut(&flow_key) {
            if e.wssize_applied {
                // On TLS 1.3 HRR ClientHello #2 (distinct SEQ from CH #1), keep window shrunk
                // if CH #2 has not already been rewritten by process_outbound_tcp_in_place_at.
                if let Some(prev_seq) = e.ch_seen_seq {
                    if prev_seq != seq {
                        e.past_cutoff = false;
                        e.ch_seen_seq = Some(seq);
                    }
                } else {
                    e.ch_seen_seq = Some(seq);
                }
                e.updated_at = now;
                return ClientHelloWsAction::Continue;
            }
        }
        let needs_cold_reset = match self.flows.get(&flow_key) {
            Some(e) if e.wssize_applied => false,
            Some(e) if e.reset_failed => false,
            Some(e) => {
                if let Some(sent_at) = e.reset_sent_at {
                    if now.duration_since(sent_at) >= RESET_RETRY_GUARD {
                        if let Some(m) = self.flows.get_mut(&flow_key) {
                            m.reset_failed = true;
                        }
                        return ClientHelloWsAction::Continue;
                    }
                    // Already sent reset for this flow; keep dropping retransmits until closed.
                    return ClientHelloWsAction::ResetAndDrop;
                }
                true
            }
            None => false,
        };

        if !needs_cold_reset {
            return ClientHelloWsAction::Continue;
        }

        if !self.allow_reset_budget_at(parsed.dst_ip, dst_port, now) {
            return ClientHelloWsAction::Continue;
        }

        if let Some(e) = self.flows.get_mut(&flow_key) {
            e.reset_sent_at = Some(now);
            e.updated_at = now;
        }
        ClientHelloWsAction::ResetAndDrop
    }

    fn allow_reset_budget_at(&mut self, dst_ip: IpAddr, dst_port: u16, now: Instant) -> bool {
        self.reset_budgets
            .retain(|_, v| now.duration_since(v.window_start) < RESET_PERIOD);
        let key = (dst_ip, dst_port);
        if let Some(entry) = self.reset_budgets.get_mut(&key) {
            if entry.count >= RESET_LIMIT_PER_DEST {
                return false;
            }
            entry.count = entry.count.saturating_add(1);
            true
        } else {
            if self.reset_budgets.len() >= MAX_RESET_DESTINATIONS {
                return false;
            }
            self.reset_budgets.insert(
                key,
                ResetBudgetEntry {
                    window_start: now,
                    count: 1,
                },
            );
            true
        }
    }

    fn insert_flow(&mut self, key: (IpAddr, u16, u16), entry: WsFlowEntry, now: Instant) {
        if self.flows.len() >= MAX_WS_FLOWS && !self.flows.contains_key(&key) {
            self.flows.retain(|_, v| {
                let ttl = if v.wssize_applied {
                    WS_ACTIVE_FLOW_IDLE_TTL
                } else {
                    FLOW_IDLE_TTL
                };
                now.duration_since(v.updated_at) < ttl
            });
            if self.flows.len() >= MAX_WS_FLOWS {
                // Evict non-wssize tracking entries first so live googlevideo flows never lose scaling.
                self.flows.retain(|_, v| v.wssize_applied);
            }
            if self.flows.len() >= MAX_WS_FLOWS {
                // Still full of active wssize flows: evict only the oldest 25%, never clear all.
                let mut by_age: Vec<((IpAddr, u16, u16), Instant)> = self
                    .flows
                    .iter()
                    .map(|(&k, v)| (k, v.updated_at))
                    .collect();
                by_age.sort_unstable_by_key(|&(_, ts)| ts);
                let evict_n = (by_age.len() / 4).max(1);
                for (old_k, _) in by_age.into_iter().take(evict_n) {
                    self.flows.remove(&old_k);
                }
            }
        }
        self.flows.insert(key, entry);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;
    use crate::engine::packet::{parse_packet, recalc_checksums, PROTO_TCP, TCP_FLAG_PSH};

    fn make_syn_with_wscale(dst_ip: [u8; 4], src_port: u16, seq: u32, wscale: u8, win: u16) -> Vec<u8> {
        let tcp_hdr_len = 28usize; // 20B + MSS(4) + NOP(1) + WScale(3)
        let total = 20 + tcp_hdr_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 2]);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
        pkt[33] = TCP_FLAG_SYN;
        pkt[34..36].copy_from_slice(&win.to_be_bytes());
        pkt[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS=1460
        pkt[44] = 1; // NOP
        pkt[45..48].copy_from_slice(&[3, 3, wscale]);
        recalc_checksums(&mut pkt, false);
        pkt
    }

    fn make_syn_ack_with_wscale(src_ip: [u8; 4], dst_port: u16, ack: u32, wscale: Option<u8>) -> Vec<u8> {
        let tcp_hdr_len = if wscale.is_some() { 24 } else { 20 };
        let total = 20 + tcp_hdr_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 56;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&src_ip);
        pkt[16..20].copy_from_slice(&[192, 168, 1, 2]);
        pkt[20..22].copy_from_slice(&443u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&9000u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = ((tcp_hdr_len / 4) as u8) << 4;
        pkt[33] = TCP_FLAG_SYN | TCP_FLAG_ACK;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        if let Some(ws) = wscale {
            pkt[40] = 1;
            pkt[41..44].copy_from_slice(&[3, 3, ws]);
        }
        recalc_checksums(&mut pkt, false);
        pkt
    }

    fn make_ack_pkt(dst_ip: [u8; 4], src_port: u16, seq: u32, ack: u32, win: u16, payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 2]);
        pkt[16..20].copy_from_slice(&dst_ip);
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = if payload.is_empty() {
            TCP_FLAG_ACK
        } else {
            TCP_FLAG_ACK | TCP_FLAG_PSH
        };
        pkt[34..36].copy_from_slice(&win.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        recalc_checksums(&mut pkt, false);
        pkt
    }

    #[test]
    fn wssize_shrinks_syn_and_compensates_post_handshake_window_for_full_speed() {
        let mut mgr = YoutubeWsManager::new();
        let gv_ip = [173, 194, 55, 10];
        let ip_addr = IpAddr::V4(Ipv4Addr::from(gv_ip));
        mgr.record_googlevideo_ip(ip_addr);

        let mut syn = make_syn_with_wscale(gv_ip, 52000, 1000, 8, 64240);
        let syn_p = parse_packet(&syn).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut syn, &syn_p, false));
        let syn_after = parse_packet(&syn).unwrap();
        assert_eq!(read_tcp_window(&syn, &syn_after), Some(1));
        assert_eq!(parse_tcp_wscale_option(&syn, &syn_after), Some(WS_TARGET_SCALE));

        let syn_ack = make_syn_ack_with_wscale(gv_ip, 52000, 1001, Some(7));
        let sa_p = parse_packet(&syn_ack).unwrap();
        mgr.on_inbound_syn_ack(&syn_ack, &sa_p);

        let mut ch1 = make_ack_pkt(gv_ip, 52000, 1001, 9001, 512, b"\x16\x03\x01\x00\x05hello");
        let ch1_p = parse_packet(&ch1).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut ch1, &ch1_p, false));
        assert_eq!(read_tcp_window(&ch1, &ch1_p), Some(1));

        let mut ch2 = make_ack_pkt(gv_ip, 52000, 1011, 9001, 512, b"pq_cont");
        let ch2_p = parse_packet(&ch2).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut ch2, &ch2_p, true));
        assert_eq!(read_tcp_window(&ch2, &ch2_p), Some(1));
        assert_eq!(
            mgr.on_outbound_client_hello(&ch1, &ch1_p, "rr1---sn.googlevideo.com"),
            ClientHelloWsAction::Continue
        );

        let mut ack_pkt = make_ack_pkt(gv_ip, 52000, 1018, 9500, 256, &[]);
        let ack_p = parse_packet(&ack_pkt).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut ack_pkt, &ack_p, false));
        assert_eq!(read_tcp_window(&ack_pkt, &ack_p), Some(1024));

        let mut appdata = make_ack_pkt(gv_ip, 52000, 1018, 9500, 256, b"\x17\x03\x03\x00\x05h2req");
        let app_p = parse_packet(&appdata).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut appdata, &app_p, false));
        assert_eq!(read_tcp_window(&appdata, &app_p), Some(1024));

        let mut big_ack = make_ack_pkt(gv_ip, 52000, 1028, 9900, 20000, &[]);
        let big_p = parse_packet(&big_ack).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut big_ack, &big_p, false));
        assert_eq!(read_tcp_window(&big_ack, &big_p), Some(65535));

        let mut zero_ack = make_ack_pkt(gv_ip, 52000, 1028, 9900, 0, &[]);
        let zero_p = parse_packet(&zero_ack).unwrap();
        assert!(!mgr.process_outbound_tcp_in_place(&mut zero_ack, &zero_p, false));
        assert_eq!(read_tcp_window(&zero_ack, &zero_p), Some(0));
    }

    #[test]
    fn cold_cache_googlevideo_triggers_budgeted_first_retry_and_caches_ip() {
        let mut mgr = YoutubeWsManager::new();
        let gv_ip = [173, 194, 55, 22];

        let mut syn = make_syn_with_wscale(gv_ip, 53000, 2000, 8, 64240);
        let syn_p = parse_packet(&syn).unwrap();
        assert!(!mgr.process_outbound_tcp_in_place(&mut syn, &syn_p, false));

        let ch = make_ack_pkt(gv_ip, 53000, 2001, 9001, 512, b"\x16\x03\x01\x00\x05hello");
        let ch_p = parse_packet(&ch).unwrap();
        assert_eq!(
            mgr.on_outbound_client_hello(&ch, &ch_p, "rr3---sn-test.googlevideo.com"),
            ClientHelloWsAction::ResetAndDrop
        );

        let mut syn2 = make_syn_with_wscale(gv_ip, 53001, 3000, 8, 64240);
        let syn2_p = parse_packet(&syn2).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut syn2, &syn2_p, false));
        assert_eq!(read_tcp_window(&syn2, &syn2_p), Some(1));
        assert_eq!(parse_tcp_wscale_option(&syn2, &syn2_p), Some(WS_TARGET_SCALE));
    }

    #[test]
    fn wssize_keeps_window_shrunk_on_tls13_hrr_client_hello_2() {
        let mut mgr = YoutubeWsManager::new();
        let gv_ip = [173, 194, 55, 33];
        mgr.record_googlevideo_ip(IpAddr::V4(Ipv4Addr::from(gv_ip)));

        let mut syn = make_syn_with_wscale(gv_ip, 54000, 4000, 8, 64240);
        let syn_p = parse_packet(&syn).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut syn, &syn_p, false));
        let syn_ack = make_syn_ack_with_wscale(gv_ip, 54000, 4001, Some(7));
        let sa_p = parse_packet(&syn_ack).unwrap();
        mgr.on_inbound_syn_ack(&syn_ack, &sa_p);

        let ch_bytes = crate::engine::proto::build_fake_tls_client_hello("rr1---sn.googlevideo.com");
        let mut ch1 = make_ack_pkt(gv_ip, 54000, 4001, 9001, 512, &ch_bytes);
        let ch1_p = parse_packet(&ch1).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut ch1, &ch1_p, false));
        assert_eq!(read_tcp_window(&ch1, &ch1_p), Some(1));
        assert_eq!(
            mgr.on_outbound_client_hello(&ch1, &ch1_p, "rr1---sn.googlevideo.com"),
            ClientHelloWsAction::Continue
        );

        // TLS 1.3 HRR: CCS (6B) + ClientHello #2 must stay wsize=1 instead of scaling up!
        let mut hrr_payload = Vec::with_capacity(6 + ch_bytes.len());
        hrr_payload.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        hrr_payload.extend_from_slice(&ch_bytes);
        let mut ch2 = make_ack_pkt(
            gv_ip,
            54000,
            4001 + ch_bytes.len() as u32,
            9100,
            512,
            &hrr_payload,
        );
        let ch2_p = parse_packet(&ch2).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut ch2, &ch2_p, false));
        assert_eq!(read_tcp_window(&ch2, &ch2_p), Some(1));

        // Post-ServerHello ACK resumes 4x scaling (up to 4 MB window at scale=6)
        let mut post_ack = make_ack_pkt(gv_ip, 54000, 4001 + (ch_bytes.len() + hrr_payload.len()) as u32, 9500, 256, &[]);
        let post_p = parse_packet(&post_ack).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut post_ack, &post_p, false));
        assert_eq!(read_tcp_window(&post_ack, &post_p), Some(1024));
    }

    #[test]
    fn eviction_never_wipes_active_wssize_flows_under_non_gv_syn_flood() {
        let mut mgr = YoutubeWsManager::new();
        let gv_ip = [173, 194, 55, 44];
        mgr.record_googlevideo_ip(IpAddr::V4(Ipv4Addr::from(gv_ip)));

        let mut gv_syn = make_syn_with_wscale(gv_ip, 55000, 5000, 8, 64240);
        let gv_syn_p = parse_packet(&gv_syn).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut gv_syn, &gv_syn_p, false));
        let gv_sa = make_syn_ack_with_wscale(gv_ip, 55000, 5001, Some(7));
        let gv_sa_p = parse_packet(&gv_sa).unwrap();
        mgr.on_inbound_syn_ack(&gv_sa, &gv_sa_p);
        let mut ch = make_ack_pkt(gv_ip, 55000, 5001, 9001, 512, b"\x16\x03\x01\x00\x05hello");
        let ch_p = parse_packet(&ch).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut ch, &ch_p, false));

        // Flood with MAX_WS_FLOWS + 50 non-googlevideo SYNs
        for i in 0..(MAX_WS_FLOWS + 50) {
            let other_ip = [93, 184, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8];
            let mut syn = make_syn_with_wscale(other_ip, 10000 + (i as u16 % 40000), 1000, 8, 64240);
            let p = parse_packet(&syn).unwrap();
            assert!(!mgr.process_outbound_tcp_in_place(&mut syn, &p, false));
        }

        // Active googlevideo flow must still be present and compensating window
        let mut ack_pkt = make_ack_pkt(gv_ip, 55000, 5011, 9500, 256, &[]);
        let ack_p = parse_packet(&ack_pkt).unwrap();
        assert!(mgr.process_outbound_tcp_in_place(&mut ack_pkt, &ack_p, false));
        assert_eq!(read_tcp_window(&ack_pkt, &ack_p), Some(1024));
    }

    #[test]
    fn never_touches_non_googlevideo_domains() {
        assert!(is_googlevideo_domain("rr1---sn.googlevideo.com"));
        assert!(is_googlevideo_domain("googlevideo.com"));
        assert!(!is_googlevideo_domain("discord.com"));
        assert!(!is_googlevideo_domain("youtube.com"));
        assert!(!is_googlevideo_domain("evilgooglevideo.com"));
    }
}
