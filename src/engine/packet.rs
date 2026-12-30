use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;
pub const PROTO_ICMPV6: u8 = 58;

pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;
pub const TCP_FLAG_URG: u8 = 0x20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Tcp {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        header_len: usize,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedPacket {
    pub ip_version: u8,
    pub ip_header_len: usize,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub ttl: u8,
    pub transport: TransportKind,
    pub payload_offset: usize,
    pub payload_len: usize,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TcpSegmentOpts {
    pub seq_delta: i32,
    pub ack_delta: i32,
    pub ip_id_delta: u16,
    pub ip_id_zero: bool,
    pub ttl_override: Option<u8>,
    pub clear_psh: bool,
    pub clear_ack: bool,
    pub add_md5sig: bool,
    pub bad_ts: bool,
    pub tcp_ts_up: bool,
    pub bad_checksum: bool,
}

#[inline]
pub fn packet_has_tcp_timestamp(pkt: &[u8], parsed: &ParsedPacket) -> bool {
    let TransportKind::Tcp { header_len, .. } = parsed.transport else {
        return false;
    };
    if header_len <= 20 {
        return false;
    }
    let ip_hdr_len = parsed.ip_header_len;
    let opts_end = (ip_hdr_len + header_len).min(pkt.len());
    let mut pos = ip_hdr_len + 20;
    while pos < opts_end {
        match pkt[pos] {
            0 => break,
            1 => pos += 1,
            8 => {
                if pos + 10 <= opts_end && pkt[pos + 1] == 10 {
                    return true;
                }
                break;
            }
            _ => {
                if pos + 1 >= opts_end {
                    break;
                }
                let len = pkt[pos + 1] as usize;
                if len < 2 || pos + len > opts_end {
                    break;
                }
                pos += len;
            }
        }
    }
    false
}

/// Extracts TCP MSS option (kind=2, len=4) from a SYN or SYN-ACK packet.
#[inline]
pub fn parse_tcp_mss_option(pkt: &[u8], parsed: &ParsedPacket) -> Option<u16> {
    let TransportKind::Tcp { header_len, .. } = parsed.transport else {
        return None;
    };
    if header_len <= 20 {
        return None;
    }
    let ip_hdr_len = parsed.ip_header_len;
    let opts_end = (ip_hdr_len + header_len).min(pkt.len());
    let mut pos = ip_hdr_len + 20;
    while pos < opts_end {
        match pkt[pos] {
            0 => break,
            1 => pos += 1,
            2 => {
                if pos + 4 <= opts_end && pkt[pos + 1] == 4 {
                    return Some(u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]));
                }
                break;
            }
            _ => {
                if pos + 1 >= opts_end {
                    break;
                }
                let len = pkt[pos + 1] as usize;
                if len < 2 || pos + len > opts_end {
                    break;
                }
                pos += len;
            }
        }
    }
    None
}

/// Extracts TCP Window Scale shift (kind=3, len=3, value<=14) from a SYN / SYN-ACK packet.
#[inline]
pub fn parse_tcp_wscale_option(pkt: &[u8], parsed: &ParsedPacket) -> Option<u8> {
    let TransportKind::Tcp { header_len, .. } = parsed.transport else {
        return None;
    };
    if header_len <= 20 {
        return None;
    }
    let ip_hdr_len = parsed.ip_header_len;
    let opts_end = (ip_hdr_len + header_len).min(pkt.len());
    let mut pos = ip_hdr_len + 20;
    while pos < opts_end {
        match pkt[pos] {
            0 => break,
            1 => pos += 1,
            3 => {
                if pos + 3 <= opts_end && pkt[pos + 1] == 3 {
                    let shift = pkt[pos + 2];
                    if shift <= 14 {
                        return Some(shift);
                    }
                }
                break;
            }
            _ => {
                if pos + 1 >= opts_end {
                    break;
                }
                let len = pkt[pos + 1] as usize;
                if len < 2 || pos + len > opts_end {
                    break;
                }
                pos += len;
            }
        }
    }
    None
}

/// Returns true if the TCP header carries TCP MD5 (kind=19) or TCP-AO (kind=29) authentication.
#[inline]
pub fn packet_has_tcp_md5_or_ao(pkt: &[u8], parsed: &ParsedPacket) -> bool {
    let TransportKind::Tcp { header_len, .. } = parsed.transport else {
        return false;
    };
    if header_len <= 20 {
        return false;
    }
    let ip_hdr_len = parsed.ip_header_len;
    let opts_end = (ip_hdr_len + header_len).min(pkt.len());
    let mut pos = ip_hdr_len + 20;
    while pos < opts_end {
        match pkt[pos] {
            0 => break,
            1 => pos += 1,
            19 | 29 => return true,
            _ => {
                if pos + 1 >= opts_end {
                    break;
                }
                let len = pkt[pos + 1] as usize;
                if len < 2 || pos + len > opts_end {
                    break;
                }
                pos += len;
            }
        }
    }
    false
}

/// Returns true if the packet is a fragmented IPv4 or IPv6 packet.
#[inline]
pub fn packet_is_ip_fragment(pkt: &[u8]) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    match pkt[0] >> 4 {
        4 => {
            let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            (flags_frag & 0x3FFF) != 0
        }
        6 => {
            if pkt.len() < 40 {
                return false;
            }
            let mut offset = 40usize;
            let mut next_hdr = pkt[6];
            for _ in 0..8 {
                match next_hdr {
                    44 => return true,
                    0 | 43 | 60 => {
                        if offset + 2 > pkt.len() {
                            return false;
                        }
                        let ext_next = pkt[offset];
                        let ext_len = (pkt[offset + 1] as usize + 1) * 8;
                        if offset + ext_len > pkt.len() {
                            return false;
                        }
                        offset += ext_len;
                        next_hdr = ext_next;
                    }
                    _ => return false,
                }
            }
            false
        }
        _ => false,
    }
}

/// Reads the 16-bit TCP advertised window field (`th_win`).
#[inline]
pub fn read_tcp_window(pkt: &[u8], parsed: &ParsedPacket) -> Option<u16> {
    if !matches!(parsed.transport, TransportKind::Tcp { .. }) {
        return None;
    }
    let off = parsed.ip_header_len + 14;
    if off + 2 > pkt.len() {
        return None;
    }
    Some(u16::from_be_bytes([pkt[off], pkt[off + 1]]))
}

/// Rewrites TCP `th_win` and/or clamps TCP Window Scale option (`kind=3`) down to `max_scale`
/// (never increasing it). Recalculates checksums when `recalc_csum` is true.
pub fn rewrite_tcp_window_and_scale_in_place_opts(
    pkt: &mut [u8],
    parsed: &ParsedPacket,
    new_win: Option<u16>,
    max_scale: Option<u8>,
    recalc_csum: bool,
) -> bool {
    let TransportKind::Tcp { header_len, .. } = parsed.transport else {
        return false;
    };
    let ip_hdr = parsed.ip_header_len;
    if ip_hdr + header_len > pkt.len() {
        return false;
    }

    let mut changed = false;
    if let Some(win) = new_win {
        let cur = u16::from_be_bytes([pkt[ip_hdr + 14], pkt[ip_hdr + 15]]);
        if cur != win {
            pkt[ip_hdr + 14..ip_hdr + 16].copy_from_slice(&win.to_be_bytes());
            changed = true;
        }
    }

    if let Some(scale_cap) = max_scale {
        if header_len > 20 {
            let mut pos = ip_hdr + 20;
            let opt_end = ip_hdr + header_len;
            while pos < opt_end {
                match pkt[pos] {
                    0 => break,
                    1 => pos += 1,
                    3 => {
                        if pos + 3 <= opt_end && pkt[pos + 1] == 3 {
                            let old_scale = pkt[pos + 2];
                            if old_scale > scale_cap {
                                pkt[pos + 2] = scale_cap;
                                changed = true;
                            }
                        }
                        break;
                    }
                    _ => {
                        if pos + 1 >= opt_end {
                            break;
                        }
                        let len = pkt[pos + 1] as usize;
                        if len < 2 || pos + len > opt_end {
                            break;
                        }
                        pos += len;
                    }
                }
            }
        }
    }

    if changed && recalc_csum {
        recalc_checksums(pkt, false);
    }
    changed
}

/// Builds a clean 0-payload, 0-options TCP RST (or RST+ACK) packet either in the same
/// direction (`reverse = false`) or reversed (`reverse = true`, server -> client).
pub fn build_tcp_rst_into(
    orig: &[u8],
    parsed: &ParsedPacket,
    reverse: bool,
    rstack: bool,
    out: &mut Vec<u8>,
) -> bool {
    let TransportKind::Tcp {
        src_port,
        dst_port,
        seq,
        ack,
        ..
    } = parsed.transport
    else {
        return false;
    };

    let (out_sport, out_dport, out_seq, out_ack) = if reverse {
        (dst_port, src_port, ack, seq)
    } else {
        (src_port, dst_port, seq, ack)
    };
    let flags = if rstack {
        TCP_FLAG_RST | TCP_FLAG_ACK
    } else {
        TCP_FLAG_RST
    };

    match parsed.ip_version {
        4 => {
            if orig.len() < 20 {
                return false;
            }
            let total_len = 40usize;
            out.clear();
            out.resize(total_len, 0);
            out[0] = 0x45;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let id = u16::from_be_bytes([orig[4], orig[5]]).wrapping_add(1);
            out[4..6].copy_from_slice(&id.to_be_bytes());
            out[6..8].copy_from_slice(&[0x40, 0x00]); // DF
            out[8] = 64;
            out[9] = PROTO_TCP;
            if reverse {
                out[12..16].copy_from_slice(&orig[16..20]);
                out[16..20].copy_from_slice(&orig[12..16]);
            } else {
                out[12..16].copy_from_slice(&orig[12..16]);
                out[16..20].copy_from_slice(&orig[16..20]);
            }
            out[20..22].copy_from_slice(&out_sport.to_be_bytes());
            out[22..24].copy_from_slice(&out_dport.to_be_bytes());
            out[24..28].copy_from_slice(&out_seq.to_be_bytes());
            out[28..32].copy_from_slice(&out_ack.to_be_bytes());
            out[32] = 0x50; // 20B TCP header, no options
            out[33] = flags;
            recalc_checksums(out, false);
            true
        }
        6 => {
            if orig.len() < 40 {
                return false;
            }
            let total_len = 60usize;
            out.clear();
            out.resize(total_len, 0);
            out[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
            out[4..6].copy_from_slice(&20u16.to_be_bytes());
            out[6] = PROTO_TCP;
            out[7] = 64;
            if reverse {
                out[8..24].copy_from_slice(&orig[24..40]);
                out[24..40].copy_from_slice(&orig[8..24]);
            } else {
                out[8..24].copy_from_slice(&orig[8..24]);
                out[24..40].copy_from_slice(&orig[24..40]);
            }
            out[40..42].copy_from_slice(&out_sport.to_be_bytes());
            out[42..44].copy_from_slice(&out_dport.to_be_bytes());
            out[44..48].copy_from_slice(&out_seq.to_be_bytes());
            out[48..52].copy_from_slice(&out_ack.to_be_bytes());
            out[52] = 0x50;
            out[53] = flags;
            recalc_checksums(out, false);
            true
        }
        _ => false,
    }
}

pub fn parse_packet(buf: &[u8]) -> Option<ParsedPacket> {
    if buf.len() < 20 {
        return None;
    }

    let version = buf[0] >> 4;
    match version {
        4 => parse_ipv4(buf),
        6 => parse_ipv6(buf),
        _ => None,
    }
}

fn parse_ipv4(buf: &[u8]) -> Option<ParsedPacket> {
    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if ihl < 20 || buf.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let effective_len = total_len.min(buf.len());
    if effective_len < ihl {
        return None;
    }

    let ttl = buf[8];
    let proto = buf[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));

    parse_transport(buf, 4, ihl, effective_len, src_ip, dst_ip, ttl, proto)
}

fn walk_ipv6_headers(buf: &[u8], effective_len: usize) -> Option<(usize, u8)> {
    if effective_len < 40 {
        return None;
    }
    let mut offset = 40usize;
    let mut next_hdr = buf[6];
    for _ in 0..8 {
        match next_hdr {
            PROTO_TCP | PROTO_UDP => return Some((offset, next_hdr)),
            0 | 43 | 60 => {
                if offset + 2 > effective_len {
                    return None;
                }
                let ext_next = buf[offset];
                let ext_len = (buf[offset + 1] as usize + 1) * 8;
                if offset + ext_len > effective_len {
                    return None;
                }
                offset += ext_len;
                next_hdr = ext_next;
            }
            44 => {
                if offset + 8 > effective_len {
                    return None;
                }
                let frag_off = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) >> 3;
                if frag_off != 0 {
                    return None;
                }
                next_hdr = buf[offset];
                offset += 8;
            }
            _ => return Some((offset, next_hdr)),
        }
    }
    None
}

fn parse_ipv6(buf: &[u8]) -> Option<ParsedPacket> {
    if buf.len() < 40 {
        return None;
    }
    let payload_len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let hop_limit = buf[7];
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&buf[8..24]);
    dst_bytes.copy_from_slice(&buf[24..40]);
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
    let effective_len = (40 + payload_len).min(buf.len());
    let (l4_offset, upper_proto) = walk_ipv6_headers(buf, effective_len)?;

    parse_transport(
        buf,
        6,
        l4_offset,
        effective_len,
        src_ip,
        dst_ip,
        hop_limit,
        upper_proto,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_transport(
    buf: &[u8],
    ip_version: u8,
    l4_offset: usize,
    effective_len: usize,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ttl: u8,
    proto: u8,
) -> Option<ParsedPacket> {
    match proto {
        PROTO_TCP => {
            if effective_len < l4_offset + 20 {
                return None;
            }
            let l4 = &buf[l4_offset..effective_len];
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
            let ack = u32::from_be_bytes([l4[8], l4[9], l4[10], l4[11]]);
            let data_offset = ((l4[12] >> 4) as usize) * 4;
            if data_offset < 20 || l4.len() < data_offset {
                return None;
            }
            let flags = l4[13];
            let payload_offset = l4_offset + data_offset;
            let payload_len = effective_len.saturating_sub(payload_offset);

            Some(ParsedPacket {
                ip_version,
                ip_header_len: l4_offset,
                src_ip,
                dst_ip,
                ttl,
                transport: TransportKind::Tcp {
                    src_port,
                    dst_port,
                    seq,
                    ack,
                    flags,
                    header_len: data_offset,
                },
                payload_offset,
                payload_len,
            })
        }
        PROTO_UDP => {
            if effective_len < l4_offset + 8 {
                return None;
            }
            let l4 = &buf[l4_offset..effective_len];
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            if udp_len < 8 {
                return None;
            }
            let payload_offset = l4_offset + 8;
            let payload_len = udp_len.min(l4.len()).saturating_sub(8);

            Some(ParsedPacket {
                ip_version,
                ip_header_len: l4_offset,
                src_ip,
                dst_ip,
                ttl,
                transport: TransportKind::Udp { src_port, dst_port },
                payload_offset,
                payload_len,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
pub fn build_tcp_segment(
    orig: &[u8],
    parsed: &ParsedPacket,
    new_payload: &[u8],
    opts: TcpSegmentOpts,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(
        parsed.ip_header_len + 60 + new_payload.len(),
    );
    build_tcp_segment_into(orig, parsed, new_payload, opts, &mut out)?;
    Some(out)
}

pub fn build_tcp_segment_into(
    orig: &[u8],
    parsed: &ParsedPacket,
    new_payload: &[u8],
    opts: TcpSegmentOpts,
    out: &mut Vec<u8>,
) -> Option<usize> {
    build_tcp_segment_with_urg_into(orig, parsed, new_payload, opts, None, out)
}

pub fn build_tcp_segment_with_urg_into(
    orig: &[u8],
    parsed: &ParsedPacket,
    new_payload: &[u8],
    opts: TcpSegmentOpts,
    urgent_ptr: Option<u16>,
    out: &mut Vec<u8>,
) -> Option<usize> {
    let TransportKind::Tcp {
        seq,
        ack,
        header_len: orig_tcp_hdr_len,
        ..
    } = parsed.transport
    else {
        return None;
    };

    let ip_hdr_len = parsed.ip_header_len;

    // If adding MD5SIG (+18B) overflows the 60B TCP header limit, strip NOP (kind=1)
    // padding from existing options so decoys are not dropped on SACK+Timestamps flows.
    let mut compacted_opts = [0u8; 40];
    let mut compacted_len = 0usize;
    let use_compacted = opts.add_md5sig && orig_tcp_hdr_len + 20 > 60;
    let new_tcp_hdr_len = if use_compacted {
        let raw_opts = &orig[ip_hdr_len + 20..ip_hdr_len + orig_tcp_hdr_len];
        let mut p = 0usize;
        while p < raw_opts.len() {
            match raw_opts[p] {
                0 => break,
                1 => p += 1,
                _ => {
                    if p + 1 >= raw_opts.len() {
                        break;
                    }
                    let olen = raw_opts[p + 1] as usize;
                    if olen < 2 || p + olen > raw_opts.len() {
                        break;
                    }
                    if compacted_len + olen + 18 <= 40 {
                        compacted_opts[compacted_len..compacted_len + olen]
                            .copy_from_slice(&raw_opts[p..p + olen]);
                        compacted_len += olen;
                    }
                    p += olen;
                }
            }
        }
        if compacted_len + 18 > 40 {
            return None;
        }
        compacted_opts[compacted_len] = 19;
        compacted_opts[compacted_len + 1] = 18;
        compacted_opts[compacted_len + 2..compacted_len + 18].fill(0xA5);
        compacted_len += 18;
        while !compacted_len.is_multiple_of(4) {
            compacted_opts[compacted_len] = 1; // NOP pad
            compacted_len += 1;
        }
        20 + compacted_len
    } else {
        let extra_opts = if opts.add_md5sig { 20 } else { 0 };
        let l = orig_tcp_hdr_len + extra_opts;
        if l > 60 {
            return None;
        }
        l
    };

    let total_len = ip_hdr_len + new_tcp_hdr_len + new_payload.len();
    if total_len > 65_535 {
        return None;
    }

    let base = out.len();
    out.reserve(total_len);
    out.extend_from_slice(&orig[..ip_hdr_len]);
    if use_compacted {
        out.extend_from_slice(&orig[ip_hdr_len..ip_hdr_len + 20]);
        out.extend_from_slice(&compacted_opts[..compacted_len]);
    } else {
        out.extend_from_slice(&orig[ip_hdr_len..ip_hdr_len + orig_tcp_hdr_len]);
        if opts.add_md5sig {
            out.push(19);
            out.push(18);
            out.extend_from_slice(&[0xA5; 16]);
            out.push(1);
            out.push(1);
        }
    }

    out.extend_from_slice(new_payload);

    let seg = &mut out[base..base + total_len];
    match parsed.ip_version {
        4 => {
            seg[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            if opts.ip_id_zero {
                seg[4..6].copy_from_slice(&[0, 0]);
            } else if opts.ip_id_delta != 0 {
                let id = u16::from_be_bytes([seg[4], seg[5]]).wrapping_add(opts.ip_id_delta);
                seg[4..6].copy_from_slice(&id.to_be_bytes());
            }
            if let Some(ttl) = opts.ttl_override {
                seg[8] = ttl;
            }
        }
        6 => {
            let ext_hdr_len = ip_hdr_len.saturating_sub(40);
            let l4_plus_payload = (ext_hdr_len + new_tcp_hdr_len + new_payload.len()) as u16;
            seg[4..6].copy_from_slice(&l4_plus_payload.to_be_bytes());
            if let Some(ttl) = opts.ttl_override {
                seg[7] = ttl;
            }
        }
        _ => {
            out.truncate(base);
            return None;
        }
    }

    let new_seq = seq.wrapping_add(opts.seq_delta as u32);
    let new_ack = ack.wrapping_add(opts.ack_delta as u32);
    seg[ip_hdr_len + 4..ip_hdr_len + 8].copy_from_slice(&new_seq.to_be_bytes());
    seg[ip_hdr_len + 8..ip_hdr_len + 12].copy_from_slice(&new_ack.to_be_bytes());

    let old_reserved = seg[ip_hdr_len + 12] & 0x0F;
    seg[ip_hdr_len + 12] = (((new_tcp_hdr_len / 4) as u8) << 4) | old_reserved;
    if opts.clear_psh {
        seg[ip_hdr_len + 13] &= !TCP_FLAG_PSH;
    }
    if opts.clear_ack {
        seg[ip_hdr_len + 13] &= !TCP_FLAG_ACK;
    }
    if let Some(urp) = urgent_ptr {
        seg[ip_hdr_len + 13] |= TCP_FLAG_URG;
        seg[ip_hdr_len + 18..ip_hdr_len + 20].copy_from_slice(&urp.to_be_bytes());
    }

    // RFC 7323 PAWS TCP Timestamp fooling:
    // Decrement TSval by 600_000 so DPI parses the decoy while
    // remote TCP stacks drop it cleanly via PAWS.
    if opts.bad_ts && new_tcp_hdr_len > 20 {
        let opts_end = ip_hdr_len + new_tcp_hdr_len;
        let mut pos = ip_hdr_len + 20;
        while pos < opts_end {
            match seg[pos] {
                0 => break,
                1 => pos += 1,
                8 => {
                    if pos + 10 <= opts_end && seg[pos + 1] == 10 {
                        let tsval = u32::from_be_bytes([
                            seg[pos + 2],
                            seg[pos + 3],
                            seg[pos + 4],
                            seg[pos + 5],
                        ]);
                        let fooled = tsval.wrapping_sub(600_000);
                        seg[pos + 2..pos + 6].copy_from_slice(&fooled.to_be_bytes());
                    }
                    break;
                }
                _ => {
                    if pos + 1 >= opts_end {
                        break;
                    }
                    let len = seg[pos + 1] as usize;
                    if len < 2 || pos + len > opts_end {
                        break;
                    }
                    pos += len;
                }
            }
        }
    }

    if opts.tcp_ts_up && new_tcp_hdr_len > 20 {
        let opts_start = ip_hdr_len + 20;
        let opts_end = ip_hdr_len + new_tcp_hdr_len;
        let mut pos = opts_start;
        while pos < opts_end {
            match seg[pos] {
                0 => break,
                1 => pos += 1,
                8 => {
                    if pos > opts_start && pos + 10 <= opts_end && seg[pos + 1] == 10 {
                        let mut ts_opt = [0u8; 10];
                        ts_opt.copy_from_slice(&seg[pos..pos + 10]);
                        seg.copy_within(opts_start..pos, opts_start + 10);
                        seg[opts_start..opts_start + 10].copy_from_slice(&ts_opt);
                    }
                    break;
                }
                _ => {
                    if pos + 1 >= opts_end {
                        break;
                    }
                    let len = seg[pos + 1] as usize;
                    if len < 2 || pos + len > opts_end {
                        break;
                    }
                    pos += len;
                }
            }
        }
    }

    recalc_checksums(seg, opts.bad_checksum);
    Some(total_len)
}

pub fn build_udp_packet_into(
    orig: &[u8],
    parsed: &ParsedPacket,
    new_payload: &[u8],
    ip_id_delta: u16,
    ttl_override: Option<u8>,
    bad_checksum: bool,
    out: &mut Vec<u8>,
) -> Option<usize> {
    if !matches!(parsed.transport, TransportKind::Udp { .. }) {
        return None;
    }

    let ip_hdr_len = parsed.ip_header_len;
    let udp_len = 8 + new_payload.len();
    let total_len = ip_hdr_len + udp_len;
    if total_len > 65_535 {
        return None;
    }

    let base = out.len();
    out.reserve(total_len);
    out.extend_from_slice(&orig[..ip_hdr_len]);
    out.extend_from_slice(&orig[ip_hdr_len..ip_hdr_len + 8]);
    out.extend_from_slice(new_payload);

    let seg = &mut out[base..base + total_len];
    match parsed.ip_version {
        4 => {
            seg[1] = 0; // Clear QoS/DSCP (e.g. Discord Voice EF 0xB8) on synthetic UDP decoys
            seg[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            if ip_id_delta != 0 {
                let id = u16::from_be_bytes([seg[4], seg[5]]).wrapping_add(ip_id_delta);
                seg[4..6].copy_from_slice(&id.to_be_bytes());
            }
            seg[6] &= 0x40; // Preserve DF bit, clear fragment offset
            seg[7] = 0x00;
            if let Some(ttl) = ttl_override {
                seg[8] = ttl;
            }
        }
        6 => {
            let ext_hdr_len = ip_hdr_len.saturating_sub(40);
            let v6_payload_len = (ext_hdr_len + udp_len) as u16;
            seg[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
            if let Some(ttl) = ttl_override {
                seg[7] = ttl;
            }
        }
        _ => {
            out.truncate(base);
            return None;
        }
    }

    seg[ip_hdr_len + 4..ip_hdr_len + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    recalc_checksums(seg, bad_checksum);
    Some(total_len)
}

pub fn build_udp_reply_packet_into(
    orig_query: &[u8],
    parsed: &ParsedPacket,
    reply_payload: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let TransportKind::Udp { src_port, dst_port } = parsed.transport else {
        return false;
    };
    let udp_len = 8 + reply_payload.len();
    match parsed.ip_version {
        4 => {
            let ip_hdr_len = 20usize;
            let total_len = ip_hdr_len + udp_len;
            if total_len > 65_535 || orig_query.len() < 20 {
                return false;
            }
            out.clear();
            out.resize(total_len, 0);
            out[0] = 0x45; // IPv4, IHL=5 (clean 20-byte header without options)
            out[1] = 0;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let id = u16::from_be_bytes([orig_query[4], orig_query[5]]).wrapping_add(1);
            out[4..6].copy_from_slice(&id.to_be_bytes());
            out[6..8].copy_from_slice(&[0x40, 0x00]); // DF
            out[8] = 64; // TTL
            out[9] = PROTO_UDP;
            out[12..16].copy_from_slice(&orig_query[16..20]);
            out[16..20].copy_from_slice(&orig_query[12..16]);
            out[20..22].copy_from_slice(&dst_port.to_be_bytes());
            out[22..24].copy_from_slice(&src_port.to_be_bytes());
            out[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            out[28..].copy_from_slice(reply_payload);
            recalc_checksums(out, false);
            true
        }
        6 => {
            let ip_hdr_len = 40usize;
            let total_len = ip_hdr_len + udp_len;
            if total_len > 65_535 || orig_query.len() < 40 {
                return false;
            }
            out.clear();
            out.resize(total_len, 0);
            out[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
            out[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            out[6] = PROTO_UDP;
            out[7] = 64; // Hop limit
            out[8..24].copy_from_slice(&orig_query[24..40]);
            out[24..40].copy_from_slice(&orig_query[8..24]);
            out[40..42].copy_from_slice(&dst_port.to_be_bytes());
            out[42..44].copy_from_slice(&src_port.to_be_bytes());
            out[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            out[48..].copy_from_slice(reply_payload);
            recalc_checksums(out, false);
            true
        }
        _ => false,
    }
}

pub fn build_udp_reply_packet(
    orig_query: &[u8],
    parsed: &ParsedPacket,
    reply_payload: &[u8],
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(48 + reply_payload.len());
    if build_udp_reply_packet_into(orig_query, parsed, reply_payload, &mut out) {
        Some(out)
    } else {
        None
    }
}

pub fn build_icmp_port_unreachable_into(
    orig_pkt: &[u8],
    parsed: &ParsedPacket,
    out: &mut Vec<u8>,
) -> bool {
    match parsed.ip_version {
        4 => {
            let ihl = parsed.ip_header_len;
            if ihl < 20 || orig_pkt.len() < ihl + 8 {
                return false;
            }
            // RFC 792: original IPv4 header + first 64 bits (full 8-byte UDP header)
            let quoted_len = ihl + 8;
            let icmp_len = 8 + quoted_len;
            let total_len = 20 + icmp_len;
            out.clear();
            out.resize(total_len, 0);

            out[0] = 0x45;
            out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            let id = u16::from_be_bytes([orig_pkt[4], orig_pkt[5]]).wrapping_add(1);
            out[4..6].copy_from_slice(&id.to_be_bytes());
            out[6..8].copy_from_slice(&[0x40, 0x00]); // DF
            out[8] = 64; // TTL
            out[9] = PROTO_ICMP;
            out[12..16].copy_from_slice(&orig_pkt[16..20]);
            out[16..20].copy_from_slice(&orig_pkt[12..16]);
            let ip_sum = finish_checksum(checksum_acc(0, &out[..20]));
            out[10..12].copy_from_slice(&ip_sum.to_be_bytes());

            out[20] = 3;
            out[21] = 3;
            out[28..28 + quoted_len].copy_from_slice(&orig_pkt[..quoted_len]);
            let icmp_sum = finish_checksum(checksum_acc(0, &out[20..]));
            out[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
            true
        }
        6 => {
            if orig_pkt.len() < 48 {
                return false;
            }
            // RFC 4443: quote original IPv6 header + UDP header (+ up to 80 bytes, <= 1280 MTU)
            let quoted_len = orig_pkt.len().min(128);
            let icmp_len = 8 + quoted_len;
            let total_len = 40 + icmp_len;
            out.clear();
            out.resize(total_len, 0);

            out[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
            out[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            out[6] = PROTO_ICMPV6;
            out[7] = 64; // Hop limit
            out[8..24].copy_from_slice(&orig_pkt[24..40]);
            out[24..40].copy_from_slice(&orig_pkt[8..24]);

            out[40] = 1;
            out[41] = 4;
            out[48..48 + quoted_len].copy_from_slice(&orig_pkt[..quoted_len]);

            let mut acc = 0u32;
            acc = checksum_acc(acc, &out[8..40]);
            acc = checksum_acc(acc, &(icmp_len as u32).to_be_bytes());
            acc = checksum_acc(acc, &[0u8, 0u8, 0u8, PROTO_ICMPV6]);
            let icmp_sum = finish_checksum(checksum_acc(acc, &out[40..]));
            out[42..44].copy_from_slice(&icmp_sum.to_be_bytes());
            true
        }
        _ => false,
    }
}

#[cfg(test)]
pub fn build_icmp_port_unreachable(orig_pkt: &[u8], parsed: &ParsedPacket) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(192);
    if build_icmp_port_unreachable_into(orig_pkt, parsed, &mut out) {
        Some(out)
    } else {
        None
    }
}

#[cfg(test)]
#[inline]
pub fn rewrite_tcp_seq_in_place(pkt: &mut [u8], parsed: &ParsedPacket, new_seq: u32) {
    rewrite_tcp_seq_in_place_opts(pkt, parsed, new_seq, true);
}

#[inline]
pub fn rewrite_tcp_seq_in_place_opts(
    pkt: &mut [u8],
    parsed: &ParsedPacket,
    new_seq: u32,
    recalc_csum: bool,
) {
    let off = parsed.ip_header_len + 4;
    if off + 4 <= pkt.len() {
        pkt[off..off + 4].copy_from_slice(&new_seq.to_be_bytes());
        if recalc_csum {
            recalc_checksums(pkt, false);
        }
    }
}

#[cfg(test)]
pub fn rewrite_tcp_ack_and_sack_in_place<F>(
    pkt: &mut [u8],
    parsed: &ParsedPacket,
    translate: F,
) -> bool
where
    F: Fn(u32) -> u32,
{
    rewrite_tcp_ack_and_sack_in_place_opts(pkt, parsed, translate, true)
}

pub fn rewrite_tcp_ack_and_sack_in_place_opts<F>(
    pkt: &mut [u8],
    parsed: &ParsedPacket,
    translate: F,
    recalc_csum: bool,
) -> bool
where
    F: Fn(u32) -> u32,
{
    let TransportKind::Tcp {
        ack,
        flags,
        header_len,
        ..
    } = parsed.transport
    else {
        return false;
    };
    let ip_hdr = parsed.ip_header_len;
    if ip_hdr + header_len > pkt.len() {
        return false;
    }

    let mut changed = false;
    if (flags & TCP_FLAG_ACK) != 0 {
        let new_ack = translate(ack);
        if new_ack != ack {
            pkt[ip_hdr + 8..ip_hdr + 12].copy_from_slice(&new_ack.to_be_bytes());
            changed = true;
        }
    }

    if header_len > 20 {
        let mut opt_pos = ip_hdr + 20;
        let opt_end = ip_hdr + header_len;
        while opt_pos < opt_end {
            let kind = pkt[opt_pos];
            if kind == 0 {
                break; // End of Option List
            }
            if kind == 1 {
                opt_pos += 1; // NOP
                continue;
            }
            if opt_pos + 1 >= opt_end {
                break;
            }
            let len = pkt[opt_pos + 1] as usize;
            if len < 2 || opt_pos + len > opt_end {
                break;
            }
            if kind == 5 && len >= 10 && (len - 2).is_multiple_of(8) {
                let mut edge_pos = opt_pos + 2;
                let block_end = opt_pos + len;
                while edge_pos + 4 <= block_end {
                    let old_edge = u32::from_be_bytes([
                        pkt[edge_pos],
                        pkt[edge_pos + 1],
                        pkt[edge_pos + 2],
                        pkt[edge_pos + 3],
                    ]);
                    let new_edge = translate(old_edge);
                    if new_edge != old_edge {
                        pkt[edge_pos..edge_pos + 4].copy_from_slice(&new_edge.to_be_bytes());
                        changed = true;
                    }
                    edge_pos += 4;
                }
            }
            opt_pos += len;
        }
    }

    if changed && recalc_csum {
        recalc_checksums(pkt, false);
    }
    changed
}

pub fn recalc_checksums(packet: &mut [u8], corrupt_l4_checksum: bool) {
    if packet.len() < 20 {
        return;
    }
    match packet[0] >> 4 {
        4 => recalc_ipv4_checksums(packet, corrupt_l4_checksum),
        6 => recalc_ipv6_checksums(packet, corrupt_l4_checksum),
        _ => {}
    }
}

fn recalc_ipv4_checksums(packet: &mut [u8], corrupt_l4_checksum: bool) {
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return;
    }

    packet[10] = 0;
    packet[11] = 0;
    let ip_sum = finish_checksum(checksum_acc(0, &packet[..ihl]));
    packet[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let proto = packet[9];
    let l4_len = packet.len().saturating_sub(ihl);
    if l4_len == 0 {
        return;
    }

    let mut acc = 0u32;
    acc = checksum_acc(acc, &packet[12..20]);
    let pseudo_tail = [0u8, proto, (l4_len >> 8) as u8, (l4_len & 0xFF) as u8];
    acc = checksum_acc(acc, &pseudo_tail);

    match proto {
        PROTO_TCP if l4_len >= 20 => {
            packet[ihl + 16] = 0;
            packet[ihl + 17] = 0;
            let mut sum = finish_checksum(checksum_acc(acc, &packet[ihl..]));
            if corrupt_l4_checksum {
                sum = sum.wrapping_add(0x1337);
            }
            packet[ihl + 16..ihl + 18].copy_from_slice(&sum.to_be_bytes());
        }
        PROTO_UDP if l4_len >= 8 => {
            packet[ihl + 6] = 0;
            packet[ihl + 7] = 0;
            let mut sum = finish_checksum(checksum_acc(acc, &packet[ihl..]));
            if sum == 0 {
                sum = 0xFFFF;
            }
            if corrupt_l4_checksum {
                sum = sum.wrapping_add(0x1337);
                if sum == 0 {
                    sum = 1;
                }
            }
            packet[ihl + 6..ihl + 8].copy_from_slice(&sum.to_be_bytes());
        }
        _ => {}
    }
}

fn recalc_ipv6_checksums(packet: &mut [u8], corrupt_l4_checksum: bool) {
    if packet.len() < 40 {
        return;
    }
    let Some((l4_off, proto)) = walk_ipv6_headers(packet, packet.len()) else {
        return;
    };
    let l4_len = packet.len().saturating_sub(l4_off);
    if l4_len == 0 {
        return;
    }

    let mut acc = 0u32;
    acc = checksum_acc(acc, &packet[8..40]);
    acc = checksum_acc(acc, &(l4_len as u32).to_be_bytes());
    acc = checksum_acc(acc, &[0u8, 0u8, 0u8, proto]);

    match proto {
        PROTO_TCP if l4_len >= 20 => {
            packet[l4_off + 16] = 0;
            packet[l4_off + 17] = 0;
            let mut sum = finish_checksum(checksum_acc(acc, &packet[l4_off..]));
            if corrupt_l4_checksum {
                sum = sum.wrapping_add(0x1337);
            }
            packet[l4_off + 16..l4_off + 18].copy_from_slice(&sum.to_be_bytes());
        }
        PROTO_UDP if l4_len >= 8 => {
            packet[l4_off + 6] = 0;
            packet[l4_off + 7] = 0;
            let mut sum = finish_checksum(checksum_acc(acc, &packet[l4_off..]));
            if sum == 0 {
                sum = 0xFFFF;
            }
            if corrupt_l4_checksum {
                sum = sum.wrapping_add(0x1337);
                if sum == 0 {
                    sum = 1;
                }
            }
            packet[l4_off + 6..l4_off + 8].copy_from_slice(&sum.to_be_bytes());
        }
        _ => {}
    }
}

fn checksum_acc(mut acc: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        acc += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        acc += u32::from(rem) << 8;
    }
    acc
}

fn finish_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ipv4_tcp(payload: &[u8]) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt[16..20].copy_from_slice(&[142, 250, 74, 14]);
        pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&2000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = TCP_FLAG_PSH | TCP_FLAG_ACK;
        pkt[40..].copy_from_slice(payload);
        recalc_checksums(&mut pkt, false);
        pkt
    }

    #[test]
    fn parses_and_segments_ipv4_tcp() {
        let pkt = sample_ipv4_tcp(b"hello world");
        let parsed = parse_packet(&pkt).expect("valid ipv4 tcp");
        assert_eq!(parsed.ip_version, 4);
        assert_eq!(parsed.payload_offset, 40);
        assert_eq!(parsed.payload_len, 11);

        let seg = build_tcp_segment(
            &pkt,
            &parsed,
            b"world",
            TcpSegmentOpts {
                seq_delta: 6,
                ack_delta: -66000,
                ip_id_delta: 1,
                ttl_override: Some(5),
                clear_psh: true,
                add_md5sig: true,
                bad_checksum: false,
                ..Default::default()
            },
        )
        .expect("segment built");
        let seg_parsed = parse_packet(&seg).expect("segment valid");
        assert_eq!(seg_parsed.ttl, 5);
        assert_eq!(seg_parsed.payload_len, 5);
        if let TransportKind::Tcp {
            seq,
            ack,
            flags,
            header_len,
            ..
        } = seg_parsed.transport
        {
            assert_eq!(seq, 1006);
            assert_eq!(ack, 2000u32.wrapping_sub(66000));
            assert_eq!(flags & TCP_FLAG_PSH, 0);
            assert_eq!(header_len, 40);
        } else {
            panic!("expected TCP");
        }
    }

    #[test]
    fn bad_checksum_differs_from_valid() {
        let pkt = sample_ipv4_tcp(b"payload");
        let parsed = parse_packet(&pkt).expect("valid");
        let good = build_tcp_segment(
            &pkt,
            &parsed,
            b"payload",
            TcpSegmentOpts::default(),
        )
        .expect("good");
        let bad = build_tcp_segment(
            &pkt,
            &parsed,
            b"payload",
            TcpSegmentOpts {
                bad_checksum: true,
                ..Default::default()
            },
        )
        .expect("bad");
        assert_ne!(good[36..38], bad[36..38]);
    }

    #[test]
    fn tcp_timestamp_fooling_and_ip_id_zero_work() {
        let mut pkt = vec![0u8; 20 + 32 + 4];
        let total_len = pkt.len() as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = PROTO_TCP;
        pkt[12..16].copy_from_slice(&[192, 168, 1, 2]);
        pkt[16..20].copy_from_slice(&[198, 51, 100, 1]); // RFC 5737 TEST-NET-2
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&2000u32.to_be_bytes());
        pkt[32] = 0x80; // 32-byte TCP header
        pkt[33] = TCP_FLAG_PSH | TCP_FLAG_ACK;
        pkt[40] = 1;
        pkt[41] = 1;
        pkt[42] = 8;
        pkt[43] = 10;
        pkt[44..48].copy_from_slice(&1_000_000u32.to_be_bytes());
        pkt[48..52].copy_from_slice(&500u32.to_be_bytes());
        pkt[52..56].copy_from_slice(b"test");
        recalc_checksums(&mut pkt, false);

        let parsed = parse_packet(&pkt).expect("valid");
        assert!(packet_has_tcp_timestamp(&pkt, &parsed));

        let seg = build_tcp_segment(
            &pkt,
            &parsed,
            b"test",
            TcpSegmentOpts {
                ip_id_zero: true,
                bad_ts: true,
                ..Default::default()
            },
        )
        .expect("built");
        assert_eq!(&seg[4..6], &[0, 0]);
        let new_tsval = u32::from_be_bytes([seg[44], seg[45], seg[46], seg[47]]);
        assert_eq!(new_tsval, 400_000);
        assert_eq!(u32::from_be_bytes([seg[48], seg[49], seg[50], seg[51]]), 500);

        let ts_up_seg = build_tcp_segment(
            &pkt,
            &parsed,
            b"test",
            TcpSegmentOpts {
                seq_delta: 2,
                ack_delta: -66_000,
                tcp_ts_up: true,
                ..Default::default()
            },
        )
        .expect("ts_up built");
        assert_eq!(ts_up_seg[40], 8);
        assert_eq!(ts_up_seg[41], 10);
        assert_eq!(u32::from_be_bytes([ts_up_seg[42], ts_up_seg[43], ts_up_seg[44], ts_up_seg[45]]), 1_000_000);
        assert_eq!(u32::from_be_bytes([ts_up_seg[46], ts_up_seg[47], ts_up_seg[48], ts_up_seg[49]]), 500);
        assert_eq!(&ts_up_seg[50..52], &[1, 1]);
    }

    #[test]
    fn parses_and_segments_ipv6_tcp_including_extension_headers_and_badts() {
        let payload = b"0123456789";
        let mut pkt = vec![0u8; 40 + 8 + 32 + payload.len()];
        pkt[0] = 0x60;
        let v6_payload_len = (8 + 32 + payload.len()) as u16;
        pkt[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
        pkt[6] = 0; // Hop-by-Hop extension header
        pkt[7] = 64; // Hop Limit
        pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2a00, 0x1450, 0x4001, 0x800, 0, 0, 0, 0x200e).octets());
        pkt[40] = PROTO_TCP;
        pkt[41] = 0;
        let t = 48;
        pkt[t..t + 2].copy_from_slice(&52000u16.to_be_bytes());
        pkt[t + 2..t + 4].copy_from_slice(&443u16.to_be_bytes());
        pkt[t + 4..t + 8].copy_from_slice(&5000u32.to_be_bytes());
        pkt[t + 8..t + 12].copy_from_slice(&9000u32.to_be_bytes());
        pkt[t + 12] = 0x80; // 32-byte TCP header
        pkt[t + 13] = TCP_FLAG_PSH | TCP_FLAG_ACK;
        pkt[t + 20] = 1;
        pkt[t + 21] = 1;
        pkt[t + 22] = 8;
        pkt[t + 23] = 10;
        pkt[t + 24..t + 28].copy_from_slice(&900_000u32.to_be_bytes());
        pkt[t + 28..t + 32].copy_from_slice(&100u32.to_be_bytes());
        pkt[t + 32..].copy_from_slice(payload);
        recalc_checksums(&mut pkt, false);

        let parsed = parse_packet(&pkt).expect("valid ipv6 tcp with ext hdr");
        assert_eq!(parsed.ip_version, 6);
        assert_eq!(parsed.ip_header_len, 48);
        assert_eq!(parsed.payload_offset, 80);
        assert_eq!(parsed.payload_len, 10);
        assert!(packet_has_tcp_timestamp(&pkt, &parsed));

        let seg = build_tcp_segment(
            &pkt,
            &parsed,
            b"56789",
            TcpSegmentOpts {
                seq_delta: 5,
                ttl_override: Some(7),
                bad_ts: true,
                ..Default::default()
            },
        )
        .expect("ipv6 segment built");
        let seg_parsed = parse_packet(&seg).expect("ipv6 segment valid");
        assert_eq!(seg_parsed.ttl, 7);
        assert_eq!(seg_parsed.payload_len, 5);
        assert_eq!(u16::from_be_bytes([seg[4], seg[5]]), (8 + 32 + 5) as u16);
        let new_tsval = u32::from_be_bytes([seg[t + 24], seg[t + 25], seg[t + 26], seg[t + 27]]);
        assert_eq!(new_tsval, 300_000);
        let bad = build_tcp_segment(
            &pkt,
            &parsed,
            b"56789",
            TcpSegmentOpts {
                seq_delta: 5,
                ttl_override: Some(7),
                bad_ts: true,
                bad_checksum: true,
                ..Default::default()
            },
        )
        .expect("bad ipv6 seg");
        assert_ne!(seg[t + 16..t + 18], bad[t + 16..t + 18]);
    }

    #[test]
    fn builds_valid_icmp_port_unreachable_for_ipv4_and_ipv6() {
        let mut v4 = vec![0u8; 20 + 8 + 16];
        v4[0] = 0x45;
        let v4_len = v4.len() as u16;
        v4[2..4].copy_from_slice(&v4_len.to_be_bytes());
        v4[8] = 64;
        v4[9] = PROTO_UDP;
        v4[12..16].copy_from_slice(&[192, 168, 1, 10]);
        v4[16..20].copy_from_slice(&[23, 73, 4, 223]);
        v4[20..22].copy_from_slice(&55123u16.to_be_bytes());
        v4[22..24].copy_from_slice(&443u16.to_be_bytes());
        v4[24..26].copy_from_slice(&(8u16 + 16).to_be_bytes());
        recalc_checksums(&mut v4, false);

        let parsed_v4 = parse_packet(&v4).expect("valid v4 udp");
        let icmp4 = build_icmp_port_unreachable(&v4, &parsed_v4).expect("icmp4 built");
        assert_eq!(icmp4.len(), 20 + 8 + 20 + 8);
        assert_eq!(icmp4[9], PROTO_ICMP);
        assert_eq!(&icmp4[12..16], &[23, 73, 4, 223]);
        assert_eq!(&icmp4[16..20], &[192, 168, 1, 10]);
        assert_eq!(icmp4[20], 3); // Destination Unreachable
        assert_eq!(icmp4[21], 3); // Port Unreachable
        assert_eq!(&icmp4[28..56], &v4[..28]);
        assert_eq!(finish_checksum(checksum_acc(0, &icmp4[..20])), 0);
        assert_eq!(finish_checksum(checksum_acc(0, &icmp4[20..])), 0);

        let mut v6 = vec![0u8; 40 + 8 + 16];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&(8u16 + 16).to_be_bytes());
        v6[6] = PROTO_UDP;
        v6[7] = 64;
        v6[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        v6[24..40].copy_from_slice(&[0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        v6[40..42].copy_from_slice(&55123u16.to_be_bytes());
        v6[42..44].copy_from_slice(&443u16.to_be_bytes());
        v6[44..46].copy_from_slice(&(8u16 + 16).to_be_bytes());
        recalc_checksums(&mut v6, false);

        let parsed_v6 = parse_packet(&v6).expect("valid v6 udp");
        let icmp6 = build_icmp_port_unreachable(&v6, &parsed_v6).expect("icmp6 built");
        assert_eq!(icmp6[6], PROTO_ICMPV6);
        assert_eq!(&icmp6[8..24], &v6[24..40]);
        assert_eq!(&icmp6[24..40], &v6[8..24]);
        assert_eq!(icmp6[40], 1); // Destination Unreachable
        assert_eq!(icmp6[41], 4); // Port Unreachable
        let icmp6_len = (icmp6.len() - 40) as u32;
        let mut acc = checksum_acc(0, &icmp6[8..40]);
        acc = checksum_acc(acc, &icmp6_len.to_be_bytes());
        acc = checksum_acc(acc, &[0, 0, 0, PROTO_ICMPV6]);
        assert_eq!(finish_checksum(checksum_acc(acc, &icmp6[40..])), 0);
    }
}
