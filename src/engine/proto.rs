use ring::rand::{SecureRandom, SystemRandom};

#[derive(Debug, Clone)]
pub struct TlsClientHelloInfo {
    pub sni: String,
    pub sni_offset: usize,
    pub sni_ext_offset: usize,
    pub sld_offset: usize,
    pub midsld_offset: usize,
    pub endhost_offset: usize,
    pub has_ech: bool,
    pub ech_ext_offset: Option<usize>,
}

#[derive(Debug, Clone)]
pub struct HttpRequestInfo {
    pub host: String,
    pub host_header_offset: usize,
    pub host_value_offset: usize,
    pub sld_offset: usize,
    pub midsld_offset: usize,
    pub endhost_offset: usize,
    pub is_upgrade: bool,
}

#[inline]
pub fn is_ech_outer_sni(sni: &str) -> bool {
    let lower = sni.trim().to_ascii_lowercase();
    lower == "cloudflare-ech.com"
        || lower.ends_with(".cloudflare-ech.com")
        || lower == "encryptedsni.com"
        || lower.ends_with(".encryptedsni.com")
        || lower == "public.tls-ech.dev"
}

#[inline]
pub fn is_tls_client_hello_start(payload: &[u8]) -> bool {
    payload.len() >= 43 && payload[0] == 0x16 && payload[1] == 0x03 && payload[5] == 0x01
}

#[inline]
pub fn tls_client_hello_expected_len(payload: &[u8]) -> Option<usize> {
    if !is_tls_client_hello_start(payload) {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    Some(5 + rec_len)
}

pub fn parse_tls_client_hello(payload: &[u8]) -> Option<TlsClientHelloInfo> {
    if is_tls_client_hello_start(payload) {
        if let Some(info) = parse_tls_client_hello_structured_at(payload, 5) {
            return Some(info);
        }
        return scan_sni_extension_bytes(payload);
    }
    None
}

pub fn parse_tls_handshake_sni(handshake: &[u8]) -> Option<String> {
    if handshake.len() < 38 || handshake[0] != 0x01 {
        return None;
    }
    if let Some(info) = parse_tls_client_hello_structured_at(handshake, 0) {
        return Some(info.sni);
    }
    scan_sni_extension_bytes(handshake).map(|info| info.sni)
}

fn parse_tls_client_hello_structured_at(
    payload: &[u8],
    handshake_start: usize,
) -> Option<TlsClientHelloInfo> {
    let mut pos = handshake_start + 4 + 2 + 32;
    if pos >= payload.len() {
        return None;
    }

    let session_len = payload[pos] as usize;
    pos += 1 + session_len;
    if pos + 2 > payload.len() {
        return None;
    }

    let cipher_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos + 1 > payload.len() {
        return None;
    }

    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return None;
    }

    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(payload.len());

    let mut found_sni: Option<TlsClientHelloInfo> = None;
    let mut ech_ext_offset: Option<usize> = None;

    while pos + 4 <= ext_end {
        let ext_start = pos;
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            if ext_type == 0xFE0D && ech_ext_offset.is_none() {
                ech_ext_offset = Some(ext_start);
            }
            break;
        }

        if ext_type == 0xFE0D && ech_ext_offset.is_none() {
            ech_ext_offset = Some(ext_start);
        } else if ext_type == 0x0000 && ext_len >= 5 && found_sni.is_none() {
            let mut sni_pos = pos + 2;
            while sni_pos + 3 <= pos + ext_len {
                let name_type = payload[sni_pos];
                let name_len =
                    u16::from_be_bytes([payload[sni_pos + 1], payload[sni_pos + 2]]) as usize;
                sni_pos += 3;
                if name_type == 0 && name_len >= 3 && sni_pos + name_len <= pos + ext_len {
                    let sni_bytes = &payload[sni_pos..sni_pos + name_len];
                    if let Ok(raw) = std::str::from_utf8(sni_bytes) {
                        if is_plausible_hostname(raw) {
                            let sni = raw.to_ascii_lowercase();
                            let (sld, midsld, endhost) = compute_host_offsets(&sni, sni_pos);
                            found_sni = Some(TlsClientHelloInfo {
                                sni,
                                sni_offset: sni_pos,
                                sni_ext_offset: ext_start,
                                sld_offset: sld,
                                midsld_offset: midsld,
                                endhost_offset: endhost,
                                has_ech: false,
                                ech_ext_offset: None,
                            });
                            break;
                        }
                    }
                }
                sni_pos += name_len;
            }
        }

        pos += ext_len;
    }

    if let Some(mut info) = found_sni {
        info.ech_ext_offset = ech_ext_offset;
        info.has_ech = ech_ext_offset.is_some() || is_ech_outer_sni(&info.sni);
        return Some(info);
    }

    if let Some(ech_off) = ech_ext_offset {
        let sni_pos = (ech_off + 4).min(payload.len().saturating_sub(1));
        return Some(TlsClientHelloInfo {
            sni: "cloudflare-ech.com".to_string(),
            sni_offset: sni_pos,
            sni_ext_offset: ech_off,
            sld_offset: sni_pos,
            midsld_offset: (sni_pos + 4).min(payload.len().saturating_sub(1)),
            endhost_offset: (sni_pos + 8).min(payload.len()),
            has_ech: true,
            ech_ext_offset: Some(ech_off),
        });
    }

    None
}

pub fn scan_sni_extension_bytes(payload: &[u8]) -> Option<TlsClientHelloInfo> {
    if payload.len() < 12 {
        return None;
    }
    let ech_off = scan_ech_extension_offset(payload);
    for i in 0..payload.len().saturating_sub(11) {
        if payload[i] != 0x00 || payload[i + 1] != 0x00 || payload[i + 6] != 0x00 {
            continue;
        }
        let ext_len = u16::from_be_bytes([payload[i + 2], payload[i + 3]]) as usize;
        let list_len = u16::from_be_bytes([payload[i + 4], payload[i + 5]]) as usize;
        let name_len = u16::from_be_bytes([payload[i + 7], payload[i + 8]]) as usize;
        if !(7..=260).contains(&ext_len)
            || list_len + 2 != ext_len
            || name_len + 3 != list_len
            || name_len < 4
            || i + 9 + name_len > payload.len()
        {
            continue;
        }
        let sni_start = i + 9;
        if let Ok(raw) = std::str::from_utf8(&payload[sni_start..sni_start + name_len]) {
            if is_plausible_hostname(raw) {
                let sni = raw.to_ascii_lowercase();
                let (sld, midsld, endhost) = compute_host_offsets(&sni, sni_start);
                let has_ech = ech_off.is_some() || is_ech_outer_sni(&sni);
                return Some(TlsClientHelloInfo {
                    sni,
                    sni_offset: sni_start,
                    sni_ext_offset: i,
                    sld_offset: sld,
                    midsld_offset: midsld,
                    endhost_offset: endhost,
                    has_ech,
                    ech_ext_offset: ech_off,
                });
            }
        }
    }
    None
}

fn scan_ech_extension_offset(payload: &[u8]) -> Option<usize> {
    if payload.len() < 8 {
        return None;
    }
    for i in 0..payload.len().saturating_sub(6) {
        if payload[i] == 0xFE && payload[i + 1] == 0x0D {
            let ext_len = u16::from_be_bytes([payload[i + 2], payload[i + 3]]) as usize;
            let ech_type = payload[i + 4]; // 0 = outer, 1 = inner
            if (ech_type == 0 || ech_type == 1) && (16..=2048).contains(&ext_len) {
                return Some(i);
            }
        }
    }
    None
}

fn is_plausible_hostname(raw: &str) -> bool {
    if raw.len() < 4 || raw.len() > 253 || !raw.contains('.') {
        return false;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    raw.split('.')
        .all(|part| !part.is_empty() && !part.starts_with('-') && !part.ends_with('-'))
}

pub fn parse_http_request(payload: &[u8]) -> Option<HttpRequestInfo> {
    const METHODS: &[&[u8]] = &[
        b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ",
    ];
    if !METHODS.iter().any(|m| payload.starts_with(m)) {
        return None;
    }

    let text = std::str::from_utf8(payload).ok()?;
    let mut offset = 0usize;
    let mut host_info: Option<HttpRequestInfo> = None;
    let mut is_upgrade = false;

    for line in text.split('\n') {
        let line_len = line.len() + 1;
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            break;
        }
        let trimmed_bytes = trimmed.as_bytes();
        if host_info.is_none()
            && trimmed_bytes.len() > 5
            && trimmed_bytes[..5].eq_ignore_ascii_case(b"host:")
        {
            let raw_val = &trimmed[5..];
            let leading_ws = raw_val.len() - raw_val.trim_start().len();
            let host_value_offset = offset + 5 + leading_ws;
            let host_only = raw_val
                .trim()
                .split(':')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if !host_only.is_empty() {
                let (sld, midsld, endhost) = compute_host_offsets(&host_only, host_value_offset);
                host_info = Some(HttpRequestInfo {
                    host: host_only,
                    host_header_offset: offset,
                    host_value_offset,
                    sld_offset: sld,
                    midsld_offset: midsld,
                    endhost_offset: endhost,
                    is_upgrade: false,
                });
            }
        } else if trimmed_bytes.len() > 8
            && trimmed_bytes[..8].eq_ignore_ascii_case(b"upgrade:")
        {
            let val = trimmed[8..].trim().to_ascii_lowercase();
            if val.contains("websocket") || val.contains("h2c") {
                is_upgrade = true;
            }
        }
        offset += line_len;
    }

    if let Some(mut info) = host_info {
        info.is_upgrade = is_upgrade;
        return Some(info);
    }
    None
}

pub fn is_quic_initial(payload: &[u8]) -> bool {
    if payload.len() < 16 {
        return false;
    }
    let first = payload[0];
    if (first & 0xC0) != 0xC0 {
        return false;
    }
    let version = u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let long_type = (first & 0x30) >> 4;
    (version == 0x0000_0001 && long_type == 0)
        || (version == 0x6b33_43cf && long_type == 1)
        || ((version & 0xFFFF_FF00) == 0xFF00_0000 && long_type == 0)
}

pub fn is_discord_or_stun_udp(payload: &[u8]) -> bool {
    if payload.len() >= 20
        && (payload[0] & 0xC0) == 0
        && (payload[3] & 0x03) == 0
        && payload[4..8] == [0x21, 0x12, 0xA4, 0x42]
    {
        let msg_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
        if msg_len <= payload.len() - 20 {
            return true;
        }
    }
    payload.len() == 74
        && payload[0] == 0x00
        && payload[1] == 0x01
        && payload[2] == 0x00
        && payload[3] == 0x46
        && payload[8..72].iter().all(|&b| b == 0)
}

fn compute_host_offsets(domain: &str, base_offset: usize) -> (usize, usize, usize) {
    let endhost = base_offset + domain.len();
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() >= 2 {
        let sld_index = labels.len() - 2;
        let prefix_len: usize = labels[..sld_index].iter().map(|s| s.len() + 1).sum();
        let sld_len = labels[sld_index].len();
        let sld = base_offset + prefix_len;
        let midsld = sld + (sld_len / 2).max(1);
        (sld, midsld, endhost)
    } else {
        let midsld = base_offset + (domain.len() / 2).max(1);
        (base_offset, midsld, endhost)
    }
}

pub fn fill_fake_tls_with_dupsid(
    base_fake: &[u8],
    real_payload: &[u8],
    salt: u32,
    out: &mut Vec<u8>,
) {
    out.clear();
    out.extend_from_slice(base_fake);
    if out.len() >= 43 {
        let mut state = salt ^ 0x9E37_79B9;
        for b in &mut out[11..43] {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *b ^= (state >> 24) as u8;
        }
    }
    if out.len() >= 76
        && out[43] == 32
        && real_payload.len() >= 76
        && real_payload[0] == 0x16
        && real_payload[5] == 0x01
        && real_payload[43] == 32
    {
        out[44..76].copy_from_slice(&real_payload[44..76]);
    }
}

pub fn fill_cloned_tls_client_hello(
    orig_payload: &[u8],
    fake_sni: &str,
    salt: u32,
    keep_session_id: bool,
    out: &mut Vec<u8>,
) -> bool {
    let new_sni = fake_sni.trim();
    if new_sni.is_empty() || !new_sni.is_ascii() || new_sni.len() > 250 {
        return false;
    }
    if !is_tls_client_hello_start(orig_payload) {
        return false;
    }
    let rec_len = u16::from_be_bytes([orig_payload[3], orig_payload[4]]) as usize;
    if 5 + rec_len != orig_payload.len() || rec_len < 42 {
        return false;
    }
    let hs_len = ((orig_payload[6] as usize) << 16)
        | ((orig_payload[7] as usize) << 8)
        | (orig_payload[8] as usize);
    if hs_len + 4 != rec_len {
        return false;
    }

    let sid_len_pos = 5 + 4 + 2 + 32;
    if sid_len_pos >= orig_payload.len() {
        return false;
    }
    let sid_len = orig_payload[sid_len_pos] as usize;
    let mut pos = sid_len_pos + 1 + sid_len;
    if pos + 2 > orig_payload.len() {
        return false;
    }

    let cipher_len = u16::from_be_bytes([orig_payload[pos], orig_payload[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos + 1 > orig_payload.len() {
        return false;
    }

    let comp_len = orig_payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > orig_payload.len() {
        return false;
    }

    let ext_total_pos = pos;
    let ext_total_len = u16::from_be_bytes([orig_payload[pos], orig_payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos + ext_total_len;
    if ext_end > orig_payload.len() {
        return false;
    }

    let mut sni_loc: Option<(usize, usize, usize, usize, usize)> = None;
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([orig_payload[pos], orig_payload[pos + 1]]);
        let ext_len_pos = pos + 2;
        let ext_len = u16::from_be_bytes([orig_payload[ext_len_pos], orig_payload[ext_len_pos + 1]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len_pos = pos;
            let mut sni_pos = pos + 2;
            while sni_pos + 3 <= pos + ext_len {
                let name_type = orig_payload[sni_pos];
                let name_len_pos = sni_pos + 1;
                let name_len =
                    u16::from_be_bytes([orig_payload[name_len_pos], orig_payload[name_len_pos + 1]]) as usize;
                sni_pos += 3;
                if name_type == 0 && name_len >= 3 && sni_pos + name_len <= pos + ext_len {
                    sni_loc = Some((
                        ext_len_pos,
                        list_len_pos,
                        name_len_pos,
                        sni_pos,
                        sni_pos + name_len,
                    ));
                    break;
                }
                sni_pos += name_len;
            }
            if sni_loc.is_some() {
                break;
            }
        }
        pos += ext_len;
    }

    let Some((ext_len_pos, list_len_pos, name_len_pos, name_start, name_end)) = sni_loc else {
        return false;
    };

    let old_name_len = name_end - name_start;
    let delta = new_sni.len() as isize - old_name_len as isize;

    let patch_u16 = |val: usize| -> Option<u16> {
        let next = val as isize + delta;
        if next >= 0 && next <= u16::MAX as isize {
            Some(next as u16)
        } else {
            None
        }
    };

    let Some(new_rec_len) = patch_u16(rec_len) else {
        return false;
    };
    let Some(new_hs_len) = (hs_len as isize + delta)
        .try_into()
        .ok()
        .filter(|&v: &usize| v <= 0xFF_FFFF)
    else {
        return false;
    };
    let Some(new_ext_total) = patch_u16(ext_total_len) else {
        return false;
    };
    let old_sni_ext_len = u16::from_be_bytes([orig_payload[ext_len_pos], orig_payload[ext_len_pos + 1]]) as usize;
    let Some(new_sni_ext_len) = patch_u16(old_sni_ext_len) else {
        return false;
    };
    let old_list_len = u16::from_be_bytes([orig_payload[list_len_pos], orig_payload[list_len_pos + 1]]) as usize;
    let Some(new_list_len) = patch_u16(old_list_len) else {
        return false;
    };
    let new_name_len = new_sni.len() as u16;

    out.clear();
    out.reserve((orig_payload.len() as isize + delta) as usize);
    out.extend_from_slice(&orig_payload[..name_start]);
    out.extend_from_slice(new_sni.as_bytes());
    out.extend_from_slice(&orig_payload[name_end..]);

    out[3..5].copy_from_slice(&new_rec_len.to_be_bytes());
    out[6] = ((new_hs_len >> 16) & 0xFF) as u8;
    out[7] = ((new_hs_len >> 8) & 0xFF) as u8;
    out[8] = (new_hs_len & 0xFF) as u8;
    out[ext_total_pos..ext_total_pos + 2].copy_from_slice(&new_ext_total.to_be_bytes());
    out[ext_len_pos..ext_len_pos + 2].copy_from_slice(&new_sni_ext_len.to_be_bytes());
    out[list_len_pos..list_len_pos + 2].copy_from_slice(&new_list_len.to_be_bytes());
    out[name_len_pos..name_len_pos + 2].copy_from_slice(&new_name_len.to_be_bytes());

    let mut state = salt ^ 0x9E37_79B9;
    if state == 0 {
        state = 0xA5A5_5A5A;
    }
    for b in &mut out[11..43] {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        *b ^= (state & 0xFF) as u8;
    }
    if !keep_session_id && sid_len > 0 {
        for b in &mut out[sid_len_pos + 1..sid_len_pos + 1 + sid_len] {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            *b ^= (state & 0xFF) as u8;
        }
    }

    true
}

pub fn build_fake_tls_client_hello(sni: &str) -> Vec<u8> {
    let clean_sni = if sni.trim().is_empty() {
        "www.google.com"
    } else {
        sni.trim()
    };
    let sni_bytes = clean_sni.as_bytes();

    let mut sni_ext = Vec::with_capacity(9 + sni_bytes.len());
    let list_len = (3 + sni_bytes.len()) as u16;
    let ext_len = 2 + list_len;
    sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00);
    sni_ext.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(sni_bytes);

    let extra_exts: &[u8] = &[
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x0b, 0x00, 0x02, 0x01,
        0x00, 0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p',
        b'/', b'1', b'.', b'1', 0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,
    ];

    let mut exts = Vec::with_capacity(512);
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(extra_exts);

    let fixed_overhead = 5 + 4 + 2 + 32 + 1 + 32 + 2 + 14 + 2 + 2;
    let target_total = 517usize;
    let current_total = fixed_overhead + exts.len();
    if current_total + 4 < target_total {
        let pad_len = (target_total - current_total - 4) as u16;
        exts.extend_from_slice(&0x0015u16.to_be_bytes());
        exts.extend_from_slice(&pad_len.to_be_bytes());
        exts.resize(exts.len() + pad_len as usize, 0u8);
    }

    let mut random_bytes = [0u8; 32];
    let mut session_id = [0u8; 32];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut random_bytes);
    let _ = rng.fill(&mut session_id);

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random_bytes);
    body.push(32);
    body.extend_from_slice(&session_id);
    let ciphers: &[u8] = &[
        0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8,
    ];
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01);
    hs.push(((body_len >> 16) & 0xFF) as u8);
    hs.push(((body_len >> 8) & 0xFF) as u8);
    hs.push((body_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

pub fn build_fake_http_request(host: &str) -> Vec<u8> {
    let clean = if host.trim().is_empty() {
        "www.google.com"
    } else {
        host.trim()
    };
    format!("GET / HTTP/1.1\r\nHost: {clean}\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

pub fn build_fake_quic_initial() -> Vec<u8> {
    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    crate::engine::quic::build_valid_quic_v1_initial("www.google.com", &DCID)
}

pub fn build_fake_discord_voice_udp() -> Vec<u8> {
    const DCID: [u8; 20] = [
        0x56, 0x1F, 0x77, 0x0D, 0x18, 0x28, 0xD2, 0xED, 0x97, 0x1A, 0xAC, 0x85, 0x4B, 0x64,
        0xCA, 0x2D, 0xAA, 0x9D, 0xFA, 0xCC,
    ];
    crate::engine::quic::build_valid_quic_v1_initial("steamcommunity.com", &DCID)
}

pub fn build_fake_stun_request() -> Vec<u8> {
    let mut tx_id = [0u8; 12];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut tx_id);

    let mut pkt = Vec::with_capacity(100);
    pkt.extend_from_slice(&0x0001u16.to_be_bytes());
    pkt.extend_from_slice(&80u16.to_be_bytes());
    pkt.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    pkt.extend_from_slice(&tx_id);

    let mut attr_val = [0u8; 76];
    let _ = rng.fill(&mut attr_val);
    pkt.extend_from_slice(&0x8022u16.to_be_bytes());
    pkt.extend_from_slice(&76u16.to_be_bytes());
    pkt.extend_from_slice(&attr_val);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_client_hello_roundtrip() {
        let ch = build_fake_tls_client_hello("rr3---sn.googlevideo.com");
        let parsed = parse_tls_client_hello(&ch).expect("should parse generated ClientHello");
        assert_eq!(parsed.sni, "rr3---sn.googlevideo.com");
        assert!(parsed.midsld_offset > parsed.sni_offset);
        assert!(parsed.midsld_offset < parsed.sni_offset + parsed.sni.len());
    }

    #[test]
    fn scans_fragmented_pq_sni_continuation() {
        let ch = build_fake_tls_client_hello("rr1---sn-test.googlevideo.com");
        let tail = &ch[50..];
        let parsed = scan_sni_extension_bytes(tail).expect("should detect SNI in continuation packet");
        assert_eq!(parsed.sni, "rr1---sn-test.googlevideo.com");
    }

    #[test]
    fn http_host_parser_works() {
        let req = b"GET /watch?v=1 HTTP/1.1\r\nHost: www.youtube.com\r\nAccept: */*\r\n\r\n";
        let info = parse_http_request(req).expect("should parse HTTP");
        assert_eq!(info.host, "www.youtube.com");
        assert_eq!(
            &req[info.host_header_offset..info.host_header_offset + 5],
            b"Host:"
        );
    }

    #[test]
    fn quic_initial_detector_works() {
        let quic = build_fake_quic_initial();
        assert!(is_quic_initial(&quic));
        let dc_udp = build_fake_discord_voice_udp();
        assert!(is_quic_initial(&dc_udp));
        assert!(!is_quic_initial(b"not a quic packet at all"));
    }

    #[test]
    fn discord_voice_and_stun_l7_detector_matches_only_handshakes() {
        let mut ip_disc = vec![0u8; 74];
        ip_disc[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x46]);
        ip_disc[4..8].copy_from_slice(&[0x00, 0x00, 0x14, 0xAE]); // SSRC
        assert!(is_discord_or_stun_udp(&ip_disc));

        let mut stun = vec![0u8; 20];
        stun[0..2].copy_from_slice(&[0x00, 0x01]);
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
        assert!(is_discord_or_stun_udp(&stun));

        let mut rtp = vec![0u8; 74];
        rtp[0] = 0x80;
        rtp[1] = 0x78;
        assert!(!is_discord_or_stun_udp(&rtp));
    }

    #[test]
    fn detects_tls_ech_extension_0xfe0d_and_outer_sni() {
        let mut ch = build_fake_tls_client_hello("cloudflare-ech.com");
        let ech_ext_len: u16 = 24;
        let extra_bytes = 4 + ech_ext_len as usize;
        let rec_len = u16::from_be_bytes([ch[3], ch[4]]) as usize + extra_bytes;
        ch[3..5].copy_from_slice(&(rec_len as u16).to_be_bytes());
        let hs_len = ((ch[6] as usize) << 16) | ((ch[7] as usize) << 8) | (ch[8] as usize);
        let new_hs_len = hs_len + extra_bytes;
        ch[6] = ((new_hs_len >> 16) & 0xFF) as u8;
        ch[7] = ((new_hs_len >> 8) & 0xFF) as u8;
        ch[8] = (new_hs_len & 0xFF) as u8;

        let sid_len = ch[43] as usize;
        let cs_pos = 44 + sid_len;
        let cs_len = u16::from_be_bytes([ch[cs_pos], ch[cs_pos + 1]]) as usize;
        let comp_pos = cs_pos + 2 + cs_len;
        let comp_len = ch[comp_pos] as usize;
        let ext_len_pos = comp_pos + 1 + comp_len;
        let old_ext_len = u16::from_be_bytes([ch[ext_len_pos], ch[ext_len_pos + 1]]) as usize;
        ch[ext_len_pos..ext_len_pos + 2]
            .copy_from_slice(&((old_ext_len + extra_bytes) as u16).to_be_bytes());

        let ech_offset = ch.len();
        ch.extend_from_slice(&0xFE0Du16.to_be_bytes());
        ch.extend_from_slice(&ech_ext_len.to_be_bytes());
        ch.push(0x00); // outer ECH
        ch.extend_from_slice(&[0xAB; 23]);

        let info = parse_tls_client_hello(&ch).expect("should parse ECH ClientHello");
        assert_eq!(info.sni, "cloudflare-ech.com");
        assert!(info.has_ech);
        assert_eq!(info.ech_ext_offset, Some(ech_offset));
    }

    #[test]
    fn detects_websocket_and_h2c_http_upgrade_requests() {
        let ws_req = b"GET /?v=10&encoding=json HTTP/1.1\r\nHost: gateway.discord.gg:8443\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        let info = parse_http_request(ws_req).expect("should parse WS upgrade");
        assert_eq!(info.host, "gateway.discord.gg");
        assert!(info.is_upgrade);

        let h2c_req = b"GET /api HTTP/1.1\r\nHost: api.figma.com\r\nUpgrade: h2c\r\n\r\n";
        let info2 = parse_http_request(h2c_req).expect("should parse h2c upgrade");
        assert!(info2.is_upgrade);

        let plain = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(!parse_http_request(plain).unwrap().is_upgrade);

        let utf8_req = "GET /🚀 HTTP/1.1\r\nX-aaф: 1\r\nHost: example.com\r\n\r\n".as_bytes();
        assert_eq!(parse_http_request(utf8_req).unwrap().host, "example.com");
    }
}
