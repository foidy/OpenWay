use ring::aead::quic::{HeaderProtectionKey, AES_128 as QUIC_HP_AES_128};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};

use crate::engine::proto::{parse_tls_handshake_sni, scan_sni_extension_bytes};

// RFC 9001 Section 5.2 (QUIC v1)
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];

// RFC 9369 Section 3.3.1 (QUIC v2)
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d,
    0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
];

// QUIC draft-29..32
const QUIC_DRAFT29_SALT: [u8; 20] = [
    0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11,
    0xe0, 0x43, 0x90, 0xa8, 0x99,
];

const MAX_QUIC_PACKET_LEN: usize = 2048;
const MAX_CRYPTO_ASSEMBLE: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuicSniResult {
    Found(String),
    TruncatedClientHello,
    NotInitial,
}

struct FixedLen(usize);

impl KeyType for FixedLen {
    fn len(&self) -> usize {
        self.0
    }
}

struct QuicInitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> bool {
    let full_label_len = 6 + label.len();
    if full_label_len > 255 || out.len() > u16::MAX as usize {
        return false;
    }
    let mut info = [0u8; 64];
    let total_info = 2 + 1 + full_label_len + 1;
    if total_info > info.len() {
        return false;
    }
    let len_be = (out.len() as u16).to_be_bytes();
    info[0] = len_be[0];
    info[1] = len_be[1];
    info[2] = full_label_len as u8;
    info[3..9].copy_from_slice(b"tls13 ");
    info[9..9 + label.len()].copy_from_slice(label);
    info[9 + label.len()] = 0;

    let info_slices = [&info[..total_info]];
    let Ok(okm) = prk.expand(&info_slices, FixedLen(out.len())) else {
        return false;
    };
    okm.fill(out).is_ok()
}

fn derive_client_initial_keys(version: u32, dcid: &[u8]) -> Option<QuicInitialKeys> {
    let (salt_bytes, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        0x0000_0001 => (&QUIC_V1_SALT, b"quic key", b"quic iv", b"quic hp"),
        0x6b33_43cf => (&QUIC_V2_SALT, b"quicv2 key", b"quicv2 iv", b"quicv2 hp"),
        v if (v & 0xFFFF_FF00) == 0xFF00_0000 => {
            (&QUIC_DRAFT29_SALT, b"quic key", b"quic iv", b"quic hp")
        }
        _ => return None,
    };

    let salt = Salt::new(HKDF_SHA256, salt_bytes);
    let initial_prk = salt.extract(dcid);

    let mut client_secret = [0u8; 32];
    if !hkdf_expand_label(&initial_prk, b"client in", &mut client_secret) {
        return None;
    }
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    if !hkdf_expand_label(&client_prk, key_label, &mut key)
        || !hkdf_expand_label(&client_prk, iv_label, &mut iv)
        || !hkdf_expand_label(&client_prk, hp_label, &mut hp)
    {
        return None;
    }

    Some(QuicInitialKeys { key, iv, hp })
}

#[inline]
fn read_quic_varint(data: &[u8], cursor: &mut usize) -> Option<u64> {
    let first = *data.get(*cursor)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if *cursor + len > data.len() {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &data[*cursor + 1..*cursor + len] {
        val = (val << 8) | u64::from(b);
    }
    *cursor += len;
    Some(val)
}

pub fn parse_quic_initial_sni(udp_payload: &[u8]) -> QuicSniResult {
    if udp_payload.len() < 32 || udp_payload.len() > MAX_QUIC_PACKET_LEN {
        return QuicSniResult::NotInitial;
    }
    let first = udp_payload[0];
    if (first & 0xC0) != 0xC0 {
        return QuicSniResult::NotInitial;
    }

    let version = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    let long_type = (first & 0x30) >> 4;
    let is_initial = (version == 0x0000_0001 && long_type == 0)
        || (version == 0x6b33_43cf && long_type == 1)
        || ((version & 0xFFFF_FF00) == 0xFF00_0000 && long_type == 0);
    if !is_initial {
        return QuicSniResult::NotInitial;
    }

    let mut pos = 5usize;
    let dcid_len = *match udp_payload.get(pos) {
        Some(b) => b,
        None => return QuicSniResult::NotInitial,
    } as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len >= udp_payload.len() {
        return QuicSniResult::NotInitial;
    }
    let dcid = &udp_payload[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *match udp_payload.get(pos) {
        Some(b) => b,
        None => return QuicSniResult::NotInitial,
    } as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len >= udp_payload.len() {
        return QuicSniResult::NotInitial;
    }
    pos += scid_len;

    let Some(token_len_u64) = read_quic_varint(udp_payload, &mut pos) else {
        return QuicSniResult::NotInitial;
    };
    let token_len = token_len_u64 as usize;
    if pos.checked_add(token_len).is_none_or(|end| end >= udp_payload.len()) {
        return QuicSniResult::NotInitial;
    }
    pos += token_len;

    let Some(pkt_payload_len_u64) = read_quic_varint(udp_payload, &mut pos) else {
        return QuicSniResult::NotInitial;
    };
    let pkt_payload_len = pkt_payload_len_u64 as usize;
    let pn_offset = pos;

    if pkt_payload_len < 20
        || pn_offset + pkt_payload_len > udp_payload.len()
        || pn_offset + 20 > udp_payload.len()
    {
        return QuicSniResult::NotInitial;
    }

    let Some(keys) = derive_client_initial_keys(version, dcid) else {
        return QuicSniResult::NotInitial;
    };

    let Ok(hp_key) = HeaderProtectionKey::new(&QUIC_HP_AES_128, &keys.hp) else {
        return QuicSniResult::NotInitial;
    };
    let sample = &udp_payload[pn_offset + 4..pn_offset + 20];
    let Ok(mask) = hp_key.new_mask(sample) else {
        return QuicSniResult::NotInitial;
    };

    let pkt_total = pn_offset + pkt_payload_len;
    let mut work = [0u8; MAX_QUIC_PACKET_LEN];
    work[..pkt_total].copy_from_slice(&udp_payload[..pkt_total]);

    work[0] ^= mask[0] & 0x0F;
    let pn_len = ((work[0] & 0x03) as usize) + 1;
    if pn_offset + pn_len + 16 > pkt_total {
        return QuicSniResult::NotInitial;
    }

    let mut pn = 0u64;
    for i in 0..pn_len {
        work[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(work[pn_offset + i]);
    }

    let mut nonce_bytes = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let Ok(unbound) = UnboundKey::new(&AES_128_GCM, &keys.key) else {
        return QuicSniResult::NotInitial;
    };
    let aead_key = LessSafeKey::new(unbound);

    let aad_len = pn_offset + pn_len;
    let (header_aad, cipher_slice) = work[..pkt_total].split_at_mut(aad_len);
    let Ok(plaintext) = aead_key.open_in_place(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&*header_aad),
        cipher_slice,
    ) else {
        return QuicSniResult::NotInitial;
    };

    extract_sni_from_quic_frames(plaintext)
}

fn extract_sni_from_quic_frames(frames: &[u8]) -> QuicSniResult {
    let mut pos = 0usize;
    let mut saw_crypto = false;
    let mut crypto_buf = [0u8; MAX_CRYPTO_ASSEMBLE];
    let mut crypto_max_end = 0usize;
    let mut single_zero_slice: Option<&[u8]> = None;
    let mut crypto_frame_count = 0usize;

    while pos < frames.len() {
        let frame_type = frames[pos];
        pos += 1;
        match frame_type {
            0x00 => {
                while pos < frames.len() && frames[pos] == 0x00 {
                    pos += 1;
                }
            }
            0x01 => {}
            0x06 => {
                let Some(offset_u64) = read_quic_varint(frames, &mut pos) else {
                    break;
                };
                let Some(len_u64) = read_quic_varint(frames, &mut pos) else {
                    break;
                };
                let offset = offset_u64 as usize;
                let len = len_u64 as usize;
                if pos.checked_add(len).is_none_or(|end| end > frames.len()) {
                    break;
                }
                let data = &frames[pos..pos + len];
                pos += len;
                saw_crypto = true;
                crypto_frame_count += 1;

                if crypto_frame_count == 1 && offset == 0 {
                    single_zero_slice = Some(data);
                } else if let Some(prev) = single_zero_slice.take() {
                    let copy_len = prev.len().min(MAX_CRYPTO_ASSEMBLE);
                    crypto_buf[..copy_len].copy_from_slice(&prev[..copy_len]);
                    crypto_max_end = crypto_max_end.max(copy_len);
                }

                if single_zero_slice.is_none() && offset < MAX_CRYPTO_ASSEMBLE {
                    let copy_len = len.min(MAX_CRYPTO_ASSEMBLE - offset);
                    crypto_buf[offset..offset + copy_len].copy_from_slice(&data[..copy_len]);
                    crypto_max_end = crypto_max_end.max(offset + copy_len);
                }
            }
            0x02 | 0x03 => {
                let _largest = read_quic_varint(frames, &mut pos);
                let _delay = read_quic_varint(frames, &mut pos);
                let Some(range_count) = read_quic_varint(frames, &mut pos) else {
                    break;
                };
                let _first_range = read_quic_varint(frames, &mut pos);
                for _ in 0..range_count.min(32) {
                    if read_quic_varint(frames, &mut pos).is_none()
                        || read_quic_varint(frames, &mut pos).is_none()
                    {
                        break;
                    }
                }
                if frame_type == 0x03 {
                    let _ = read_quic_varint(frames, &mut pos);
                    let _ = read_quic_varint(frames, &mut pos);
                    let _ = read_quic_varint(frames, &mut pos);
                }
            }
            _ => break,
        }
    }

    if !saw_crypto {
        return QuicSniResult::NotInitial;
    }

    let crypto_data = match single_zero_slice {
        Some(s) => s,
        None => &crypto_buf[..crypto_max_end],
    };

    if let Some(sni) = parse_tls_handshake_sni(crypto_data) {
        return QuicSniResult::Found(sni);
    }
    if let Some(info) = scan_sni_extension_bytes(crypto_data) {
        return QuicSniResult::Found(info.sni);
    }

    if crypto_data.first().copied() == Some(0x01) {
        QuicSniResult::TruncatedClientHello
    } else {
        QuicSniResult::NotInitial
    }
}

fn encode_quic_varint_2b_pub(v: usize, out: &mut Vec<u8>) {
    if v < 64 {
        out.push(v as u8);
    } else {
        let enc = (v as u16) | 0x4000;
        out.extend_from_slice(&enc.to_be_bytes());
    }
}

fn build_quic_tls13_client_hello(sni: &str, scid: &[u8]) -> Vec<u8> {
    let clean_sni = if sni.trim().is_empty() {
        "steamcommunity.com"
    } else {
        sni.trim()
    };
    let sni_bytes = clean_sni.as_bytes();

    let mut exts = Vec::with_capacity(256);

    let list_len = (3 + sni_bytes.len()) as u16;
    let sni_ext_len = 2 + list_len;
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&sni_ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(sni_bytes);

    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);

    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ]);

    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3']);

    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);

    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);

    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&[
        0x3a, 0x91, 0x4c, 0x82, 0x15, 0x7e, 0xd4, 0x09, 0x6b, 0x23, 0xf8, 0x51, 0xac, 0xe0, 0x47,
        0x9d, 0x12, 0x65, 0xba, 0x08, 0x3f, 0xc7, 0x94, 0x2e, 0x71, 0xd5, 0x80, 0x4a, 0xe3, 0x19,
        0x5c, 0x64,
    ]);

    let mut tp = Vec::with_capacity(48);
    tp.extend_from_slice(&[0x01, 0x04, 0x80, 0x00, 0x75, 0x30]);
    tp.extend_from_slice(&[0x03, 0x02, 0x45, 0xc0]);
    tp.extend_from_slice(&[0x04, 0x04, 0x80, 0x10, 0x00, 0x00]);
    tp.extend_from_slice(&[0x08, 0x02, 0x40, 0x64]);
    tp.push(0x0f);
    tp.push(scid.len() as u8);
    tp.extend_from_slice(scid);

    exts.extend_from_slice(&0x0039u16.to_be_bytes());
    exts.extend_from_slice(&(tp.len() as u16).to_be_bytes());
    exts.extend_from_slice(&tp);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&[
        0x91, 0x4a, 0xc3, 0x28, 0x7f, 0x0e, 0x52, 0xb9, 0x64, 0x1d, 0x88, 0xfa, 0x31, 0x70, 0xce,
        0x45, 0x2b, 0x89, 0xd1, 0x06, 0x5f, 0xa2, 0x7c, 0x34, 0xe8, 0x11, 0x69, 0xbd, 0x40, 0x95,
        0x22, 0x7e,
    ]);
    body.push(0); // legacy_session_id MUST be empty in QUIC (RFC 9001 §8.4)
    let ciphers: &[u8] = &[0x13, 0x01, 0x13, 0x02, 0x13, 0x03];
    body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
    body.extend_from_slice(ciphers);
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = [0]
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let body_len = body.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01); // HandshakeType::client_hello
    hs.push(((body_len >> 16) & 0xFF) as u8);
    hs.push(((body_len >> 8) & 0xFF) as u8);
    hs.push((body_len & 0xFF) as u8);
    hs.extend_from_slice(&body);
    hs
}

pub fn build_valid_quic_v1_initial(sni: &str, dcid: &[u8]) -> Vec<u8> {
    let dcid_len = dcid.len().clamp(8, 20);
    let dcid_slice = &dcid[..dcid_len];
    let scid: [u8; 20] = [
        0x44, 0x84, 0xe2, 0x9d, 0x57, 0x11, 0x8f, 0xc0, 0xe3, 0x10, 0x62, 0x27, 0xba, 0xc9, 0x3c,
        0xe8, 0x6b, 0xbd, 0x4d, 0xf3,
    ];
    let handshake = build_quic_tls13_client_hello(sni, &scid);

    let hdr_len = 1 + 4 + 1 + dcid_len + 1 + scid.len() + 1 + 4 + 1;
    let target_total = 1200usize;
    let plaintext_target = target_total.saturating_sub(hdr_len + 16);

    let mut frames = Vec::with_capacity(plaintext_target);
    frames.push(0x06); // CRYPTO frame
    frames.push(0x00); // offset = 0
    encode_quic_varint_2b_pub(handshake.len(), &mut frames);
    frames.extend_from_slice(&handshake);
    if frames.len() < plaintext_target {
        frames.resize(plaintext_target, 0x00); // PADDING frames to exact 1200-byte QUIC Initial minimum
    }

    let Some(keys) = derive_client_initial_keys(0x0000_0001, dcid_slice) else {
        return vec![0u8; 1200];
    };

    let mut hdr = Vec::with_capacity(hdr_len);
    hdr.push(0xC0); // Long Header, Fixed Bit=1, Initial (00), 1-byte PN (00)
    hdr.extend_from_slice(&0x0000_0001u32.to_be_bytes());
    hdr.push(dcid_len as u8);
    hdr.extend_from_slice(dcid_slice);
    hdr.push(scid.len() as u8);
    hdr.extend_from_slice(&scid);
    hdr.push(0); // Token len

    let pn_byte: [u8; 1] = [0x00]; // RFC 9000 §12.3: first QUIC Initial packet starts at PN = 0
    let payload_len = (pn_byte.len() + frames.len() + 16) as u32;
    let encoded_len = payload_len | 0x8000_0000; // 4-byte QUIC varint length (standard Chrome/quiche layout)
    hdr.extend_from_slice(&encoded_len.to_be_bytes());
    let pn_offset = hdr.len();
    hdr.extend_from_slice(&pn_byte);

    let nonce_bytes = keys.iv;

    let Ok(unbound) = UnboundKey::new(&AES_128_GCM, &keys.key) else {
        return vec![0u8; 1200];
    };
    let aead_key = LessSafeKey::new(unbound);
    let mut ct = frames;
    if aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(hdr.as_slice()),
            &mut ct,
        )
        .is_err()
    {
        return vec![0u8; 1200];
    }

    let mut pkt = hdr;
    pkt.extend_from_slice(&ct);

    if let Ok(hp_key) = HeaderProtectionKey::new(&QUIC_HP_AES_128, &keys.hp) {
        if pkt.len() >= pn_offset + 20 {
            let mut sample = [0u8; 16];
            sample.copy_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
            if let Ok(mask) = hp_key.new_mask(&sample) {
                pkt[0] ^= mask[0] & 0x0F;
                pkt[pn_offset] ^= mask[1];
            }
        }
    }

    pkt
}

pub fn split_quic_initial_crypto_frames(udp_payload: &[u8]) -> Option<Vec<u8>> {
    if udp_payload.len() < 32 || udp_payload.len() > MAX_QUIC_PACKET_LEN {
        return None;
    }
    let first = udp_payload[0];
    if (first & 0xC0) != 0xC0 {
        return None;
    }

    let version = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    let long_type = (first & 0x30) >> 4;
    let is_initial = (version == 0x0000_0001 && long_type == 0)
        || (version == 0x6b33_43cf && long_type == 1)
        || ((version & 0xFFFF_FF00) == 0xFF00_0000 && long_type == 0);
    if !is_initial {
        return None;
    }

    let mut pos = 5usize;
    let dcid_len = *udp_payload.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len >= udp_payload.len() {
        return None;
    }
    let dcid = &udp_payload[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *udp_payload.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len >= udp_payload.len() {
        return None;
    }
    pos += scid_len;

    let token_len = read_quic_varint(udp_payload, &mut pos)? as usize;
    if pos.checked_add(token_len).is_none_or(|end| end >= udp_payload.len()) {
        return None;
    }
    pos += token_len;

    let pkt_payload_len = read_quic_varint(udp_payload, &mut pos)? as usize;
    let pn_offset = pos;
    if pkt_payload_len < 24
        || pn_offset + pkt_payload_len > udp_payload.len()
        || pn_offset + 20 > udp_payload.len()
    {
        return None;
    }

    let keys = derive_client_initial_keys(version, dcid)?;
    let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &keys.hp).ok()?;
    let sample = &udp_payload[pn_offset + 4..pn_offset + 20];
    let mask = hp_key.new_mask(sample).ok()?;

    let pkt_total = pn_offset + pkt_payload_len;
    let mut work = udp_payload[..pkt_total].to_vec();

    work[0] ^= mask[0] & 0x0F;
    let pn_len = ((work[0] & 0x03) as usize) + 1;
    if pn_len > 4 || pn_offset + pn_len + 16 > pkt_total {
        return None;
    }

    let mut pn = 0u64;
    for i in 0..pn_len {
        work[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | u64::from(work[pn_offset + i]);
    }

    let mut nonce_bytes = keys.iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let aead_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).ok()?);
    let aad_len = pn_offset + pn_len;
    let (header_aad, cipher_slice) = work.split_at_mut(aad_len);
    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&*header_aad),
            cipher_slice,
        )
        .ok()?;
    let orig_pt_len = plaintext.len();

    let mut fpos = 0usize;
    let mut crypto_data: Option<&[u8]> = None;
    let mut had_ping = false;
    while fpos < plaintext.len() {
        match plaintext[fpos] {
            0x00 => {
                fpos += 1;
                while fpos < plaintext.len() && plaintext[fpos] == 0x00 {
                    fpos += 1;
                }
            }
            0x01 => {
                had_ping = true;
                fpos += 1;
            }
            0x06 => {
                if crypto_data.is_some() {
                    return None;
                }
                fpos += 1;
                let off = read_quic_varint(plaintext, &mut fpos)? as usize;
                let len = read_quic_varint(plaintext, &mut fpos)? as usize;
                if off != 0 || fpos + len > plaintext.len() || len < 48 {
                    return None;
                }
                crypto_data = Some(&plaintext[fpos..fpos + len]);
                fpos += len;
            }
            _ => return None,
        }
    }

    let ch = crypto_data?;
    let split_pos = if let Some(sni_info) = scan_sni_extension_bytes(ch) {
        sni_info.midsld_offset.clamp(8, ch.len() - 8)
    } else {
        (ch.len() / 2).clamp(8, ch.len() - 8)
    };

    let part1 = &ch[..split_pos];
    let part2 = &ch[split_pos..];

    let mut new_frames = Vec::with_capacity(orig_pt_len);
    if had_ping {
        new_frames.push(0x01);
    }
    new_frames.push(0x06);
    encode_quic_varint_2b_pub(split_pos, &mut new_frames);
    encode_quic_varint_2b_pub(part2.len(), &mut new_frames);
    new_frames.extend_from_slice(part2);

    new_frames.push(0x06);
    new_frames.push(0x00); // offset = 0
    encode_quic_varint_2b_pub(part1.len(), &mut new_frames);
    new_frames.extend_from_slice(part1);

    // Must fit within the exact original plaintext length so wire header Length varint & coalesced packets stay identical
    if new_frames.len() > orig_pt_len {
        return None;
    }
    new_frames.resize(orig_pt_len, 0x00);

    let hdr_unprotected = &work[..aad_len];
    let mut sealed = new_frames;
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(hdr_unprotected),
            &mut sealed,
        )
        .ok()?;

    let mut out = Vec::with_capacity(udp_payload.len());
    out.extend_from_slice(hdr_unprotected);
    out.extend_from_slice(&sealed);

    if out.len() < pn_offset + 20 {
        return None;
    }
    let mut new_sample = [0u8; 16];
    new_sample.copy_from_slice(&out[pn_offset + 4..pn_offset + 20]);
    let new_mask = hp_key.new_mask(&new_sample).ok()?;
    out[0] ^= new_mask[0] & 0x0F;
    for i in 0..pn_len {
        out[pn_offset + i] ^= new_mask[1 + i];
    }

    if pkt_total < udp_payload.len() {
        out.extend_from_slice(&udp_payload[pkt_total..]);
    }
    debug_assert_eq!(out.len(), udp_payload.len());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::proto::build_fake_tls_client_hello;

    fn encode_quic_varint_2b(v: usize, out: &mut Vec<u8>) {
        if v < 64 {
            out.push(v as u8);
        } else {
            let enc = (v as u16) | 0x4000;
            out.extend_from_slice(&enc.to_be_bytes());
        }
    }

    fn build_encrypted_quic_initial(version: u32, dcid: &[u8], pn: u32, frames: &[u8]) -> Vec<u8> {
        let keys = derive_client_initial_keys(version, dcid).expect("valid version");
        let first_byte = if version == 0x6b33_43cf {
            0xD1u8 // QUIC v2 Initial (type=1), 2-byte PN (01)
        } else {
            0xC1u8 // QUIC v1 Initial (type=0), 2-byte PN (01)
        };

        let mut hdr = Vec::new();
        hdr.push(first_byte);
        hdr.extend_from_slice(&version.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(dcid);
        hdr.push(0); // SCID len
        hdr.push(0); // Token len

        let pn_bytes = (pn as u16).to_be_bytes();
        let payload_len = pn_bytes.len() + frames.len() + 16;
        encode_quic_varint_2b(payload_len, &mut hdr);
        let pn_offset = hdr.len();
        hdr.extend_from_slice(&pn_bytes);

        let mut nonce_bytes = keys.iv;
        let pn_be = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce_bytes[4 + i] ^= pn_be[i];
        }

        let aead_key =
            LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).expect("aead key"));
        let mut ct = frames.to_vec();
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(hdr.as_slice()),
                &mut ct,
            )
            .expect("seal");

        let mut pkt = hdr;
        pkt.extend_from_slice(&ct);

        let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &keys.hp).expect("hp key");
        let sample = pkt[pn_offset + 4..pn_offset + 20].to_vec();
        let mask = hp_key.new_mask(&sample).expect("mask");
        pkt[0] ^= mask[0] & 0x0F;
        pkt[pn_offset] ^= mask[1];
        pkt[pn_offset + 1] ^= mask[2];
        pkt
    }

    #[test]
    fn matches_rfc9001_appendix_a1_key_derivation() {
        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let keys = derive_client_initial_keys(0x0000_0001, &dcid).expect("v1 keys");
        assert_eq!(
            keys.key,
            [
                0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46, 0x77, 0x30, 0xef, 0xcb, 0xe3,
                0xb1, 0xa2, 0x2d
            ]
        );
        assert_eq!(
            keys.iv,
            [0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c]
        );
        assert_eq!(
            keys.hp,
            [
                0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10, 0x28, 0x3a, 0x1e, 0x99, 0x33,
                0xad, 0xed, 0xd2
            ]
        );
    }

    #[test]
    fn decrypts_quic_v1_and_v2_initial_sni() {
        let ch_record = build_fake_tls_client_hello("rr3---sn.googlevideo.com");
        let handshake = &ch_record[5..]; // strip 5-byte TLS record header

        let mut frames = Vec::new();
        frames.push(0x06); // CRYPTO
        frames.push(0x00); // offset = 0
        encode_quic_varint_2b(handshake.len(), &mut frames);
        frames.extend_from_slice(handshake);
        frames.resize(1100, 0x00); // PADDING

        let dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let pkt_v1 = build_encrypted_quic_initial(0x0000_0001, &dcid, 1, &frames);
        assert_eq!(
            parse_quic_initial_sni(&pkt_v1),
            QuicSniResult::Found("rr3---sn.googlevideo.com".to_string())
        );

        let pkt_v2 = build_encrypted_quic_initial(0x6b33_43cf, &dcid, 2, &frames);
        assert_eq!(
            parse_quic_initial_sni(&pkt_v2),
            QuicSniResult::Found("rr3---sn.googlevideo.com".to_string())
        );

        let mut hdr = Vec::new();
        let keys = derive_client_initial_keys(0x0000_0001, &dcid).unwrap();
        hdr.push(0xC0u8); // 1-byte PN
        hdr.extend_from_slice(&0x0000_0001u32.to_be_bytes());
        hdr.push(dcid.len() as u8);
        hdr.extend_from_slice(&dcid);
        hdr.push(8);
        hdr.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44]);
        hdr.push(0); // token len
        let payload_len = 1 + frames.len() + 16;
        encode_quic_varint_2b(payload_len, &mut hdr);
        let pn_offset = hdr.len();
        hdr.push(0x00); // PN = 0
        let aead_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).unwrap());
        let mut ct = frames.clone();
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(keys.iv),
                Aad::from(hdr.as_slice()),
                &mut ct,
            )
            .unwrap();
        let mut pkt_1b = hdr;
        pkt_1b.extend_from_slice(&ct);
        let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &keys.hp).unwrap();
        let sample = pkt_1b[pn_offset + 4..pn_offset + 20].to_vec();
        let mask = hp_key.new_mask(&sample).unwrap();
        pkt_1b[0] ^= mask[0] & 0x0F;
        pkt_1b[pn_offset] ^= mask[1];
        assert_eq!(
            parse_quic_initial_sni(&pkt_1b),
            QuicSniResult::Found("rr3---sn.googlevideo.com".to_string())
        );
    }

    #[test]
    fn handles_multi_crypto_frames_and_truncated_client_hello() {
        let ch_record = build_fake_tls_client_hello("discord.com");
        let handshake = &ch_record[5..];
        let split = 48;

        let mut frames = Vec::new();
        frames.push(0x06);
        encode_quic_varint_2b(split, &mut frames);
        encode_quic_varint_2b(handshake.len() - split, &mut frames);
        frames.extend_from_slice(&handshake[split..]);

        frames.push(0x06);
        encode_quic_varint_2b(0, &mut frames);
        encode_quic_varint_2b(split, &mut frames);
        frames.extend_from_slice(&handshake[..split]);

        let dcid = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01, 0x02];
        let pkt = build_encrypted_quic_initial(0x0000_0001, &dcid, 0, &frames);
        assert_eq!(
            parse_quic_initial_sni(&pkt),
            QuicSniResult::Found("discord.com".to_string())
        );

        let mut trunc_frames = Vec::new();
        trunc_frames.push(0x06);
        trunc_frames.push(0x00);
        encode_quic_varint_2b(42, &mut trunc_frames);
        trunc_frames.extend_from_slice(&handshake[..42]);
        trunc_frames.resize(100, 0x00);
        let trunc_pkt = build_encrypted_quic_initial(0x0000_0001, &dcid, 0, &trunc_frames);
        assert_eq!(
            parse_quic_initial_sni(&trunc_pkt),
            QuicSniResult::TruncatedClientHello
        );
    }

    #[test]
    fn generated_quic_v1_initial_roundtrips_with_rfc9001_fields() {
        let dc = crate::engine::proto::build_fake_discord_voice_udp();
        assert_eq!(dc.len(), 1200);
        assert_eq!(
            parse_quic_initial_sni(&dc),
            QuicSniResult::Found("steamcommunity.com".to_string())
        );

        let quic = crate::engine::proto::build_fake_quic_initial();
        assert_eq!(quic.len(), 1200);
        assert_eq!(
            parse_quic_initial_sni(&quic),
            QuicSniResult::Found("www.google.com".to_string())
        );
    }

    #[test]
    fn crypto_split_roundtrips_sni_for_quic_v1_v2_and_coalesced_datagrams() {
        let ch_record = build_fake_tls_client_hello("rr3---sn-test.googlevideo.com");
        let handshake = &ch_record[5..];

        let mut frames = Vec::new();
        frames.push(0x06);
        frames.push(0x00);
        encode_quic_varint_2b(handshake.len(), &mut frames);
        frames.extend_from_slice(handshake);
        frames.resize(1120, 0x00);

        let dcid = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
        for version in [0x0000_0001u32, 0x6b33_43cfu32] {
            let orig = build_encrypted_quic_initial(version, &dcid, 0, &frames);
            let split = split_quic_initial_crypto_frames(&orig).expect("should split CRYPTO frames");
            assert_eq!(split.len(), orig.len(), "wire length must remain identical");
            assert_ne!(split, orig, "re-encrypted ciphertext must differ from single-frame original");
            assert_eq!(
                parse_quic_initial_sni(&split),
                QuicSniResult::Found("rr3---sn-test.googlevideo.com".to_string()),
                "split QUIC Initial must decrypt and reassemble exact SNI"
            );
        }

        let mut coalesced = build_encrypted_quic_initial(0x0000_0001, &dcid, 1, &frames);
        let orig_initial_len = coalesced.len();
        let trailing = [0xE0, 0x00, 0x00, 0x00, 0x01, 0xAA, 0xBB, 0xCC];
        coalesced.extend_from_slice(&trailing);
        let split_c = split_quic_initial_crypto_frames(&coalesced).expect("should split coalesced");
        assert_eq!(split_c.len(), coalesced.len());
        assert_eq!(&split_c[orig_initial_len..], &trailing);
        assert_eq!(
            parse_quic_initial_sni(&split_c),
            QuicSniResult::Found("rr3---sn-test.googlevideo.com".to_string())
        );

        let mut tight_frames = Vec::new();
        tight_frames.push(0x06);
        tight_frames.push(0x00);
        encode_quic_varint_2b(handshake.len(), &mut tight_frames);
        tight_frames.extend_from_slice(handshake);
        let tight_pkt = build_encrypted_quic_initial(0x0000_0001, &dcid, 0, &tight_frames);
        assert!(split_quic_initial_crypto_frames(&tight_pkt).is_none());
    }
}
