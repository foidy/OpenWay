use std::net::IpAddr;
#[cfg(not(test))]
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use sha2::{Digest, Sha256};

use crate::config::{AppConfig, FilterMode, SiteListKind};
use crate::sources::fnv1a_64;

const ROOT_LUT_LEN: usize = 39;
const OWTRIE_MAGIC: &[u8; 4] = b"OWT1";
const OWTRIE_VERSION: u32 = 1;
const OWTRIE_HEADER_LEN: usize = 64;
const OWTRIE_NODE_BYTES: usize = 16;

#[inline]
fn root_slot(b: u8) -> usize {
    match b {
        b'a'..=b'z' => (b - b'a') as usize,
        b'0'..=b'9' => 26 + (b - b'0') as usize,
        b'-' => 36,
        b'.' => 37,
        _ => 38,
    }
}

#[derive(Debug, Clone, Copy)]
struct TrieNode {
    edge_off: u32,
    edge_len: u16,
    first_byte: u8,
    is_terminal: bool,
    first_child: u32,
    next_sibling: u32,
}

#[derive(Debug, Clone)]
pub struct DomainTrie {
    nodes: Vec<TrieNode>,
    edges: Vec<u8>,
    root_lut: [u32; ROOT_LUT_LEN],
    count: usize,
}

impl Default for DomainTrie {
    fn default() -> Self {
        Self::new()
    }
}

impl DomainTrie {
    pub fn new() -> Self {
        let root = TrieNode {
            edge_off: 0,
            edge_len: 0,
            first_byte: 0,
            is_terminal: false,
            first_child: 0,
            next_sibling: 0,
        };
        Self {
            nodes: vec![root],
            edges: Vec::new(),
            root_lut: [0; ROOT_LUT_LEN],
            count: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn insert(&mut self, domain: &str) -> bool {
        let trimmed = trim_domain_bytes(domain.as_bytes());
        if trimmed.is_empty() {
            return false;
        }
        let mut rev_buf = [0u8; 256];
        let rev_len = trimmed.len().min(rev_buf.len());
        for (i, &b) in trimmed[..rev_len].iter().rev().enumerate() {
            rev_buf[i] = b.to_ascii_lowercase();
        }
        let key = &rev_buf[..rev_len];

        let mut curr_idx: usize = 0;
        let mut pos: usize = 0;

        while pos < key.len() {
            let next_byte = key[pos];
            let child_idx = if curr_idx == 0 {
                let slot = root_slot(next_byte);
                if slot < 38 {
                    self.root_lut[slot] as usize
                } else {
                    self.find_child(0, next_byte)
                }
            } else {
                self.find_child(curr_idx, next_byte)
            };

            if child_idx == 0 {
                let new_idx = self.alloc_node(&key[pos..], true);
                self.attach_child(curr_idx, new_idx, next_byte);
                self.count += 1;
                return true;
            }

            let edge_off = self.nodes[child_idx].edge_off as usize;
            let edge_len = self.nodes[child_idx].edge_len as usize;
            let rem = &key[pos..];

            let mut matched = 0usize;
            let max_cmp = edge_len.min(rem.len());
            while matched < max_cmp && self.edges[edge_off + matched] == rem[matched] {
                matched += 1;
            }

            if matched == edge_len {
                pos += matched;
                curr_idx = child_idx;
                continue;
            }

            let split_rem_off = (edge_off + matched) as u32;
            let split_rem_len = (edge_len - matched) as u16;
            let split_first_byte = self.edges[edge_off + matched];
            let old_terminal = self.nodes[child_idx].is_terminal;
            let old_first_child = self.nodes[child_idx].first_child;

            let moved_idx = self.nodes.len() as u32;
            self.nodes.push(TrieNode {
                edge_off: split_rem_off,
                edge_len: split_rem_len,
                first_byte: split_first_byte,
                is_terminal: old_terminal,
                first_child: old_first_child,
                next_sibling: 0,
            });

            self.nodes[child_idx].edge_len = matched as u16;
            self.nodes[child_idx].first_child = moved_idx;

            pos += matched;
            if pos == key.len() {
                self.nodes[child_idx].is_terminal = true;
            } else {
                self.nodes[child_idx].is_terminal = false;
                let leaf_idx = self.alloc_node(&key[pos..], true);
                self.nodes[leaf_idx as usize].next_sibling = moved_idx;
                self.nodes[child_idx].first_child = leaf_idx;
            }
            self.count += 1;
            return true;
        }

        if self.nodes[curr_idx].is_terminal {
            false
        } else {
            self.nodes[curr_idx].is_terminal = true;
            self.count += 1;
            true
        }
    }

    #[inline]
    pub fn matches_domain(&self, domain: &str) -> bool {
        if self.count == 0 {
            return false;
        }
        let bytes = trim_domain_bytes(domain.as_bytes());
        if bytes.is_empty() {
            return false;
        }

        let len = bytes.len();
        let mut curr_idx: usize = 0;
        let mut rev_pos: usize = 0;

        while rev_pos < len {
            let b = bytes[len - 1 - rev_pos].to_ascii_lowercase();
            let child_idx = if curr_idx == 0 {
                let slot = root_slot(b);
                if slot < 38 {
                    self.root_lut[slot] as usize
                } else {
                    self.find_child(0, b)
                }
            } else {
                self.find_child(curr_idx, b)
            };
            if child_idx == 0 {
                return false;
            }

            let node = &self.nodes[child_idx];
            let edge_len = node.edge_len as usize;
            if rev_pos + edge_len > len {
                return false;
            }

            let edge_slice = &self.edges[node.edge_off as usize..node.edge_off as usize + edge_len];
            let mut j = 1usize;
            while j < edge_len {
                if bytes[len - 1 - (rev_pos + j)].to_ascii_lowercase() != edge_slice[j] {
                    return false;
                }
                j += 1;
            }

            rev_pos += edge_len;
            curr_idx = child_idx;

            if node.is_terminal && (rev_pos == len || bytes[len - 1 - rev_pos] == b'.') {
                return true;
            }
        }

        false
    }

    #[inline]
    fn find_child(&self, parent_idx: usize, first_byte: u8) -> usize {
        let mut cur = self.nodes[parent_idx].first_child as usize;
        while cur != 0 {
            let n = &self.nodes[cur];
            if n.first_byte == first_byte {
                return cur;
            }
            cur = n.next_sibling as usize;
        }
        0
    }

    fn alloc_node(&mut self, edge: &[u8], is_terminal: bool) -> u32 {
        let edge_off = self.edges.len() as u32;
        self.edges.extend_from_slice(edge);
        let idx = self.nodes.len() as u32;
        self.nodes.push(TrieNode {
            edge_off,
            edge_len: edge.len() as u16,
            first_byte: edge[0],
            is_terminal,
            first_child: 0,
            next_sibling: 0,
        });
        idx
    }

    fn attach_child(&mut self, parent_idx: usize, child_idx: u32, first_byte: u8) {
        let old_first = self.nodes[parent_idx].first_child;
        self.nodes[child_idx as usize].next_sibling = old_first;
        self.nodes[parent_idx].first_child = child_idx;
        if parent_idx == 0 {
            let slot = root_slot(first_byte);
            if slot < 38 || self.root_lut[slot] == 0 {
                self.root_lut[slot] = child_idx;
            }
        }
    }

    pub fn to_owcache_bytes(&self, fingerprint: [u8; 32]) -> Vec<u8> {
        let lut_bytes = ROOT_LUT_LEN * 4;
        let nodes_bytes = self.nodes.len() * OWTRIE_NODE_BYTES;
        let total = OWTRIE_HEADER_LEN + lut_bytes + nodes_bytes + self.edges.len();
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&[0u8; OWTRIE_HEADER_LEN]);

        for &slot in &self.root_lut {
            buf.extend_from_slice(&slot.to_le_bytes());
        }
        for n in &self.nodes {
            buf.extend_from_slice(&n.edge_off.to_le_bytes());
            buf.extend_from_slice(&n.edge_len.to_le_bytes());
            buf.push(n.first_byte);
            buf.push(u8::from(n.is_terminal));
            buf.extend_from_slice(&n.first_child.to_le_bytes());
            buf.extend_from_slice(&n.next_sibling.to_le_bytes());
        }
        buf.extend_from_slice(&self.edges);

        buf[0..4].copy_from_slice(OWTRIE_MAGIC);
        buf[4..8].copy_from_slice(&OWTRIE_VERSION.to_le_bytes());
        buf[16..48].copy_from_slice(&fingerprint);
        buf[48..56].copy_from_slice(&(self.count as u64).to_le_bytes());
        buf[56..60].copy_from_slice(&(self.nodes.len() as u32).to_le_bytes());
        buf[60..64].copy_from_slice(&(self.edges.len() as u32).to_le_bytes());

        let checksum = fnv1a_64(&buf[16..]);
        buf[8..16].copy_from_slice(&checksum.to_le_bytes());
        buf
    }

    pub fn from_owcache_bytes(bytes: &[u8], expected_fingerprint: [u8; 32]) -> Option<Self> {
        let lut_bytes = ROOT_LUT_LEN * 4;
        if bytes.len() < OWTRIE_HEADER_LEN + lut_bytes {
            return None;
        }
        if &bytes[0..4] != OWTRIE_MAGIC {
            return None;
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
        if version != OWTRIE_VERSION {
            return None;
        }
        let stored_sum = u64::from_le_bytes(bytes[8..16].try_into().ok()?);
        if fnv1a_64(&bytes[16..]) != stored_sum {
            return None;
        }
        if bytes[16..48] != expected_fingerprint {
            return None;
        }

        let count = u64::from_le_bytes(bytes[48..56].try_into().ok()?) as usize;
        let node_count = u32::from_le_bytes(bytes[56..60].try_into().ok()?) as usize;
        let edges_len = u32::from_le_bytes(bytes[60..64].try_into().ok()?) as usize;
        if node_count == 0 || node_count > 2_000_000 || edges_len > 64 * 1024 * 1024 {
            return None;
        }

        let nodes_bytes = node_count.checked_mul(OWTRIE_NODE_BYTES)?;
        let expected_total = OWTRIE_HEADER_LEN
            .checked_add(lut_bytes)?
            .checked_add(nodes_bytes)?
            .checked_add(edges_len)?;
        if bytes.len() != expected_total {
            return None;
        }

        let mut pos = OWTRIE_HEADER_LEN;
        let mut root_lut = [0u32; ROOT_LUT_LEN];
        for slot in &mut root_lut {
            let v = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?);
            if (v as usize) >= node_count {
                return None;
            }
            *slot = v;
            pos += 4;
        }

        let mut nodes = Vec::with_capacity(node_count);
        for idx in 0..node_count {
            let edge_off = u32::from_le_bytes(bytes[pos..pos + 4].try_into().ok()?);
            let edge_len = u16::from_le_bytes(bytes[pos + 4..pos + 6].try_into().ok()?);
            let first_byte = bytes[pos + 6];
            let term_raw = bytes[pos + 7];
            if term_raw > 1 {
                return None;
            }
            let first_child = u32::from_le_bytes(bytes[pos + 8..pos + 12].try_into().ok()?);
            let next_sibling = u32::from_le_bytes(bytes[pos + 12..pos + 16].try_into().ok()?);
            pos += OWTRIE_NODE_BYTES;

            if (first_child as usize) >= node_count || (next_sibling as usize) >= node_count {
                return None;
            }
            if idx > 0 && edge_len == 0 {
                return None;
            }
            let edge_end = (edge_off as usize).checked_add(edge_len as usize)?;
            if edge_end > edges_len {
                return None;
            }
            nodes.push(TrieNode {
                edge_off,
                edge_len,
                first_byte,
                is_terminal: term_raw != 0,
                first_child,
                next_sibling,
            });
        }

        let edges = bytes[pos..pos + edges_len].to_vec();
        for (idx, n) in nodes.iter().enumerate().skip(1) {
            if edges[n.edge_off as usize] != n.first_byte {
                return None;
            }
            if n.first_child as usize == idx || n.next_sibling as usize == idx {
                return None;
            }
        }
        let mut visited = vec![false; node_count];
        visited[0] = true;
        let mut root_children = vec![false; node_count];
        let mut stack: Vec<usize> = Vec::new();
        let mut rc = nodes[0].first_child as usize;
        while rc != 0 {
            if visited[rc] {
                return None;
            }
            visited[rc] = true;
            root_children[rc] = true;
            let fc = nodes[rc].first_child as usize;
            if fc != 0 {
                stack.push(fc);
            }
            rc = nodes[rc].next_sibling as usize;
        }
        for &slot_node in &root_lut {
            if slot_node != 0 && !root_children[slot_node as usize] {
                return None;
            }
        }
        while let Some(mut cur) = stack.pop() {
            while cur != 0 {
                if visited[cur] {
                    return None;
                }
                visited[cur] = true;
                let fc = nodes[cur].first_child as usize;
                if fc != 0 {
                    stack.push(fc);
                }
                cur = nodes[cur].next_sibling as usize;
            }
        }
        Some(Self {
            nodes,
            edges,
            root_lut,
            count,
        })
    }
}

fn hash_str_len_prefixed(hasher: &mut Sha256, s: &str) {
    hasher.update((s.len() as u32).to_le_bytes());
    hasher.update(s.as_bytes());
}

fn compute_matcher_trie_fingerprint(cfg: &AppConfig, list_kind: SiteListKind) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"OW_MATCHER_TRIE_V1");
    h.update([match list_kind {
        SiteListKind::Include => 1,
        SiteListKind::Exclude => 2,
    }]);

    for group in &cfg.site_groups {
        if !group.enabled || group.list_kind != list_kind {
            continue;
        }
        hash_str_len_prefixed(&mut h, &group.id);
        for d in &group.domains {
            hash_str_len_prefixed(&mut h, d);
        }
        for sub in &group.subgroups {
            if !sub.enabled {
                continue;
            }
            hash_str_len_prefixed(&mut h, &sub.id);
            for d in &sub.domains {
                hash_str_len_prefixed(&mut h, d);
            }
        }
    }

    let user_section_enabled = match list_kind {
        SiteListKind::Include => cfg.user_include_enabled,
        SiteListKind::Exclude => cfg.user_exclude_enabled,
    };
    h.update([u8::from(user_section_enabled)]);
    if user_section_enabled {
        for site in &cfg.user_sites {
            if site.list_kind != list_kind || !cfg.is_user_site_effectively_enabled(site) {
                continue;
            }
            hash_str_len_prefixed(&mut h, &site.domain);
            for rel in &site.related_domains {
                hash_str_len_prefixed(&mut h, rel);
            }
        }
    }

    for src in &cfg.sources {
        if !src.enabled || src.effective_list_kind() != list_kind {
            continue;
        }
        hash_str_len_prefixed(&mut h, &src.id);
        if !src.cached_domains.is_empty() {
            h.update([1u8]);
            for d in &src.cached_domains {
                hash_str_len_prefixed(&mut h, d);
            }
        } else {
            h.update([0u8]);
            let (len, mtime_ns) = crate::sources::source_cache_fingerprint_meta(&src.id, false);
            h.update(len.to_le_bytes());
            h.update(mtime_ns.to_le_bytes());
        }
    }

    if list_kind == SiteListKind::Exclude {
        let managed_hosts = crate::hosts::collect_active_managed_hosts_domains(cfg);
        h.update((managed_hosts.len() as u64).to_le_bytes());
        for d in &managed_hosts {
            hash_str_len_prefixed(&mut h, d);
        }
    }

    h.finalize().into()
}

fn compute_adblock_trie_fingerprint(cfg: &AppConfig) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"OW_ADBLOCK_TRIE_V2");
    h.update([u8::from(cfg.user_include_enabled)]);
    if cfg.user_include_enabled {
        for site in &cfg.user_sites {
            if site.list_kind == SiteListKind::Include && cfg.is_user_site_effectively_enabled(site) {
                hash_str_len_prefixed(&mut h, &site.domain);
                for rel in &site.related_domains {
                    hash_str_len_prefixed(&mut h, rel);
                }
            }
        }
    }
    for group in &cfg.adblock_groups {
        if !group.enabled {
            continue;
        }
        hash_str_len_prefixed(&mut h, &group.id);
        for d in &group.domains {
            hash_str_len_prefixed(&mut h, d);
        }
    }
    for src in &cfg.adblock_sources {
        if !src.enabled {
            continue;
        }
        hash_str_len_prefixed(&mut h, &src.id);
        if !src.cached_domains.is_empty() {
            h.update([1u8]);
            for d in &src.cached_domains {
                hash_str_len_prefixed(&mut h, d);
            }
        } else {
            h.update([0u8]);
            let (len, mtime_ns) = crate::sources::source_cache_fingerprint_meta(&src.id, true);
            h.update(len.to_le_bytes());
            h.update(mtime_ns.to_le_bytes());
        }
    }
    for rule in &cfg.adblock_user_rules {
        if !rule.enabled || rule.allow {
            continue;
        }
        hash_str_len_prefixed(&mut h, &rule.domain);
    }

    h.finalize().into()
}

#[cfg(not(test))]
fn compiled_trie_cache_path(name: &str) -> PathBuf {
    crate::ecosystem::get_compiled_cache_dir().join(format!("{name}.owcache"))
}

#[cfg(not(test))]
fn load_compiled_trie(name: &str, fingerprint: [u8; 32]) -> Option<DomainTrie> {
    let path = compiled_trie_cache_path(name);
    let bytes = std::fs::read(&path).ok()?;
    DomainTrie::from_owcache_bytes(&bytes, fingerprint)
}

#[cfg(not(test))]
fn save_compiled_trie(name: &str, fingerprint: [u8; 32], trie: &DomainTrie) {
    let path = compiled_trie_cache_path(name);
    let bytes = trie.to_owcache_bytes(fingerprint);
    let _ = crate::sources::write_file_atomic(&path, &bytes);
}

#[inline]
fn trim_domain_bytes(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first.is_ascii_whitespace() || first == b'.' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last.is_ascii_whitespace() || last == b'.' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

#[derive(Debug, Clone, Copy)]
enum CidrEntry {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl CidrEntry {
    fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((a, b)) => (a.trim(), Some(b.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let bits = match prefix_opt {
                    Some(p) => p.parse::<u32>().ok()?.min(32),
                    None => 32,
                };
                let mask = if bits == 0 {
                    0
                } else {
                    !0u32 << (32 - bits)
                };
                Some(Self::V4 {
                    net: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let bits = match prefix_opt {
                    Some(p) => p.parse::<u32>().ok()?.min(128),
                    None => 128,
                };
                let mask = if bits == 0 {
                    0
                } else {
                    !0u128 << (128 - bits)
                };
                Some(Self::V6 {
                    net: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn to_v4_range(self) -> Option<(u32, u32)> {
        match self {
            Self::V4 { net, mask } => Some((net, net | !mask)),
            Self::V6 { .. } => None,
        }
    }

    fn to_v6_range(self) -> Option<(u128, u128)> {
        match self {
            Self::V6 { net, mask } => Some((net, net | !mask)),
            Self::V4 { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct CidrSet {
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
}

impl CidrSet {
    fn from_entries(entries: Vec<CidrEntry>) -> Self {
        let mut v4: Vec<(u32, u32)> = Vec::new();
        let mut v6: Vec<(u128, u128)> = Vec::new();
        for e in entries {
            if let Some(r) = e.to_v4_range() {
                v4.push(r);
            } else if let Some(r) = e.to_v6_range() {
                v6.push(r);
            }
        }
        Self {
            v4_ranges: merge_u32_ranges(v4),
            v6_ranges: merge_u128_ranges(v6),
        }
    }

    #[inline]
    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(addr) => {
                if self.v4_ranges.is_empty() {
                    return false;
                }
                let x = u32::from(addr);
                let idx = self.v4_ranges.partition_point(|&(start, _)| start <= x);
                idx > 0 && x <= self.v4_ranges[idx - 1].1
            }
            IpAddr::V6(addr) => {
                if self.v6_ranges.is_empty() {
                    return false;
                }
                let x = u128::from(addr);
                let idx = self.v6_ranges.partition_point(|&(start, _)| start <= x);
                idx > 0 && x <= self.v6_ranges[idx - 1].1
            }
        }
    }
}

fn merge_u32_ranges(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

fn merge_u128_ranges(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    if ranges.is_empty() {
        return ranges;
    }
    ranges.sort_unstable_by_key(|&(s, e)| (s, e));
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

#[derive(Debug, Clone)]
pub struct TrafficMatcher {
    mode: FilterMode,
    include_domains: DomainTrie,
    exclude_domains: DomainTrie,
    ru_exclude_domains: DomainTrie,
    include_cidrs: CidrSet,
    exclude_cidrs: CidrSet,
    auto_domains: Arc<RwLock<DomainTrie>>,
    auto_domains_count: Arc<AtomicUsize>,
}

impl TrafficMatcher {
    pub fn from_config(cfg: &AppConfig) -> Self {
        let has_ext_include = cfg
            .sources
            .iter()
            .any(|s| s.enabled && s.effective_list_kind() == SiteListKind::Include);
        let has_ext_exclude = cfg
            .sources
            .iter()
            .any(|s| s.enabled && s.effective_list_kind() == SiteListKind::Exclude);

        #[cfg(not(test))]
        let inc_fp = has_ext_include
            .then(|| compute_matcher_trie_fingerprint(cfg, SiteListKind::Include));
        #[cfg(not(test))]
        let exc_fp = has_ext_exclude
            .then(|| compute_matcher_trie_fingerprint(cfg, SiteListKind::Exclude));

        #[cfg(not(test))]
        let cached_include = inc_fp.and_then(|fp| load_compiled_trie("include_trie", fp));
        #[cfg(test)]
        let cached_include: Option<DomainTrie> = {
            let _ = has_ext_include;
            None
        };

        #[cfg(not(test))]
        let cached_exclude = exc_fp.and_then(|fp| load_compiled_trie("exclude_trie", fp));
        #[cfg(test)]
        let cached_exclude: Option<DomainTrie> = {
            let _ = has_ext_exclude;
            None
        };

        let need_build_include = cached_include.is_none();
        let need_build_exclude = cached_exclude.is_none();
        let mut include_domains = cached_include.unwrap_or_default();
        let mut exclude_domains = cached_exclude.unwrap_or_default();
        let mut ru_exclude_domains = DomainTrie::new();
        let mut include_cidrs = Vec::new();
        let mut exclude_cidrs = Vec::new();

        for group in &cfg.site_groups {
            if !group.enabled {
                continue;
            }
            let is_ru_clean_group =
                group.id == "grp-exclude-ru" && group.list_kind == SiteListKind::Exclude;
            let fill_target = match group.list_kind {
                SiteListKind::Include => need_build_include,
                SiteListKind::Exclude => need_build_exclude,
            };
            if fill_target || is_ru_clean_group {
                let target = match group.list_kind {
                    SiteListKind::Include => &mut include_domains,
                    SiteListKind::Exclude => &mut exclude_domains,
                };
                for d in &group.domains {
                    if let Some(norm) = normalize_domain_slice(d) {
                        if is_ru_clean_group {
                            ru_exclude_domains.insert(norm);
                        }
                        if fill_target {
                            target.insert(norm);
                        }
                    }
                }
            }
            for sub in &group.subgroups {
                if !sub.enabled {
                    continue;
                }
                if fill_target || is_ru_clean_group {
                    let target = match group.list_kind {
                        SiteListKind::Include => &mut include_domains,
                        SiteListKind::Exclude => &mut exclude_domains,
                    };
                    for d in &sub.domains {
                        if let Some(norm) = normalize_domain_slice(d) {
                            if is_ru_clean_group {
                                ru_exclude_domains.insert(norm);
                            }
                            if fill_target {
                                target.insert(norm);
                            }
                        }
                    }
                }
                let cidr_target = match group.list_kind {
                    SiteListKind::Include => &mut include_cidrs,
                    SiteListKind::Exclude => &mut exclude_cidrs,
                };
                for c in &sub.cidrs {
                    if let Some(cidr) = CidrEntry::parse(c) {
                        cidr_target.push(cidr);
                    }
                }
            }
        }

        for site in &cfg.user_sites {
            if !cfg.is_user_site_effectively_enabled(site) {
                continue;
            }
            let fill_target = match site.list_kind {
                SiteListKind::Include => need_build_include,
                SiteListKind::Exclude => need_build_exclude,
            };
            if !fill_target {
                continue;
            }
            let target = match site.list_kind {
                SiteListKind::Include => &mut include_domains,
                SiteListKind::Exclude => &mut exclude_domains,
            };
            if let Some(norm) = normalize_domain_slice(&site.domain) {
                target.insert(norm);
            }
            for rel in &site.related_domains {
                if let Some(norm) = normalize_domain_slice(rel) {
                    target.insert(norm);
                }
            }
        }

        for rule in &cfg.ip_rules {
            if !rule.enabled {
                continue;
            }
            if let Some(cidr) = CidrEntry::parse(&rule.cidr) {
                match rule.list_kind {
                    SiteListKind::Include => include_cidrs.push(cidr),
                    SiteListKind::Exclude => exclude_cidrs.push(cidr),
                }
            }
        }

        for group in &cfg.ip_groups {
            if !group.enabled {
                continue;
            }
            for sub in &group.subgroups {
                if !sub.enabled {
                    continue;
                }
                if let Some(cidr) = CidrEntry::parse(&sub.cidr) {
                    match group.list_kind {
                        SiteListKind::Include => include_cidrs.push(cidr),
                        SiteListKind::Exclude => exclude_cidrs.push(cidr),
                    }
                }
            }
        }

        for src in &cfg.sources {
            if !src.enabled {
                continue;
            }
            let kind = src.effective_list_kind();
            let fill_domains = match kind {
                SiteListKind::Include => need_build_include,
                SiteListKind::Exclude => need_build_exclude,
            };
            let need_cidrs = src.cidr_count > 0 || !src.cached_cidrs.is_empty();
            if !fill_domains && !need_cidrs {
                continue;
            }
            let disk_cache = if src.cached_domains.is_empty() && src.cached_cidrs.is_empty() {
                Some(crate::sources::load_external_source_cache_arc(&src.id))
            } else {
                None
            };
            let src_domains: &[String] = match disk_cache.as_deref() {
                Some(c) => &c.domains,
                None => &src.cached_domains,
            };
            let src_cidrs: &[String] = match disk_cache.as_deref() {
                Some(c) => &c.cidrs,
                None => &src.cached_cidrs,
            };
            match kind {
                SiteListKind::Include => {
                    if fill_domains {
                        for d in src_domains {
                            if let Some(norm) = normalize_domain_slice(d) {
                                include_domains.insert(norm);
                            }
                        }
                    }
                    for c in src_cidrs {
                        if let Some(cidr) = CidrEntry::parse(c) {
                            include_cidrs.push(cidr);
                        }
                    }
                }
                SiteListKind::Exclude => {
                    if fill_domains {
                        for d in src_domains {
                            if let Some(norm) = normalize_domain_slice(d) {
                                exclude_domains.insert(norm);
                            }
                        }
                    }
                    for c in src_cidrs {
                        if let Some(cidr) = CidrEntry::parse(c) {
                            exclude_cidrs.push(cidr);
                        }
                    }
                }
            }
        }

        if need_build_exclude {
            for d in crate::hosts::collect_active_managed_hosts_domains(cfg) {
                if let Some(norm) = normalize_domain_slice(&d) {
                    exclude_domains.insert(norm);
                }
            }
        }

        #[cfg(not(test))]
        {
            if need_build_include {
                if let Some(fp) = inc_fp {
                    save_compiled_trie("include_trie", fp, &include_domains);
                }
            }
            if need_build_exclude {
                if let Some(fp) = exc_fp {
                    save_compiled_trie("exclude_trie", fp, &exclude_domains);
                }
            }
        }

        Self {
            mode: cfg.filter_mode,
            include_domains,
            exclude_domains,
            ru_exclude_domains,
            include_cidrs: CidrSet::from_entries(include_cidrs),
            exclude_cidrs: CidrSet::from_entries(exclude_cidrs),
            auto_domains: Arc::new(RwLock::new(DomainTrie::new())),
            auto_domains_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Inserts a domain into the runtime auto-hostlist without cloning `ActiveRuntime`
    /// or invalidating active TCP/UDP flow tables.
    pub fn add_auto_domain(&self, domain: &str) -> bool {
        if let Some(norm) = normalize_domain_slice(domain) {
            if !self.exclude_domains.matches_domain(norm)
                && !self.include_domains.matches_domain(norm)
            {
                if let Ok(mut trie) = self.auto_domains.write() {
                    if trie.insert(norm) {
                        self.auto_domains_count.store(trie.len(), Ordering::Release);
                        return true;
                    }
                }
            }
        }
        false
    }

    #[inline]
    fn matches_auto_domain(&self, domain: &str) -> bool {
        if self.auto_domains_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.auto_domains
            .read()
            .ok()
            .is_some_and(|trie| trie.matches_domain(domain))
    }

    #[inline]
    pub fn is_ru_clean_domain(&self, domain: &str) -> bool {
        self.ru_exclude_domains.matches_domain(domain)
    }

    #[inline]
    pub fn is_ip_included(&self, ip: IpAddr) -> bool {
        self.include_cidrs.contains(ip)
    }

    #[inline]
    pub fn is_ip_excluded(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4)
                if v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_multicast()
                    || v4.is_unspecified()
                    || v4.is_broadcast()
                    || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64) =>
            {
                return true;
            }
            IpAddr::V6(v6) if v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() => {
                return true;
            }
            _ => {}
        }
        self.exclude_cidrs.contains(ip)
    }

    #[inline]
    pub fn should_desync_domain(&self, domain: &str, dst_ip: IpAddr) -> bool {
        if self.is_ip_excluded(dst_ip) {
            return false;
        }
        let trimmed = trim_domain_bytes(domain.as_bytes());
        if trimmed.is_empty() {
            return false;
        }
        if self.exclude_domains.matches_domain(domain) {
            return false;
        }
        match self.mode {
            FilterMode::AllExceptExclude => true,
            FilterMode::IncludeLists => {
                self.include_domains.matches_domain(domain)
                    || self.matches_auto_domain(domain)
                    || self.include_cidrs.contains(dst_ip)
            }
        }
    }

    pub fn should_desync_udp(&self, dst_ip: IpAddr, is_special_udp: bool) -> bool {
        if self.is_ip_excluded(dst_ip) {
            return false;
        }
        if is_special_udp {
            return true;
        }
        match self.mode {
            FilterMode::AllExceptExclude => true,
            FilterMode::IncludeLists => self.include_cidrs.contains(dst_ip),
        }
    }

    pub fn should_desync_game_ip(&self, dst_ip: IpAddr, game_filter_enabled: bool) -> bool {
        if self.is_ip_excluded(dst_ip) {
            return false;
        }
        if game_filter_enabled {
            return true;
        }
        match self.mode {
            FilterMode::AllExceptExclude => true,
            FilterMode::IncludeLists => self.include_cidrs.contains(dst_ip),
        }
    }

    pub fn should_doh_domain(&self, domain: &str) -> bool {
        let trimmed = trim_domain_bytes(domain.as_bytes());
        if trimmed.is_empty() || !trimmed.contains(&b'.') {
            return false;
        }
        if ends_with_ascii_ci(trimmed, b".local")
            || ends_with_ascii_ci(trimmed, b".lan")
            || ends_with_ascii_ci(trimmed, b".home")
            || ends_with_ascii_ci(trimmed, b".arpa")
            || ends_with_ascii_ci(trimmed, b".internal")
            || ends_with_ascii_ci(trimmed, b".localhost")
            || ends_with_ascii_ci(trimmed, b".localdomain")
            || ends_with_ascii_ci(trimmed, b".corp")
            || ends_with_ascii_ci(trimmed, b".intranet")
            || ends_with_ascii_ci(trimmed, b".localnet")
            || trimmed.eq_ignore_ascii_case(b"msftconnecttest.com")
            || ends_with_ascii_ci(trimmed, b".msftconnecttest.com")
            || trimmed.eq_ignore_ascii_case(b"msftncsi.com")
            || ends_with_ascii_ci(trimmed, b".msftncsi.com")
        {
            return false;
        }
        if self.exclude_domains.matches_domain(domain) {
            return false;
        }
        if self.include_domains.matches_domain(domain) || self.matches_auto_domain(domain) {
            return true;
        }
        if ends_with_ascii_ci(trimmed, b".ru")
            || ends_with_ascii_ci(trimmed, b".xn--p1ai")
            || ends_with_ascii_ci(trimmed, b".su")
            || ends_with_ascii_ci(trimmed, b".by")
            || ends_with_ascii_ci(trimmed, b".kz")
        {
            return false;
        }
        true
    }

    #[inline]
    pub fn filter_mode(&self) -> FilterMode {
        self.mode
    }

    pub fn stats(&self) -> (usize, usize) {
        (
            self.include_domains.len() + self.auto_domains_count.load(Ordering::Relaxed),
            self.exclude_domains.len(),
        )
    }

    #[inline]
    pub fn should_desync_ip_only(&self, dst_ip: IpAddr) -> bool {
        self.should_desync_syn_ip(dst_ip)
    }

    #[inline]
    pub fn should_desync_syn_ip(&self, dst_ip: IpAddr) -> bool {
        if self.is_ip_excluded(dst_ip) {
            return false;
        }
        match self.mode {
            FilterMode::AllExceptExclude => true,
            FilterMode::IncludeLists => self.include_cidrs.contains(dst_ip),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdBlockMatcher {
    enabled: bool,
    block_domains: DomainTrie,
    allow_domains: DomainTrie,
}

fn is_protected_external_adblock_root(domain: &str) -> bool {
    // Never let broad external AdBlock filter lists break Roblox operational endpoints
    // (`ecsv2.roblox.com`, `lms.roblox.com`, `metrics.roblox.com`, etc.) while still
    // keeping explicit ad subdomains (`ads.roblox.com`, `adserver.roblox.com`) blockable.
    if matches!(
        domain,
        "ecsv2.roblox.com"
            | "lms.roblox.com"
            | "ecs.roblox.com"
            | "metrics.roblox.com"
            | "telemetry.roblox.com"
            | "client-telemetry.roblox.com"
            | "tracing.roblox.com"
            | "gameanalytics.roblox.com"
            | "abtesting.roblox.com"
            | "rbxcdn.com"
    ) {
        return true;
    }
    matches!(
        domain,
        "youtube.com"
            | "youtu.be"
            | "googlevideo.com"
            | "ytimg.com"
            | "ggpht.com"
            | "youtubei.googleapis.com"
            | "jnn-pa.googleapis.com"
            | "discord.com"
            | "discord.gg"
            | "discordapp.com"
            | "discordapp.net"
            | "telegram.org"
            | "t.me"
            | "telegram.me"
            | "twitch.tv"
            | "www.twitch.tv"
            | "ttvnw.net"
            | "jtvnw.net"
            | "x.com"
            | "www.x.com"
            | "twitter.com"
            | "twimg.com"
            | "spotify.com"
            | "open.spotify.com"
            | "scdn.co"
            | "spotifycdn.com"
            | "spotifycdn.net"
            | "instagram.com"
            | "soundcloud.com"
            | "chatgpt.com"
            | "openai.com"
            | "claude.ai"
            | "claude.com"
            | "anthropic.com"
            | "cursor.sh"
            | "cursor.com"
            | "github.com"
            | "notion.so"
            | "notion.site"
            | "roblox.com"
            | "steampowered.com"
            | "steamcommunity.com"
            | "google.com"
            | "www.google.com"
            | "cloudflare.com"
            | "yandex.ru"
            | "vk.com"
            | "vk.ru"
            | "ozon.ru"
            | "wildberries.ru"
            | "gosuslugi.ru"
    )
}

#[inline]
fn is_update_channel_protected_domain(trimmed: &[u8]) -> bool {
    let eq_ci = |target: &[u8]| -> bool {
        trimmed.len() == target.len()
            && trimmed
                .iter()
                .zip(target.iter())
                .all(|(&a, &b)| a.to_ascii_lowercase() == b)
    };
    eq_ci(b"github.com")
        || eq_ci(b"api.github.com")
        || eq_ci(b"uploads.github.com")
        || eq_ci(b"codeload.github.com")
        || eq_ci(b"objects.githubusercontent.com")
        || eq_ci(b"release-assets.githubusercontent.com")
        || eq_ci(b"github-releases.githubusercontent.com")
        || eq_ci(b"raw.githubusercontent.com")
        || ends_with_ascii_ci(trimmed, b".githubusercontent.com")
}

pub fn is_protected_update_domain(domain: &str) -> bool {
    let trimmed = trim_domain_bytes(domain.as_bytes());
    !trimmed.is_empty() && is_update_channel_protected_domain(trimmed)
}

fn build_adblock_block_domains(cfg: &AppConfig) -> DomainTrie {
    let has_ext_adblock = cfg.adblock_sources.iter().any(|s| s.enabled);

    #[cfg(not(test))]
    let adblock_fp = has_ext_adblock.then(|| compute_adblock_trie_fingerprint(cfg));
    #[cfg(not(test))]
    if let Some(fp) = adblock_fp {
        if let Some(cached) = load_compiled_trie("adblock_trie", fp) {
            return cached;
        }
    }
    #[cfg(test)]
    let _ = has_ext_adblock;

    let mut block_domains = DomainTrie::new();

    // Protect exact domains explicitly added by the user to active Bypass sites
    // from being silently blocked by external AdBlock filter lists.
    let mut protected_user_bypass = crate::engine::fast_hash::FastHashSet::default();
    if cfg.user_include_enabled {
        for site in &cfg.user_sites {
            if site.list_kind == SiteListKind::Include && cfg.is_user_site_effectively_enabled(site) {
                if let Some(norm) = normalize_domain_entry(&site.domain) {
                    protected_user_bypass.insert(norm);
                }
                for rel in &site.related_domains {
                    if let Some(norm) = normalize_domain_entry(rel) {
                        protected_user_bypass.insert(norm);
                    }
                }
            }
        }
    }

    for group in &cfg.adblock_groups {
        if !group.enabled {
            continue;
        }
        for d in &group.domains {
            if let Some(norm) = normalize_domain_slice(d) {
                block_domains.insert(norm);
            }
        }
    }

    let mut insert_ext_adblock = |domains: &[String]| {
        for d in domains {
            let Some(slice) = normalize_domain_slice(d) else {
                continue;
            };
            if slice.bytes().any(|b| b.is_ascii_uppercase()) {
                let lower = slice.to_ascii_lowercase();
                if !is_protected_external_adblock_root(&lower)
                    && !protected_user_bypass.contains(&lower)
                {
                    block_domains.insert(&lower);
                }
            } else if !is_protected_external_adblock_root(slice)
                && !protected_user_bypass.contains(slice)
            {
                block_domains.insert(slice);
            }
        }
    };

    for src in &cfg.adblock_sources {
        if !src.enabled {
            continue;
        }
        if !src.cached_domains.is_empty() {
            insert_ext_adblock(&src.cached_domains);
        } else {
            let cached = crate::sources::load_adblock_source_cache_arc(&src.id);
            insert_ext_adblock(&cached);
        }
    }

    for rule in &cfg.adblock_user_rules {
        if !rule.enabled || rule.allow {
            continue;
        }
        if let Some(norm) = normalize_domain_slice(&rule.domain) {
            block_domains.insert(norm);
        }
    }

    #[cfg(not(test))]
    if let Some(fp) = adblock_fp {
        save_compiled_trie("adblock_trie", fp, &block_domains);
    }

    block_domains
}

impl AdBlockMatcher {
    pub fn count_configured_rules(cfg: &AppConfig) -> usize {
        build_adblock_block_domains(cfg).len()
    }

    pub fn from_config(cfg: &AppConfig) -> Self {
        let mut allow_domains = DomainTrie::new();
        let block_domains = if cfg.adblock_enabled {
            for rule in &cfg.adblock_user_rules {
                if rule.enabled && rule.allow {
                    if let Some(norm) = normalize_domain_slice(&rule.domain) {
                        allow_domains.insert(norm);
                    }
                }
            }
            for d in crate::hosts::collect_active_managed_hosts_domains(cfg) {
                if let Some(norm) = normalize_domain_slice(&d) {
                    allow_domains.insert(norm);
                }
            }
            build_adblock_block_domains(cfg)
        } else {
            DomainTrie::new()
        };

        Self {
            enabled: cfg.adblock_enabled,
            block_domains,
            allow_domains,
        }
    }

    #[cfg(test)]
    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled && !self.block_domains.is_empty()
    }

    #[inline]
    pub fn active_rule_count(&self) -> usize {
        self.block_domains.len()
    }

    #[inline]
    pub fn should_block_domain(&self, domain: &str) -> bool {
        if !self.enabled || self.block_domains.is_empty() {
            return false;
        }
        let trimmed = trim_domain_bytes(domain.as_bytes());
        if trimmed.is_empty() || !trimmed.contains(&b'.') {
            return false;
        }
        if ends_with_ascii_ci(trimmed, b".local")
            || ends_with_ascii_ci(trimmed, b".lan")
            || ends_with_ascii_ci(trimmed, b".home")
            || ends_with_ascii_ci(trimmed, b".arpa")
            || ends_with_ascii_ci(trimmed, b".internal")
            || ends_with_ascii_ci(trimmed, b".localhost")
            || ends_with_ascii_ci(trimmed, b".localdomain")
        {
            return false;
        }
        if is_update_channel_protected_domain(trimmed) {
            return false;
        }
        if !self.allow_domains.is_empty() && self.allow_domains.matches_domain(domain) {
            return false;
        }
        self.block_domains.matches_domain(domain)
    }
}

#[inline]
fn ends_with_ascii_ci(haystack: &[u8], lowercase_suffix: &[u8]) -> bool {
    if haystack.len() < lowercase_suffix.len() {
        return false;
    }
    let tail = &haystack[haystack.len() - lowercase_suffix.len()..];
    tail.iter()
        .zip(lowercase_suffix.iter())
        .all(|(&a, &b)| a.to_ascii_lowercase() == b)
}

#[inline]
fn normalize_domain_slice(raw: &str) -> Option<&str> {
    let mut s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    if let Some(stripped) = s.strip_prefix("*.") {
        s = stripped;
    }
    s = s.trim_matches('.');
    if s.contains('.') && s.len() <= 253 {
        Some(s)
    } else {
        None
    }
}

pub fn normalize_domain_entry(raw: &str) -> Option<String> {
    normalize_domain_slice(raw).map(str::to_ascii_lowercase)
}

pub fn is_valid_cidr_string(raw: &str) -> bool {
    CidrEntry::parse(raw).is_some()
}

pub fn parse_port_ranges(spec: &str) -> Vec<(u16, u16)> {
    let mut ranges = Vec::new();
    for part in spec.split([',', ';', ' ']) {
        if ranges.len() >= 32 {
            break;
        }
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if start >= 1 && start <= end {
                    ranges.push((start, end));
                }
            }
        } else if let Ok(single) = p.parse::<u16>() {
            if single >= 1 {
                ranges.push((single, single));
            }
        }
    }
    if ranges.is_empty() {
        ranges.push((1024, 65535));
    }
    ranges
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn suffix_and_exclude_precedence() {
        let cfg = AppConfig {
            filter_mode: FilterMode::IncludeLists,
            ..Default::default()
        };
        let matcher = TrafficMatcher::from_config(&cfg);
        let pub_ip = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14));
        let lan_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));

        assert!(matcher.should_desync_domain("rr1---sn.googlevideo.com", pub_ip));
        assert!(matcher.should_desync_domain("www.youtube.com", pub_ip));
        assert!(!matcher.should_desync_domain("online.sberbank.ru", pub_ip));
        assert!(!matcher.should_desync_domain("www.youtube.com", lan_ip));
    }

    #[test]
    fn all_except_exclude_mode_respects_banks() {
        let cfg = AppConfig {
            filter_mode: FilterMode::AllExceptExclude,
            ..Default::default()
        };
        let matcher = TrafficMatcher::from_config(&cfg);
        let pub_ip = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));

        assert!(matcher.should_desync_domain("example.org", pub_ip));
        assert!(!matcher.should_desync_domain("gosuslugi.ru", pub_ip));
    }

    #[test]
    fn doh_domain_filter_excludes_local_and_banks() {
        let cfg = AppConfig {
            filter_mode: FilterMode::IncludeLists,
            ..Default::default()
        };
        let matcher = TrafficMatcher::from_config(&cfg);
        assert!(matcher.should_doh_domain("www.youtube.com"));
        assert!(matcher.should_doh_domain("discord.com"));
        assert!(matcher.should_doh_domain("example.com"));
        assert!(!matcher.should_doh_domain("online.sberbank.ru"));
        assert!(!matcher.should_doh_domain("some-site.ru"));
        assert!(!matcher.should_doh_domain("www.msftconnecttest.com"));
        assert!(!matcher.should_doh_domain("printer.local"));
        assert!(!matcher.should_doh_domain("router.lan"));
        assert!(!matcher.should_doh_domain("localhost"));
        assert!(!matcher.should_doh_domain("1.168.192.in-addr.arpa"));
    }

    #[test]
    fn pausing_user_site_sections_temporarily_disables_user_entries() {
        use crate::config::create_user_site_entry;

        let mut cfg = AppConfig {
            filter_mode: FilterMode::IncludeLists,
            ..Default::default()
        };
        cfg.user_sites.push(
            create_user_site_entry("custom-include.example", None, SiteListKind::Include).unwrap(),
        );
        cfg.user_sites.push(
            create_user_site_entry("youtube.com", None, SiteListKind::Exclude).unwrap(),
        );
        let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));

        let m1 = TrafficMatcher::from_config(&cfg);
        assert!(m1.should_desync_domain("custom-include.example", pub_ip));
        assert!(!m1.should_desync_domain("youtube.com", pub_ip));

        cfg.user_include_enabled = false;
        cfg.user_exclude_enabled = false;
        let m2 = TrafficMatcher::from_config(&cfg);
        assert!(!m2.should_desync_domain("custom-include.example", pub_ip));
        assert!(m2.should_desync_domain("youtube.com", pub_ip));
    }

    #[test]
    fn domain_trie_handles_radix_splits_case_folding_and_boundaries() {
        let mut trie = DomainTrie::new();
        assert!(trie.insert("www.example.com"));
        assert!(trie.insert("example.com")); // splits existing edge mid-node
        assert!(!trie.insert("example.com")); // duplicate rejected
        assert!(trie.insert("myexample.com")); // extends past terminal node
        assert!(trie.insert("youtube.com"));
        assert!(trie.insert("googlevideo.com"));
        assert_eq!(trie.len(), 5);

        assert!(trie.matches_domain("example.com"));
        assert!(trie.matches_domain("SUB.EXAMPLE.COM."));
        assert!(trie.matches_domain("www.example.com"));
        assert!(trie.matches_domain("cdn.myexample.com"));
        assert!(trie.matches_domain("rr1---sn.googlevideo.com"));

        assert!(!trie.matches_domain("notexample.com"));
        assert!(!trie.matches_domain("myyoutube.com"));
        assert!(!trie.matches_domain("com"));
        assert!(!trie.matches_domain(""));
    }

    #[test]
    fn ru_clean_domain_matcher_tracks_russian_services_group() {
        let cfg = AppConfig::default();
        let matcher = TrafficMatcher::from_config(&cfg);
        assert!(matcher.is_ru_clean_domain("online.sberbank.ru"));
        assert!(matcher.is_ru_clean_domain("gosuslugi.ru"));
        assert!(matcher.is_ru_clean_domain("api.vk.com"));
        assert!(!matcher.is_ru_clean_domain("www.youtube.com"));
        assert!(!matcher.is_ru_clean_domain("notgosuslugi.ru"));
    }

    #[test]
    fn adblock_matcher_respects_master_toggle_groups_whitelist_and_safe_defaults() {
        let mut cfg = AppConfig::default();
        let m_off = AdBlockMatcher::from_config(&cfg);
        assert!(!m_off.is_enabled());
        assert!(!m_off.should_block_domain("an.yandex.ru"));

        cfg.adblock_enabled = true;
        let m_on = AdBlockMatcher::from_config(&cfg);
        assert!(m_on.is_enabled());
        assert!(m_on.should_block_domain("an.yandex.ru"));
        assert!(m_on.should_block_domain("sub.doubleclick.net"));
        assert!(m_on.should_block_domain("mc.yandex.ru"));
        assert!(!m_on.should_block_domain("xapi.ozon.ru"));
        assert!(!m_on.should_block_domain("clck.yandex.ru"));
        assert!(!m_on.should_block_domain("sferum.ru"));
        assert!(!m_on.should_block_domain("oneme.ru"));
        assert!(!m_on.should_block_domain("router.local"));
        assert!(!m_on.should_block_domain("telemetry.microsoft.com"));

        cfg.adblock_user_rules.push(crate::config::AdBlockUserRule {
            id: "allow-1".into(),
            domain: "mc.yandex.ru".into(),
            enabled: true,
            allow: true,
        });
        let m_wl = AdBlockMatcher::from_config(&cfg);
        assert!(!m_wl.should_block_domain("mc.yandex.ru"));
        assert!(m_wl.should_block_domain("an.yandex.ru"));
    }

    #[test]
    fn adblock_external_sources_protect_roblox_and_user_bypass_domains() {
        let mut cfg = AppConfig {
            adblock_enabled: true,
            ..Default::default()
        };
        cfg.user_sites.push(
            crate::config::create_user_site_entry("my-game-api.example", None, SiteListKind::Include)
                .unwrap(),
        );
        cfg.adblock_sources.push(crate::config::AdBlockSource {
            id: "ext-adguard".into(),
            name: "AdGuard DNS".into(),
            url: "https://example.invalid/adguard.txt".into(),
            enabled: true,
            last_updated: None,
            item_count: 5,
            last_error: None,
            cached_domains: vec![
                "ecsv2.roblox.com".into(),
                "lms.roblox.com".into(),
                "ads.roblox.com".into(),
                "my-game-api.example".into(),
                "tracker.ads.example".into(),
            ],
            skipped_existing: 0,
        });

        let m = AdBlockMatcher::from_config(&cfg);
        assert!(!m.should_block_domain("ecsv2.roblox.com"));
        assert!(!m.should_block_domain("lms.roblox.com"));
        assert!(!m.should_block_domain("my-game-api.example"));
        assert!(m.should_block_domain("ads.roblox.com"));
        assert!(m.should_block_domain("tracker.ads.example"));

        let bypass_cov =
            crate::config::find_domain_coverage(&cfg, "an.yandex.ru", SiteListKind::Include);
        assert!(bypass_cov.blocked_by_adblock.is_some());

        let ab_cov = crate::config::find_adblock_domain_coverage(&cfg, "youtube.com", false);
        assert!(ab_cov.covered_by_bypass.is_some());
    }

    #[test]
    fn adblock_never_blocks_openway_update_channel_even_with_user_rules() {
        let mut cfg = AppConfig {
            adblock_enabled: true,
            ..Default::default()
        };
        for dom in [
            "api.github.com",
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
        ] {
            cfg.adblock_user_rules.push(crate::config::AdBlockUserRule {
                id: format!("blk-{dom}"),
                domain: dom.into(),
                enabled: true,
                allow: false,
            });
        }
        let m = AdBlockMatcher::from_config(&cfg);
        assert!(!m.should_block_domain("api.github.com"));
        assert!(!m.should_block_domain("github.com"));
        assert!(!m.should_block_domain("objects.githubusercontent.com"));
        assert!(!m.should_block_domain("release-assets.githubusercontent.com"));
    }

    #[test]
    fn domain_trie_owcache_binary_roundtrip_and_corruption_guard() {
        let mut trie = DomainTrie::new();
        for d in [
            "youtube.com",
            "googlevideo.com",
            "discord.com",
            "edge.ads.twitch.tv",
            "spade.twitch.tv",
            "doubleclick.net",
            "metrics.example.org",
        ] {
            trie.insert(d);
        }
        let fp = [0xABu8; 32];
        let encoded = trie.to_owcache_bytes(fp);

        let decoded = DomainTrie::from_owcache_bytes(&encoded, fp).expect("valid owcache");
        assert_eq!(decoded.len(), trie.len());
        assert!(decoded.matches_domain("rr1.googlevideo.com"));
        assert!(decoded.matches_domain("edge.ads.twitch.tv"));
        assert!(decoded.matches_domain("sub.doubleclick.net"));
        assert!(!decoded.matches_domain("twitch.tv"));
        assert!(!decoded.matches_domain("example.org"));

        // Wrong fingerprint must invalidate
        let wrong_fp = [0xCDu8; 32];
        assert!(DomainTrie::from_owcache_bytes(&encoded, wrong_fp).is_none());

        // Single bit flip in payload must fail checksum
        let mut corrupted = encoded.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        assert!(DomainTrie::from_owcache_bytes(&corrupted, fp).is_none());

        // Truncated buffer must fail cleanly
        assert!(DomainTrie::from_owcache_bytes(&encoded[..encoded.len() - 5], fp).is_none());
    }

    #[test]
    fn adblock_fingerprint_changes_when_user_bypass_changes() {
        let mut cfg = AppConfig::default();
        let fp1 = compute_adblock_trie_fingerprint(&cfg);
        cfg.user_sites.push(
            crate::config::create_user_site_entry("custom-ad.example", None, SiteListKind::Include)
                .unwrap(),
        );
        let fp2 = compute_adblock_trie_fingerprint(&cfg);
        assert_ne!(fp1, fp2);

        let m_fp1 = compute_matcher_trie_fingerprint(&cfg, SiteListKind::Include);
        let m_fp2 = compute_matcher_trie_fingerprint(&cfg, SiteListKind::Exclude);
        assert_ne!(m_fp1, m_fp2);
    }

    #[test]
    fn protected_external_adblock_roots_and_ip_only_filter_mode_behave_safely() {
        for dom in [
            "ggpht.com",
            "youtubei.googleapis.com",
            "jnn-pa.googleapis.com",
            "scdn.co",
            "spotifycdn.com",
            "spotifycdn.net",
        ] {
            assert!(
                is_protected_external_adblock_root(dom),
                "{dom} must be protected from broad external adblock lists"
            );
        }

        let pub_ip = IpAddr::V4(Ipv4Addr::new(77, 88, 55, 88));
        let cfg_inc = AppConfig {
            filter_mode: FilterMode::IncludeLists,
            ..Default::default()
        };
        let m_inc = TrafficMatcher::from_config(&cfg_inc);
        assert!(
            !m_inc.should_desync_ip_only(pub_ip),
            "IncludeLists must not drop/desync cold non-CIDR IPs"
        );

        let cfg_all = AppConfig {
            filter_mode: FilterMode::AllExceptExclude,
            ..Default::default()
        };
        let m_all = TrafficMatcher::from_config(&cfg_all);
        assert!(m_all.should_desync_ip_only(pub_ip));
        assert!(!m_all.should_desync_ip_only(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    }

    #[test]
    fn adblock_exempts_active_managed_hosts_domains() {
        let mut cfg = AppConfig {
            adblock_enabled: true,
            hosts_managed_enabled: true,
            ..Default::default()
        };
        cfg.adblock_user_rules.push(crate::config::AdBlockUserRule {
            id: "ab-test-1".into(),
            domain: "custom-service.example".into(),
            enabled: true,
            allow: false,
        });
        cfg.hosts_custom_entries.push(crate::config::HostsCustomEntry {
            id: "h-test-1".into(),
            ip: "1.2.3.4".into(),
            domain: "custom-service.example".into(),
            comment: String::new(),
            enabled: true,
        });

        let ab_with_hosts = AdBlockMatcher::from_config(&cfg);
        assert!(
            !ab_with_hosts.should_block_domain("custom-service.example"),
            "active managed hosts domain must not be sinkholed by AdBlock"
        );

        cfg.hosts_managed_enabled = false;
        let ab_without_hosts = AdBlockMatcher::from_config(&cfg);
        assert!(ab_without_hosts.should_block_domain("custom-service.example"));
    }
}
