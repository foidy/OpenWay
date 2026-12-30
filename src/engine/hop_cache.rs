use std::net::IpAddr;
use std::time::{Duration, Instant};

use crate::engine::fast_hash::FastHashMap;

const HOP_CACHE_TTL: Duration = Duration::from_secs(15 * 60);
const MAX_IP_ENTRIES: usize = 4096;
const MAX_SUBNET_ENTRIES: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SubnetKey {
    V4(u32), // /24 prefix
    V6(u64), // /48 prefix
}

impl SubnetKey {
    #[inline]
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => Self::V4(u32::from(v4) & 0xFFFF_FF00),
            IpAddr::V6(v6) => {
                let b = v6.octets();
                let prefix = ((u64::from(b[0]) << 40)
                    | (u64::from(b[1]) << 32)
                    | (u64::from(b[2]) << 24)
                    | (u64::from(b[3]) << 16)
                    | (u64::from(b[4]) << 8)
                    | u64::from(b[5]))
                    << 16;
                Self::V6(prefix)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HopLookup {
    /// No SYN-ACK has been observed yet for this IP or subnet.
    Miss,
    /// SYN-ACK yielded an unambiguous hop count (>= 1).
    Known(u8),
    /// SYN-ACK was observed for this IP, but its TTL was ambiguous/dead-zone.
    ObservedAmbiguous,
}

#[derive(Debug, Clone, Copy)]
struct HopEntry {
    /// 0 means SYN-ACK was observed with an ambiguous/dead-zone TTL.
    hops: u8,
    raw_ttl: u8,
    updated_at: Instant,
}

#[derive(Debug, Clone, Copy)]
struct MssEntry {
    mss: u16,
    updated_at: Instant,
}

/// Converts an observed inbound server TTL to estimated hop count using
/// unambiguous initial-TTL bands (33..=64 -> 64, 97..=128 -> 128, 224..=255 -> 255).
/// Returns `None` for dead-zone TTLs (<=32, 65..=96, 129..=223) or 0-hop paths.
#[inline]
pub fn observed_ttl_to_hops(observed_server_ttl: u8) -> Option<u8> {
    let initial = if observed_server_ttl > 223 {
        255u8
    } else if observed_server_ttl > 96 && observed_server_ttl <= 128 {
        128u8
    } else if observed_server_ttl > 32 && observed_server_ttl <= 64 {
        64u8
    } else {
        return None;
    };
    let hops = initial.saturating_sub(observed_server_ttl);
    if hops == 0 {
        None
    } else {
        Some(hops)
    }
}

pub struct HopCache {
    by_ip: FastHashMap<IpAddr, HopEntry>,
    by_subnet: FastHashMap<SubnetKey, HopEntry>,
    mss_by_ip: FastHashMap<IpAddr, MssEntry>,
    mss_by_subnet: FastHashMap<SubnetKey, MssEntry>,
}

impl Default for HopCache {
    fn default() -> Self {
        Self::new()
    }
}

impl HopCache {
    pub fn new() -> Self {
        Self {
            by_ip: FastHashMap::default(),
            by_subnet: FastHashMap::default(),
            mss_by_ip: FastHashMap::default(),
            mss_by_subnet: FastHashMap::default(),
        }
    }

    pub fn record_observed_ttl(&mut self, ip: IpAddr, observed_ttl: u8) {
        self.record_observed_ttl_at(ip, observed_ttl, Instant::now());
    }

    fn record_observed_ttl_at(&mut self, ip: IpAddr, observed_ttl: u8, now: Instant) {
        let Some(hops) = observed_ttl_to_hops(observed_ttl) else {
            // Remember that SYN-ACK was already processed for this IP with an ambiguous TTL
            // so cold-cache AutoTtl callers do not wait redundantly, without overwriting a
            // previously known valid hop entry or polluting subnet-level hop data.
            if let Some(existing) = self.by_ip.get(&ip) {
                if existing.hops > 0 && now.duration_since(existing.updated_at) < HOP_CACHE_TTL {
                    return;
                }
            }
            if self.by_ip.len() >= MAX_IP_ENTRIES {
                self.by_ip
                    .retain(|_, v| now.duration_since(v.updated_at) < HOP_CACHE_TTL);
                if self.by_ip.len() >= MAX_IP_ENTRIES {
                    self.by_ip.clear();
                }
            }
            self.by_ip.insert(
                ip,
                HopEntry {
                    hops: 0,
                    raw_ttl: observed_ttl,
                    updated_at: now,
                },
            );
            return;
        };

        if self.by_ip.len() >= MAX_IP_ENTRIES {
            self.by_ip
                .retain(|_, v| now.duration_since(v.updated_at) < HOP_CACHE_TTL);
            if self.by_ip.len() >= MAX_IP_ENTRIES {
                self.by_ip.clear();
            }
        }
        self.by_ip.insert(
            ip,
            HopEntry {
                hops,
                raw_ttl: observed_ttl,
                updated_at: now,
            },
        );

        let subnet = SubnetKey::from_ip(ip);
        if self.by_subnet.len() >= MAX_SUBNET_ENTRIES {
            self.by_subnet
                .retain(|_, v| now.duration_since(v.updated_at) < HOP_CACHE_TTL);
            if self.by_subnet.len() >= MAX_SUBNET_ENTRIES {
                self.by_subnet.clear();
            }
        }

        match self.by_subnet.get_mut(&subnet) {
            Some(existing) if now.duration_since(existing.updated_at) < HOP_CACHE_TTL => {
                if hops < existing.hops {
                    existing.hops = hops;
                    existing.raw_ttl = observed_ttl;
                }
                existing.updated_at = now;
            }
            _ => {
                self.by_subnet.insert(
                    subnet,
                    HopEntry {
                        hops,
                        raw_ttl: observed_ttl,
                        updated_at: now,
                    },
                );
            }
        }
    }

    pub fn record_observed_mss(&mut self, ip: IpAddr, mss: u16) {
        self.record_observed_mss_at(ip, mss, Instant::now());
    }

    fn record_observed_mss_at(&mut self, ip: IpAddr, mss: u16, now: Instant) {
        if !(536..=1460).contains(&mss) {
            return;
        }
        if self.mss_by_ip.len() >= MAX_IP_ENTRIES {
            self.mss_by_ip
                .retain(|_, v| now.duration_since(v.updated_at) < HOP_CACHE_TTL);
            if self.mss_by_ip.len() >= MAX_IP_ENTRIES {
                self.mss_by_ip.clear();
            }
        }
        self.mss_by_ip.insert(
            ip,
            MssEntry {
                mss,
                updated_at: now,
            },
        );

        let subnet = SubnetKey::from_ip(ip);
        if self.mss_by_subnet.len() >= MAX_SUBNET_ENTRIES {
            self.mss_by_subnet
                .retain(|_, v| now.duration_since(v.updated_at) < HOP_CACHE_TTL);
            if self.mss_by_subnet.len() >= MAX_SUBNET_ENTRIES {
                self.mss_by_subnet.clear();
            }
        }
        match self.mss_by_subnet.get_mut(&subnet) {
            Some(existing) if now.duration_since(existing.updated_at) < HOP_CACHE_TTL => {
                if mss < existing.mss {
                    existing.mss = mss;
                }
                existing.updated_at = now;
            }
            _ => {
                self.mss_by_subnet.insert(
                    subnet,
                    MssEntry {
                        mss,
                        updated_at: now,
                    },
                );
            }
        }
    }

    pub fn lookup_hops_state(&self, ip: IpAddr) -> HopLookup {
        self.lookup_hops_state_at(ip, Instant::now())
    }

    pub fn lookup_mss(&self, ip: IpAddr) -> Option<u16> {
        self.lookup_mss_at(ip, Instant::now())
    }

    pub fn lookup_raw_ttl(&self, ip: IpAddr) -> Option<u8> {
        let now = Instant::now();
        if let Some(entry) = self.by_ip.get(&ip) {
            if now.duration_since(entry.updated_at) < HOP_CACHE_TTL {
                return Some(entry.raw_ttl);
            }
        }
        None
    }

    pub fn observed_typical_hops(&self) -> Option<u8> {
        let now = Instant::now();
        let mut samples: Vec<u8> = self
            .by_ip
            .values()
            .filter(|e| now.duration_since(e.updated_at) < HOP_CACHE_TTL && e.hops >= 2)
            .map(|e| e.hops)
            .collect();
        if samples.is_empty() {
            return None;
        }
        samples.sort_unstable();
        Some(samples[samples.len() / 2])
    }

    fn lookup_hops_state_at(&self, ip: IpAddr, now: Instant) -> HopLookup {
        if let Some(entry) = self.by_ip.get(&ip) {
            if now.duration_since(entry.updated_at) < HOP_CACHE_TTL {
                return if entry.hops > 0 {
                    HopLookup::Known(entry.hops)
                } else {
                    HopLookup::ObservedAmbiguous
                };
            }
        }
        let subnet = SubnetKey::from_ip(ip);
        if let Some(entry) = self.by_subnet.get(&subnet) {
            if entry.hops > 0 && now.duration_since(entry.updated_at) < HOP_CACHE_TTL {
                return HopLookup::Known(entry.hops);
            }
        }
        HopLookup::Miss
    }

    #[cfg(test)]
    fn lookup_hops_at(&self, ip: IpAddr, now: Instant) -> Option<u8> {
        match self.lookup_hops_state_at(ip, now) {
            HopLookup::Known(h) => Some(h),
            HopLookup::Miss | HopLookup::ObservedAmbiguous => None,
        }
    }

    fn lookup_mss_at(&self, ip: IpAddr, now: Instant) -> Option<u16> {
        if let Some(entry) = self.mss_by_ip.get(&ip) {
            if now.duration_since(entry.updated_at) < HOP_CACHE_TTL {
                return Some(entry.mss);
            }
        }
        let subnet = SubnetKey::from_ip(ip);
        if let Some(entry) = self.mss_by_subnet.get(&subnet) {
            if now.duration_since(entry.updated_at) < HOP_CACHE_TTL {
                return Some(entry.mss);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn ipv4_24_and_ipv6_48_subnet_fallback_works() {
        let mut cache = HopCache::new();
        let t0 = Instant::now();

        let yt_node1 = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14));
        let yt_node2 = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 206));
        let other_net = IpAddr::V4(Ipv4Addr::new(142, 250, 75, 14));

        cache.record_observed_ttl_at(yt_node1, 55, t0);
        assert_eq!(cache.lookup_hops_at(yt_node1, t0), Some(9));
        assert_eq!(cache.lookup_hops_at(yt_node2, t0), Some(9));
        assert_eq!(cache.lookup_hops_at(other_net, t0), None);

        let yt_node3 = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 99));
        cache.record_observed_ttl_at(yt_node2, 56, t0);
        assert_eq!(cache.lookup_hops_at(yt_node1, t0), Some(9));
        assert_eq!(cache.lookup_hops_at(yt_node2, t0), Some(8));
        assert_eq!(cache.lookup_hops_at(yt_node3, t0), Some(8));

        let v6_a = IpAddr::V6("2a00:1450:4010:c08::65".parse::<Ipv6Addr>().unwrap());
        let v6_b = IpAddr::V6("2a00:1450:4010:c0f::8a".parse::<Ipv6Addr>().unwrap());
        let v6_other = IpAddr::V6("2a00:1450:4011:c08::65".parse::<Ipv6Addr>().unwrap());
        cache.record_observed_ttl_at(v6_a, 118, t0); // 128 - 118 = 10 hops
        assert_eq!(cache.lookup_hops_at(v6_b, t0), Some(10));
        assert_eq!(cache.lookup_hops_at(v6_other, t0), None);
    }

    #[test]
    fn expires_stale_hop_entries() {
        let mut cache = HopCache::new();
        let t0 = Instant::now();
        let ip = IpAddr::V4(Ipv4Addr::new(162, 159, 135, 232));
        cache.record_observed_ttl_at(ip, 57, t0);
        assert_eq!(cache.lookup_hops_at(ip, t0), Some(7));

        let expired = t0 + HOP_CACHE_TTL + Duration::from_secs(1);
        assert_eq!(cache.lookup_hops_at(ip, expired), None);
    }

    #[test]
    fn rejects_ambiguous_dead_zone_ttls_and_tracks_min_mss() {
        assert_eq!(observed_ttl_to_hops(32), None);
        assert_eq!(observed_ttl_to_hops(65), None);
        assert_eq!(observed_ttl_to_hops(80), None);
        assert_eq!(observed_ttl_to_hops(96), None);
        assert_eq!(observed_ttl_to_hops(129), None);
        assert_eq!(observed_ttl_to_hops(223), None);
        assert_eq!(observed_ttl_to_hops(64), None);
        assert_eq!(observed_ttl_to_hops(55), Some(9));
        assert_eq!(observed_ttl_to_hops(118), Some(10));
        assert_eq!(observed_ttl_to_hops(245), Some(10));

        let mut cache = HopCache::new();
        let t0 = Instant::now();
        let ip1 = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 14));
        let ip2 = IpAddr::V4(Ipv4Addr::new(142, 250, 74, 206));
        assert_eq!(cache.lookup_hops_state_at(ip1, t0), HopLookup::Miss);
        cache.record_observed_ttl_at(ip1, 80, t0); // dead zone recorded as ambiguous, no hop count
        assert_eq!(cache.lookup_hops_at(ip1, t0), None);
        assert_eq!(
            cache.lookup_hops_state_at(ip1, t0),
            HopLookup::ObservedAmbiguous
        );
        // Must not pollute subnet for other IPs
        assert_eq!(cache.lookup_hops_state_at(ip2, t0), HopLookup::Miss);

        // Recording a valid TTL later upgrades ip1 to Known, and a subsequent dead-zone TTL
        // does not overwrite the known hop entry.
        cache.record_observed_ttl_at(ip1, 63, t0);
        assert_eq!(cache.lookup_hops_state_at(ip1, t0), HopLookup::Known(1));
        cache.record_observed_ttl_at(ip1, 80, t0);
        assert_eq!(cache.lookup_hops_state_at(ip1, t0), HopLookup::Known(1));

        cache.record_observed_mss_at(ip1, 1460, t0);
        assert_eq!(cache.lookup_mss_at(ip1, t0), Some(1460));
        assert_eq!(cache.lookup_mss_at(ip2, t0), Some(1460));
        cache.record_observed_mss_at(ip2, 1340, t0); // tighter LTE/PPPoE MSS
        assert_eq!(cache.lookup_mss_at(ip2, t0), Some(1340));
        assert_eq!(cache.lookup_mss_at(IpAddr::V4(Ipv4Addr::new(142, 250, 74, 99)), t0), Some(1340));
        cache.record_observed_mss_at(ip1, 100, t0); // implausible MSS ignored
        assert_eq!(cache.lookup_mss_at(ip1, t0), Some(1460));
    }
}
