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

#[derive(Debug, Clone, Copy)]
struct HopEntry {
    hops: u8,
    updated_at: Instant,
}

#[inline]
pub fn observed_ttl_to_hops(observed_server_ttl: u8) -> u8 {
    let initial = if observed_server_ttl <= 64 {
        64u8
    } else if observed_server_ttl <= 128 {
        128u8
    } else {
        255u8
    };
    initial.saturating_sub(observed_server_ttl)
}

pub struct HopCache {
    by_ip: FastHashMap<IpAddr, HopEntry>,
    by_subnet: FastHashMap<SubnetKey, HopEntry>,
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
        }
    }

    pub fn record_observed_ttl(&mut self, ip: IpAddr, observed_ttl: u8) {
        self.record_observed_ttl_at(ip, observed_ttl, Instant::now());
    }

    fn record_observed_ttl_at(&mut self, ip: IpAddr, observed_ttl: u8, now: Instant) {
        let hops = observed_ttl_to_hops(observed_ttl);
        if hops == 0 {
            return;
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
                hops,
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
                }
                existing.updated_at = now;
            }
            _ => {
                self.by_subnet.insert(
                    subnet,
                    HopEntry {
                        hops,
                        updated_at: now,
                    },
                );
            }
        }
    }

    pub fn lookup_hops(&self, ip: IpAddr) -> Option<u8> {
        self.lookup_hops_at(ip, Instant::now())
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

    fn lookup_hops_at(&self, ip: IpAddr, now: Instant) -> Option<u8> {
        if let Some(entry) = self.by_ip.get(&ip) {
            if now.duration_since(entry.updated_at) < HOP_CACHE_TTL {
                return Some(entry.hops);
            }
        }
        let subnet = SubnetKey::from_ip(ip);
        if let Some(entry) = self.by_subnet.get(&subnet) {
            if now.duration_since(entry.updated_at) < HOP_CACHE_TTL {
                return Some(entry.hops);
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
}
