#[cfg(not(windows))]
use std::net::IpAddr;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};
#[cfg(not(windows))]
use sysinfo::Networks;
use sysinfo::System;

use crate::driver::{check_driver_status, DriverStatus};
#[cfg(windows)]
use crate::ecosystem::{flush_windows_dns_quiet, to_wide, CREATE_NO_WINDOW};
use crate::ecosystem::{is_english, is_process_elevated, loc};
use crate::service::ServiceStatusInfo;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub status: String, // "ok" | "warn" | "error"
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsStatus {
    pub is_default: bool,
    pub custom_entries_count: usize,
    #[serde(default)]
    pub managed_entries_count: usize,
    pub conflicting_domains: Vec<String>,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostsResetResult {
    pub backup_path: String,
    pub status: HostsStatus,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VpnStatus {
    pub active: bool,
    pub detected_vpns: Vec<String>,
    pub detected_adapters: Vec<String>,
    #[serde(default)]
    pub detected_dpi_tools: Vec<String>,
    #[serde(default)]
    pub detected_dpi_exes: Vec<String>,
    #[serde(default)]
    pub system_proxy: Option<String>,
    #[serde(default)]
    pub has_dpi_conflict: bool,
    #[serde(default)]
    pub detected_vpn_exes: Vec<String>,
    #[serde(default)]
    pub conflict_details: Vec<String>,
    #[serde(default)]
    pub can_stop_conflict: bool,
}

const DPI_TOOL_PROCESSES: &[(&str, &str)] = &[
    ("winws.exe", "zapret (winws.exe)"),
    ("winws2.exe", "zapret2 (winws2.exe)"),
    ("goodbyedpi.exe", "GoodbyeDPI (goodbyedpi.exe)"),
    ("ciadpi.exe", "ByeDPI (ciadpi.exe)"),
    ("spoofdpi.exe", "SpoofDPI (spoofdpi.exe)"),
    ("greentunnel.exe", "GreenTunnel (greentunnel.exe)"),
    ("powertunnel.exe", "PowerTunnel (powertunnel.exe)"),
];

const DPI_TOOL_SERVICES: &[(&str, &str)] = &[
    ("GoodbyeDPI", "GoodbyeDPI Service"),
    ("zapret", "zapret Service"),
    ("zapret2", "zapret2 Service"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub elevated: bool,
    pub service_installed: bool,
    pub service_running: bool,
    pub service_connected: bool,
    pub driver: DriverStatus,
    pub windivert_service_active: bool,
    pub conflicts: Vec<String>,
    pub vpn: VpnStatus,
    pub dns_servers: Vec<String>,
    pub doh_configured: bool,
    pub hosts: HostsStatus,
    pub checks: Vec<DiagnosticCheck>,
}

/// Processes that always conflict with WinDivert / DPI bypass whenever running
/// (unlike VPN daemons/clients that may sit idle without TUN or system proxy).
const ALWAYS_CONFLICT_PROCESSES: &[(&str, &str)] = &[
    ("adguardsvc.exe", "AdGuard (WFP)"),
];

/// Network filter services known to interfere with WinDivert packet injection.
const WFP_CONFLICT_SERVICES: &[(&str, &str)] = &[
    ("Killer Network Service", "Killer Network Service"),
    ("KNDBWM", "Killer Network Bandwidth"),
    ("KAPSService", "Killer Analytics Service"),
    ("Intel(R) Connectivity Network Service", "Intel Connectivity Network Service"),
    ("ICPS", "Intel Connectivity Performance Suite"),
    ("TracSrvWrapper", "Check Point Endpoint Security"),
    ("EPWD", "Check Point Watchdog"),
    ("SmartByte Network Service", "SmartByte Network Service"),
];

#[derive(Debug, Clone, Copy)]
struct VpnDaemonSpec {
    exe: &'static str,
    label: &'static str,
    /// True for VPN services/managers that stay alive in the background even when disconnected.
    /// Only linked to an active conflict when their own VPN adapter is UP.
    always_on_service: bool,
    adapter_labels: &'static [&'static str],
}

const VPN_DAEMON_SPECS: &[VpnDaemonSpec] = &[
    VpnDaemonSpec {
        exe: "openvpn.exe",
        label: "OpenVPN",
        always_on_service: false,
        adapter_labels: &["OpenVPN", "OpenVPN TAP"],
    },
    VpnDaemonSpec {
        exe: "wireguard.exe",
        label: "WireGuard",
        always_on_service: true,
        adapter_labels: &["WireGuard"],
    },
    VpnDaemonSpec {
        exe: "xray.exe",
        label: "Xray / VLESS",
        always_on_service: false,
        adapter_labels: &["Xray TUN"],
    },
    VpnDaemonSpec {
        exe: "v2ray.exe",
        label: "V2Ray",
        always_on_service: false,
        adapter_labels: &["V2Ray TUN", "v2RayTun TUN"],
    },
    VpnDaemonSpec {
        exe: "sing-box.exe",
        label: "sing-box",
        always_on_service: false,
        adapter_labels: &["sing-box TUN"],
    },
    VpnDaemonSpec {
        exe: "amneziawg.exe",
        label: "AmneziaWG",
        always_on_service: true,
        adapter_labels: &["AmneziaWG"],
    },
    VpnDaemonSpec {
        exe: "warp-svc.exe",
        label: "Cloudflare WARP",
        always_on_service: true,
        adapter_labels: &["Cloudflare WARP"],
    },
    VpnDaemonSpec {
        exe: "mullvad-daemon.exe",
        label: "Mullvad VPN",
        always_on_service: true,
        adapter_labels: &["Mullvad VPN"],
    },
    VpnDaemonSpec {
        exe: "nordvpn-service.exe",
        label: "NordVPN",
        always_on_service: true,
        adapter_labels: &["NordVPN"],
    },
    VpnDaemonSpec {
        exe: "protonvpn-service.exe",
        label: "ProtonVPN",
        always_on_service: true,
        adapter_labels: &["ProtonVPN"],
    },
    VpnDaemonSpec {
        exe: "expressvpnd.exe",
        label: "ExpressVPN",
        always_on_service: true,
        adapter_labels: &["ExpressVPN"],
    },
    VpnDaemonSpec {
        exe: "tun2socks.exe",
        label: "TUN VPN",
        always_on_service: false,
        adapter_labels: &["TUN VPN"],
    },
];

#[derive(Debug, Clone, Copy)]
struct VpnClientPattern {
    pat: &'static str,
    label: &'static str,
    /// Require exact stem or boundary prefix (`pat`, `pat-*`, `pat_*`, `pat *`) to avoid
    /// false matches on unrelated executables like `ThroneAndLiberty.exe` or `Happy*.exe`.
    strict_boundary: bool,
}

const VPN_CLIENT_PROCESS_PATTERNS: &[VpnClientPattern] = &[
    VpnClientPattern { pat: "flclash", label: "FlClash", strict_boundary: false },
    VpnClientPattern { pat: "clash-verge", label: "Clash Verge", strict_boundary: false },
    VpnClientPattern { pat: "clash verge", label: "Clash Verge", strict_boundary: false },
    VpnClientPattern { pat: "verge-mihomo", label: "Clash Verge", strict_boundary: false },
    VpnClientPattern { pat: "mihomo-party", label: "Mihomo Party", strict_boundary: false },
    VpnClientPattern { pat: "mihomo", label: "Clash / Mihomo", strict_boundary: false },
    VpnClientPattern { pat: "clash-meta", label: "Clash Meta", strict_boundary: false },
    VpnClientPattern { pat: "clash-nyanpasu", label: "Clash Nyanpasu", strict_boundary: false },
    VpnClientPattern { pat: "hiddify", label: "Hiddify", strict_boundary: false },
    VpnClientPattern { pat: "nekobox", label: "NekoBox", strict_boundary: false },
    VpnClientPattern { pat: "nekoray", label: "NekoRay", strict_boundary: false },
    VpnClientPattern { pat: "v2raytun", label: "v2RayTun", strict_boundary: false },
    VpnClientPattern { pat: "v2rayn", label: "v2rayN", strict_boundary: false },
    VpnClientPattern { pat: "invisibleman", label: "Invisible Man XRay", strict_boundary: false },
    VpnClientPattern { pat: "invisible man", label: "Invisible Man XRay", strict_boundary: false },
    VpnClientPattern { pat: "amnezia", label: "AmneziaVPN", strict_boundary: false },
    VpnClientPattern { pat: "karing", label: "Karing", strict_boundary: true },
    VpnClientPattern { pat: "happ", label: "Happ", strict_boundary: true },
    VpnClientPattern { pat: "throne", label: "Throne", strict_boundary: true },
    VpnClientPattern { pat: "adguardvpn", label: "AdGuard VPN", strict_boundary: false },
    VpnClientPattern { pat: "adguard vpn", label: "AdGuard VPN", strict_boundary: false },
    VpnClientPattern { pat: "surfshark", label: "Surfshark VPN", strict_boundary: false },
    VpnClientPattern { pat: "windscribe", label: "Windscribe VPN", strict_boundary: false },
    VpnClientPattern { pat: "outline", label: "Outline VPN", strict_boundary: true },
    VpnClientPattern { pat: "psiphon", label: "Psiphon", strict_boundary: false },
    VpnClientPattern { pat: "planetvpn", label: "Planet VPN", strict_boundary: false },
    VpnClientPattern { pat: "planet vpn", label: "Planet VPN", strict_boundary: false },
];

/// Static Windows services associated with specific VPN adapters.
/// Only stopped when the matching VPN adapter is actively UP.
const VPN_WINDOWS_SERVICES: &[(&str, &str, &[&str])] = &[
    ("CloudflareWARP", "Cloudflare WARP", &["Cloudflare WARP"]),
    ("MullvadVPN", "Mullvad VPN", &["Mullvad VPN"]),
    ("nordvpn-service", "NordVPN", &["NordVPN"]),
    ("ProtonVPN Service", "ProtonVPN", &["ProtonVPN"]),
    ("ProtonVPN WireGuard", "ProtonVPN", &["ProtonVPN"]),
    ("ExpressVPNAppService", "ExpressVPN", &["ExpressVPN"]),
    ("ExpressVPNDaemon", "ExpressVPN", &["ExpressVPN"]),
    ("OpenVPNService", "OpenVPN", &["OpenVPN", "OpenVPN TAP"]),
    ("OpenVPNServiceInteractive", "OpenVPN", &["OpenVPN", "OpenVPN TAP"]),
    ("AmneziaVPN-service", "AmneziaVPN", &["AmneziaWG"]),
    ("AdGuardVPN Service", "AdGuard VPN", &["AdGuard VPN"]),
    ("Clash Verge Service", "Clash Verge", &["Clash VPN", "Clash / Mihomo", "Wintun VPN", "VPN TUN"]),
    ("HiddifyCliService", "Hiddify", &["Hiddify TUN", "sing-box TUN", "Wintun VPN", "VPN TUN"]),
    ("v2RayTunService", "v2RayTun", &["v2RayTun TUN", "V2Ray TUN", "Xray TUN", "Wintun VPN", "VPN TUN"]),
];

const EXCLUDED_VIRTUAL_ADAPTER_PATTERNS: &[&str] = &[
    "vethernet",
    "hyper-v",
    "vmware",
    "virtualbox",
    "docker",
    "wsl",
    "loopback",
    "radmin",
    "hamachi",
    "zerotier",
    "teredo",
    "isatap",
    "6to4",
    "bluetooth",
    "miniport",
    "npcap",
    "virtual ethernet",
];

const VPN_ADAPTER_PATTERNS: &[(&str, &str)] = &[
    ("flclash", "FlClash"),
    ("mihomo", "Clash / Mihomo"),
    ("clash", "Clash VPN"),
    ("wireguard", "WireGuard"),
    ("amnezia", "AmneziaWG"),
    ("wintun", "Wintun VPN"),
    ("tap-windows", "OpenVPN TAP"),
    ("openvpn", "OpenVPN"),
    ("cloudflarewarp", "Cloudflare WARP"),
    ("cloudflare warp", "Cloudflare WARP"),
    ("sing-box", "sing-box TUN"),
    ("singbox", "sing-box TUN"),
    ("sing-tun", "sing-box TUN"),
    ("sing_tun", "sing-box TUN"),
    ("hiddify", "Hiddify TUN"),
    ("nekobox", "NekoBox TUN"),
    ("nekoray", "NekoRay TUN"),
    ("v2raytun", "v2RayTun TUN"),
    ("v2ray", "V2Ray TUN"),
    ("xray", "Xray TUN"),
    ("karing", "Karing TUN"),
    ("happ", "Happ TUN"),
    ("throne", "Throne TUN"),
    ("outline", "Outline VPN"),
    ("mullvad", "Mullvad VPN"),
    ("nordlynx", "NordVPN"),
    ("protonvpn", "ProtonVPN"),
    ("proton vpn", "ProtonVPN"),
    ("expressvpn", "ExpressVPN"),
    ("adguard vpn", "AdGuard VPN"),
    ("adguardvpn", "AdGuard VPN"),
    ("surfshark", "Surfshark VPN"),
    ("windscribe", "Windscribe VPN"),
    ("tailscale", "Tailscale"),
    ("tun2socks", "TUN VPN"),
];

fn is_rfc2544_tun_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

fn is_excluded_adapter(name_lower: &str, desc_lower: &str) -> bool {
    EXCLUDED_VIRTUAL_ADAPTER_PATTERNS
        .iter()
        .any(|pat| name_lower.contains(pat) || desc_lower.contains(pat))
}

fn classify_vpn_adapter(
    friendly_name: &str,
    description: &str,
    is_virtual_or_tunnel: bool,
    ipv4s: &[Ipv4Addr],
) -> Option<&'static str> {
    let name_lower = friendly_name.trim().to_ascii_lowercase();
    let desc_lower = description.trim().to_ascii_lowercase();
    if (name_lower.is_empty() && desc_lower.is_empty())
        || is_excluded_adapter(&name_lower, &desc_lower)
    {
        return None;
    }

    for &(pat, label) in VPN_ADAPTER_PATTERNS {
        if name_lower.contains(pat) || desc_lower.contains(pat) {
            return Some(label);
        }
    }

    if ipv4s.iter().copied().any(is_rfc2544_tun_ipv4) {
        return Some("VPN TUN");
    }

    let short_tun_name = name_lower == "meta"
        || name_lower == "tun"
        || name_lower.starts_with("utun")
        || name_lower.starts_with("tun0")
        || name_lower.starts_with("tun1")
        || name_lower.contains(" vpn")
        || name_lower.starts_with("vpn");
    if (is_virtual_or_tunnel && (short_tun_name || desc_lower.contains("tun") || desc_lower.contains("vpn")))
        || desc_lower.contains("userspace tunnel")
        || desc_lower.contains("virtual private network")
    {
        return Some("VPN TUN");
    }

    None
}

#[cfg(windows)]
pub fn inspect_windows_up_vpn_adapters() -> Vec<(String, &'static str)> {
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

    const IF_TYPE_PROP_VIRTUAL: u32 = 53;
    const IF_TYPE_TUNNEL: u32 = 131;

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            )
        };
        if rc == 0 {
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        return Vec::new();
    }

    let mut found = Vec::new();
    let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !ptr.is_null() {
        let adapter = unsafe { &*ptr };
        if adapter.OperStatus == IfOperStatusUp {
            let friendly = unsafe { adapter.FriendlyName.to_string().unwrap_or_default() };
            let desc = unsafe { adapter.Description.to_string().unwrap_or_default() };
            let is_virtual =
                adapter.IfType == IF_TYPE_PROP_VIRTUAL || adapter.IfType == IF_TYPE_TUNNEL;

            let mut ipv4s = Vec::new();
            let mut uptr = adapter.FirstUnicastAddress;
            while !uptr.is_null() {
                let ua = unsafe { &*uptr };
                let sa = ua.Address.lpSockaddr;
                if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                    let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                    let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                    ipv4s.push(ip);
                }
                uptr = ua.Next;
            }

            if !ipv4s.is_empty() {
                if let Some(label) = classify_vpn_adapter(&friendly, &desc, is_virtual, &ipv4s) {
                    let adapter_display = if !friendly.trim().is_empty() {
                        friendly
                    } else {
                        desc
                    };
                    found.push((adapter_display, label));
                }
            }
        }
        ptr = adapter.Next;
    }

    found
}

#[cfg(not(windows))]
pub fn inspect_windows_up_vpn_adapters() -> Vec<(String, &'static str)> {
    Vec::new()
}

#[cfg(windows)]
fn is_named_windows_service_running(service_name: &str) -> bool {
    use windows::core::PCWSTR;
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_MANAGER_CONNECT,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };

    let svc_name = to_wide(service_name);
    unsafe {
        let Ok(scm) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
            return false;
        };
        let running = match OpenServiceW(scm, PCWSTR(svc_name.as_ptr()), SERVICE_QUERY_STATUS) {
            Ok(svc) => {
                let mut status = SERVICE_STATUS::default();
                let ok = QueryServiceStatus(svc, &mut status).is_ok()
                    && status.dwCurrentState == SERVICE_RUNNING;
                let _ = CloseServiceHandle(svc);
                ok
            }
            Err(_) => false,
        };
        let _ = CloseServiceHandle(scm);
        running
    }
}

#[cfg(not(windows))]
fn is_named_windows_service_running(_service_name: &str) -> bool {
    false
}

#[cfg(windows)]
fn read_wininet_system_proxy() -> Option<String> {
    use windows::core::w;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ, REG_DWORD,
        REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
    };

    let mut hkey = HKEY::default();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
            0,
            KEY_READ,
            &mut hkey,
        )
    };
    if opened.is_err() {
        return None;
    }

    let mut val: u32 = 0;
    let mut val_size: u32 = std::mem::size_of::<u32>() as u32;
    let mut val_type = REG_VALUE_TYPE::default();
    let enabled_ok = unsafe {
        RegQueryValueExW(
            hkey,
            w!("ProxyEnable"),
            None,
            Some(&mut val_type),
            Some(&mut val as *mut u32 as *mut u8),
            Some(&mut val_size),
        )
        .is_ok()
    };

    if !(enabled_ok && val_type == REG_DWORD && val != 0) {
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        return None;
    }

    let mut str_bytes: u32 = 0;
    let mut str_type = REG_VALUE_TYPE::default();
    let mut server = String::new();
    if unsafe {
        RegQueryValueExW(
            hkey,
            w!("ProxyServer"),
            None,
            Some(&mut str_type),
            None,
            Some(&mut str_bytes),
        )
        .is_ok()
    } && str_bytes >= 2
        && (str_type == REG_SZ || str_type == REG_EXPAND_SZ)
    {
        let mut buf = vec![0u16; (str_bytes as usize).div_ceil(2)];
        let mut actual = (buf.len() * 2) as u32;
        if unsafe {
            RegQueryValueExW(
                hkey,
                w!("ProxyServer"),
                None,
                Some(&mut str_type),
                Some(buf.as_mut_ptr() as *mut u8),
                Some(&mut actual),
            )
            .is_ok()
        } {
            while buf.last() == Some(&0) {
                buf.pop();
            }
            server = String::from_utf16_lossy(&buf).trim().to_string();
        }
    }

    unsafe {
        let _ = RegCloseKey(hkey);
    }

    if server.is_empty() {
        Some("WinINET".to_string())
    } else {
        Some(server)
    }
}

#[cfg(windows)]
fn parse_winhttp_proxy_blob(blob: &[u8]) -> Option<String> {
    // WinHttpSettings binary layout:
    // [0..4] version, [4..8] counter, [8..12] flags (0x02 = PROXY_TYPE_PROXY),
    // [12..16] proxy_len (u32 LE), [16..16+proxy_len] ASCII proxy string.
    if blob.len() < 16 {
        return None;
    }
    let flags = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]);
    if (flags & 0x02) == 0 {
        return None;
    }
    let proxy_len = u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]) as usize;
    if proxy_len == 0 || 16 + proxy_len > blob.len() || proxy_len > 256 {
        return None;
    }
    let s = String::from_utf8_lossy(&blob[16..16 + proxy_len])
        .trim_matches('\0')
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(format!("WinHTTP: {s}"))
    }
}

#[cfg(windows)]
fn read_winhttp_system_proxy() -> Option<String> {
    use windows::core::w;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_BINARY, REG_VALUE_TYPE,
    };

    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections"),
            0,
            KEY_READ,
            &mut hkey,
        )
    }
    .is_err()
    {
        return None;
    }

    let mut len: u32 = 0;
    let mut vtype = REG_VALUE_TYPE::default();
    let mut result = None;
    if unsafe {
        RegQueryValueExW(
            hkey,
            w!("WinHttpSettings"),
            None,
            Some(&mut vtype),
            None,
            Some(&mut len),
        )
        .is_ok()
    } && vtype == REG_BINARY
        && (16..=4096).contains(&len)
    {
        let mut buf = vec![0u8; len as usize];
        let mut actual = len;
        if unsafe {
            RegQueryValueExW(
                hkey,
                w!("WinHttpSettings"),
                None,
                Some(&mut vtype),
                Some(buf.as_mut_ptr()),
                Some(&mut actual),
            )
            .is_ok()
        } {
            result = parse_winhttp_proxy_blob(&buf[..actual as usize]);
        }
    }

    unsafe {
        let _ = RegCloseKey(hkey);
    }
    result
}

#[cfg(windows)]
fn detect_windows_system_proxy() -> Option<String> {
    read_wininet_system_proxy().or_else(read_winhttp_system_proxy)
}

#[cfg(not(windows))]
fn detect_windows_system_proxy() -> Option<String> {
    None
}

#[cfg(windows)]
pub fn has_user_wininet_proxy() -> bool {
    read_wininet_system_proxy().is_some()
}

#[cfg(not(windows))]
pub fn has_user_wininet_proxy() -> bool {
    false
}

#[cfg(windows)]
fn notify_wininet_proxy_changed() {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;

    type InternetSetOptionWFn =
        unsafe extern "system" fn(*mut std::ffi::c_void, u32, *mut std::ffi::c_void, u32) -> i32;

    unsafe {
        let Ok(hmod) = LoadLibraryExW(w!("wininet.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) else {
            return;
        };
        if let Some(proc_addr) = GetProcAddress(hmod, s!("InternetSetOptionW")) {
            let func: InternetSetOptionWFn = std::mem::transmute(proc_addr);
            let _ = func(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
            let _ = func(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
        }
        let _ = FreeLibrary(hmod);
    }
}

/// Disables the current user's Windows WinINET system proxy (HKCU\...\Internet Settings\ProxyEnable = 0).
/// Must run in the logged-in user's process (not a LocalSystem service).
#[cfg(windows)]
pub fn disable_user_wininet_proxy() -> Result<Option<String>, String> {
    use windows::core::w;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE,
        REG_DWORD,
    };

    if read_wininet_system_proxy().is_none() {
        return Ok(None);
    }

    let mut hkey = HKEY::default();
    let opened = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            w!(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if opened.is_err() {
        return Err(format!(
            "Failed to open Internet Settings registry key (code {})",
            opened.0
        ));
    }

    let zero: u32 = 0;
    let res = unsafe {
        RegSetValueExW(
            hkey,
            w!("ProxyEnable"),
            0,
            REG_DWORD,
            Some(&zero.to_le_bytes()),
        )
    };
    unsafe {
        let _ = RegCloseKey(hkey);
    }
    if res.is_err() {
        return Err(format!(
            "Failed to disable system proxy (code {})",
            res.0
        ));
    }

    notify_wininet_proxy_changed();
    Ok(Some(
        loc("Системный прокси Windows", "Windows system proxy").to_string(),
    ))
}

#[cfg(not(windows))]
pub fn disable_user_wininet_proxy() -> Result<Option<String>, String> {
    Ok(None)
}

#[cfg(windows)]
pub fn stop_conflicting_dpi_tools() -> Result<Vec<String>, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let mut stopped: Vec<String> = Vec::new();

    for &(svc, label) in DPI_TOOL_SERVICES {
        if is_named_windows_service_running(svc) {
            let out = Command::new("sc")
                .args(["stop", svc])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if out.map(|o| o.status.success()).unwrap_or(false) {
                stopped.push(label.to_string());
            }
        }
    }

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        sysinfo::ProcessRefreshKind::new(),
    );
    let running_names: Vec<String> = sys
        .processes()
        .values()
        .map(|p| p.name().to_string_lossy().to_ascii_lowercase())
        .collect();

    for &(exe, label) in DPI_TOOL_PROCESSES {
        if running_names.iter().any(|n| n == exe) {
            let out = Command::new("taskkill")
                .args(["/F", "/IM", exe])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            if out.map(|o| o.status.success()).unwrap_or(false)
                && !stopped.iter().any(|s| s == label)
            {
                stopped.push(label.to_string());
            }
        }
    }

    Ok(stopped)
}

#[cfg(not(windows))]
pub fn stop_conflicting_dpi_tools() -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

fn match_client_pattern_in_name(name_lower: &str, p: &VpnClientPattern) -> bool {
    let stem = name_lower.strip_suffix(".exe").unwrap_or(name_lower).trim();
    if stem.is_empty() {
        return false;
    }
    if p.strict_boundary {
        stem == p.pat
            || stem.starts_with(&format!("{}-", p.pat))
            || stem.starts_with(&format!("{}_", p.pat))
            || stem.starts_with(&format!("{} ", p.pat))
            || stem == format!("{}client", p.pat)
            || stem == format!("{}vpn", p.pat)
            || stem == format!("{}desktop", p.pat)
    } else {
        stem.contains(p.pat)
    }
}

fn match_client_in_name(name_lower: &str) -> Option<&'static VpnClientPattern> {
    VPN_CLIENT_PROCESS_PATTERNS
        .iter()
        .find(|p| match_client_pattern_in_name(name_lower, p))
}

fn identify_client_from_path(path: &std::path::Path) -> Option<&'static str> {
    for comp in path.components() {
        if let std::path::Component::Normal(os_str) = comp {
            let lower = os_str.to_string_lossy().to_ascii_lowercase();
            if let Some(p) = match_client_in_name(&lower) {
                return Some(p.label);
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
struct RunningDaemon {
    exe: String,
    resolved_label: &'static str,
    always_on_service: bool,
    adapter_labels: &'static [&'static str],
}

#[derive(Debug, Clone)]
struct RunningClient {
    exe: String,
    label: &'static str,
    pat: &'static str,
}

#[derive(Debug, Clone, Default)]
struct ActiveVpnStopPlan {
    services: Vec<(String, String)>, // (service_name, display_label)
    client_exes: Vec<(String, String)>, // (exe_name, display_label)
    daemon_exes: Vec<(String, String)>, // (exe_name, display_label)
}

fn collect_running_processes_for_vpn(
    sys: &System,
) -> (Vec<String>, Vec<String>, Vec<RunningDaemon>, Vec<RunningClient>) {
    let mut detected_dpi_tools: Vec<String> = Vec::new();
    let mut detected_dpi_exes: Vec<String> = Vec::new();
    let mut running_daemons: Vec<RunningDaemon> = Vec::new();
    let mut running_clients: Vec<RunningClient> = Vec::new();

    for proc in sys.processes().values() {
        let name = proc.name().to_string_lossy().to_ascii_lowercase();
        for &(exe, label) in DPI_TOOL_PROCESSES {
            if name == exe {
                if !detected_dpi_tools.iter().any(|v| v == label) {
                    detected_dpi_tools.push(label.to_string());
                }
                if !detected_dpi_exes.iter().any(|e| e == exe) {
                    detected_dpi_exes.push(exe.to_string());
                }
            }
        }

        if let Some(spec) = VPN_DAEMON_SPECS.iter().find(|s| s.exe == name) {
            let resolved_label = proc
                .exe()
                .and_then(identify_client_from_path)
                .or_else(|| {
                    proc.parent().and_then(|ppid| sys.process(ppid)).and_then(|parent| {
                        let pname = parent.name().to_string_lossy().to_ascii_lowercase();
                        match_client_in_name(&pname)
                            .map(|p| p.label)
                            .or_else(|| parent.exe().and_then(identify_client_from_path))
                    })
                })
                .unwrap_or(spec.label);

            if !running_daemons
                .iter()
                .any(|d| d.exe == name && d.resolved_label == resolved_label)
            {
                running_daemons.push(RunningDaemon {
                    exe: name.clone(),
                    resolved_label,
                    always_on_service: spec.always_on_service,
                    adapter_labels: spec.adapter_labels,
                });
            }
            continue;
        }

        if let Some(p) = match_client_in_name(&name) {
            if !running_clients.iter().any(|c| c.exe == name) {
                running_clients.push(RunningClient {
                    exe: name,
                    label: p.label,
                    pat: p.pat,
                });
            }
        }
    }

    (
        detected_dpi_tools,
        detected_dpi_exes,
        running_daemons,
        running_clients,
    )
}

fn collect_active_vpn_adapters() -> Vec<(String, &'static str)> {
    #[cfg(windows)]
    {
        inspect_windows_up_vpn_adapters()
    }
    #[cfg(not(windows))]
    {
        let mut adapter_matches = inspect_windows_up_vpn_adapters();
        let networks = Networks::new_with_refreshed_list();
        for (iface_name, data) in &networks {
            let ipv4s: Vec<Ipv4Addr> = data
                .ip_networks()
                .iter()
                .filter_map(|net| match net.addr {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })
                .collect();
            if ipv4s.is_empty() {
                continue;
            }
            if let Some(label) = classify_vpn_adapter(iface_name, "", false, &ipv4s) {
                if !adapter_matches
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case(iface_name))
                {
                    adapter_matches.push((iface_name.clone(), label));
                }
            }
        }
        adapter_matches
    }
}

/// Refreshes process names cheaply first and queries `.exe()` paths only for the
/// handful of matching VPN daemon processes (and their parents), avoiding
/// `OpenProcess`/`QueryFullProcessImageNameW` on hundreds of unrelated processes.
fn refresh_system_processes_for_vpn() -> System {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        sysinfo::ProcessRefreshKind::new(),
    );
    let mut pids_needing_exe: Vec<sysinfo::Pid> = Vec::new();
    for (&pid, proc) in sys.processes() {
        let name = proc.name().to_string_lossy().to_ascii_lowercase();
        if VPN_DAEMON_SPECS.iter().any(|s| s.exe == name) {
            pids_needing_exe.push(pid);
            if let Some(ppid) = proc.parent() {
                pids_needing_exe.push(ppid);
            }
        }
    }
    if !pids_needing_exe.is_empty() {
        pids_needing_exe.sort_unstable();
        pids_needing_exe.dedup();
        sys.refresh_processes_specifics(
            sysinfo::ProcessesToUpdate::Some(&pids_needing_exe),
            sysinfo::ProcessRefreshKind::new().with_exe(sysinfo::UpdateKind::OnlyIfNotSet),
        );
    }
    sys
}

#[cfg(windows)]
fn list_running_dynamic_tunnel_services() -> Vec<(String, String)> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let Ok(out) = Command::new("sc")
        .args(["query", "type=", "service", "state=", "active"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut found = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SERVICE_NAME:") {
            let svc = rest.trim();
            let lower = svc.to_ascii_lowercase();
            if lower.starts_with("wireguardtunnel$") {
                found.push((svc.to_string(), "WireGuard".to_string()));
            } else if lower.starts_with("amneziawgtunnel$") {
                found.push((svc.to_string(), "AmneziaWG".to_string()));
            }
        }
    }
    found
}

#[cfg(not(windows))]
fn list_running_dynamic_tunnel_services() -> Vec<(String, String)> {
    Vec::new()
}

fn build_vpn_status(
    mut detected_dpi_tools: Vec<String>,
    detected_dpi_exes: Vec<String>,
    running_daemons: &[RunningDaemon],
    running_clients: &[RunningClient],
    adapter_matches: &[(String, &'static str)],
    system_proxy: Option<String>,
    running_vpn_services: &[(String, String, &'static [&'static str])],
) -> (VpnStatus, ActiveVpnStopPlan) {
    let mut detected_vpns: Vec<String> = Vec::new();
    let mut detected_adapters: Vec<String> = Vec::new();
    let mut detected_vpn_exes: Vec<String> = Vec::new();
    let mut conflict_details: Vec<String> = Vec::new();
    let mut stop_plan = ActiveVpnStopPlan::default();

    let has_active_tun = !adapter_matches.is_empty();
    let has_system_proxy = system_proxy.is_some();

    let push_unique = |vec: &mut Vec<String>, item: String| {
        if !vec.iter().any(|x| x.eq_ignore_ascii_case(&item)) {
            vec.push(item);
        }
    };

    if has_active_tun {
        let has_generic_adapter = adapter_matches
            .iter()
            .any(|(_, lbl)| *lbl == "Wintun VPN" || *lbl == "VPN TUN");

        // Determine which running daemons & clients belong to the UP VPN adapter(s).
        let mut active_daemon_labels: Vec<&'static str> = Vec::new();
        for d in running_daemons {
            let matches_adapter = adapter_matches.iter().any(|(iface, lbl)| {
                d.adapter_labels.contains(lbl)
                    || lbl
                        .to_ascii_lowercase()
                        .contains(&d.resolved_label.to_ascii_lowercase())
                    || iface
                        .to_ascii_lowercase()
                        .contains(&d.resolved_label.to_ascii_lowercase())
            });
            let relevant = if d.always_on_service {
                matches_adapter
            } else {
                has_generic_adapter || matches_adapter
            };
            if relevant {
                if !active_daemon_labels.contains(&d.resolved_label) {
                    active_daemon_labels.push(d.resolved_label);
                }
                push_unique(&mut detected_vpn_exes, d.exe.clone());
                if !stop_plan.daemon_exes.iter().any(|(e, _)| e == &d.exe) {
                    stop_plan
                        .daemon_exes
                        .push((d.exe.clone(), d.resolved_label.to_string()));
                }
            }
        }

        let mut active_client_labels: Vec<&'static str> = Vec::new();
        for c in running_clients {
            let matches_adapter = adapter_matches.iter().any(|(iface, lbl)| {
                let lbl_low = lbl.to_ascii_lowercase();
                let iface_low = iface.to_ascii_lowercase();
                lbl_low.contains(c.pat)
                    || lbl_low.contains(&c.label.to_ascii_lowercase())
                    || iface_low.contains(c.pat)
            });
            let matches_daemon = active_daemon_labels.contains(&c.label);
            if has_generic_adapter || matches_adapter || matches_daemon {
                if !active_client_labels.contains(&c.label) {
                    active_client_labels.push(c.label);
                }
                push_unique(&mut detected_vpn_exes, c.exe.clone());
                if !stop_plan.client_exes.iter().any(|(e, _)| e == &c.exe) {
                    stop_plan
                        .client_exes
                        .push((c.exe.clone(), c.label.to_string()));
                }
            }
        }

        // Combined human-friendly app labels for generic Wintun/TUN adapters.
        // Prefer specific client labels (e.g. "v2RayTun") over generic daemon labels when present.
        let mut generic_app_labels: Vec<&'static str> = active_client_labels.clone();
        for lbl in &active_daemon_labels {
            let is_generic_core = matches!(*lbl, "Xray / VLESS" | "V2Ray" | "sing-box" | "TUN VPN");
            if is_generic_core && !active_client_labels.is_empty() {
                continue;
            }
            if !generic_app_labels.contains(lbl) {
                generic_app_labels.push(lbl);
            }
        }

        for (iface_name, label) in adapter_matches {
            push_unique(&mut detected_adapters, iface_name.clone());
            let is_generic = *label == "Wintun VPN" || *label == "VPN TUN";
            if is_generic && !generic_app_labels.is_empty() {
                for app in &generic_app_labels {
                    push_unique(&mut detected_vpns, format!("{app} (TUN)"));
                }
            } else {
                push_unique(&mut detected_vpns, (*label).to_string());
            }
        }

        // Match running VPN Windows services belonging to the UP adapter(s).
        for (svc_name, svc_label, adapter_lbls) in running_vpn_services {
            let matches = adapter_matches.iter().any(|(_, lbl)| adapter_lbls.contains(lbl));
            if matches && !stop_plan.services.iter().any(|(s, _)| s == svc_name) {
                stop_plan
                    .services
                    .push((svc_name.clone(), svc_label.clone()));
            }
        }
    }

    if has_system_proxy {
        let mut proxy_client_labels: Vec<&'static str> = Vec::new();
        for c in running_clients {
            if !proxy_client_labels.contains(&c.label) {
                proxy_client_labels.push(c.label);
            }
            // When only a Windows system proxy is active (no active TUN adapter),
            // report running VPN clients in UI details for visibility, but do NOT
            // add unrelated/possibly-idle GUI clients to stop_plan.client_exes;
            // resetting the system proxy itself resolves proxy-only conflicts safely.
            if has_active_tun {
                push_unique(&mut detected_vpn_exes, c.exe.clone());
                if !stop_plan.client_exes.iter().any(|(e, _)| e == &c.exe) {
                    stop_plan
                        .client_exes
                        .push((c.exe.clone(), c.label.to_string()));
                }
            }
        }

        let mut proxy_daemon_labels: Vec<&'static str> = Vec::new();
        for d in running_daemons {
            if d.always_on_service {
                continue;
            }
            if !proxy_daemon_labels.contains(&d.resolved_label) {
                proxy_daemon_labels.push(d.resolved_label);
            }
            push_unique(&mut detected_vpn_exes, d.exe.clone());
            if !stop_plan.daemon_exes.iter().any(|(e, _)| e == &d.exe) {
                stop_plan
                    .daemon_exes
                    .push((d.exe.clone(), d.resolved_label.to_string()));
            }
        }

        if !has_active_tun {
            let proxy_suffix = loc("Прокси", "Proxy");
            let mut proxy_apps: Vec<&'static str> = proxy_client_labels.clone();
            for lbl in &proxy_daemon_labels {
                let is_generic_core =
                    matches!(*lbl, "Xray / VLESS" | "V2Ray" | "sing-box" | "TUN VPN");
                if is_generic_core && !proxy_client_labels.is_empty() {
                    continue;
                }
                if !proxy_apps.contains(lbl) {
                    proxy_apps.push(lbl);
                }
            }
            for app in proxy_apps {
                push_unique(&mut detected_vpns, format!("{app} ({proxy_suffix})"));
            }
        }
    }

    if !detected_adapters.is_empty() {
        let adapter_preview = detected_adapters
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        conflict_details.push(format!(
            "{} {adapter_preview}",
            loc("адаптер", "adapter")
        ));
    }
    if let Some(ref proxy) = system_proxy {
        conflict_details.push(format!(
            "{} {proxy}",
            loc("системный прокси", "system proxy")
        ));
    }
    if !detected_vpn_exes.is_empty() {
        let exes_preview = detected_vpn_exes
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let proc_word = if detected_vpn_exes.len() == 1 {
            loc("процесс", "process")
        } else {
            loc("процессы", "processes")
        };
        conflict_details.push(format!("{proc_word} {exes_preview}"));
    }

    detected_dpi_tools.sort();
    detected_dpi_tools.dedup();
    let has_dpi_conflict = !detected_dpi_tools.is_empty();
    let can_stop_conflict = has_dpi_conflict
        || has_system_proxy
        || !stop_plan.services.is_empty()
        || !stop_plan.client_exes.is_empty()
        || !stop_plan.daemon_exes.is_empty();

    let status = VpnStatus {
        active: !detected_vpns.is_empty()
            || !detected_adapters.is_empty()
            || has_dpi_conflict
            || has_system_proxy,
        detected_vpns,
        detected_adapters,
        detected_dpi_tools,
        detected_dpi_exes,
        system_proxy,
        has_dpi_conflict,
        detected_vpn_exes,
        conflict_details,
        can_stop_conflict,
    };

    (status, stop_plan)
}

fn collect_running_vpn_services() -> Vec<(String, String, &'static [&'static str])> {
    let mut services: Vec<(String, String, &'static [&'static str])> = Vec::new();
    for &(svc, label, adapter_lbls) in VPN_WINDOWS_SERVICES {
        if is_named_windows_service_running(svc) {
            services.push((svc.to_string(), label.to_string(), adapter_lbls));
        }
    }
    for (svc, label) in list_running_dynamic_tunnel_services() {
        let adapter_lbls: &'static [&'static str] = if label == "AmneziaWG" {
            &["AmneziaWG"]
        } else {
            &["WireGuard"]
        };
        services.push((svc, label, adapter_lbls));
    }
    services
}

pub fn detect_active_vpn() -> VpnStatus {
    let sys = refresh_system_processes_for_vpn();
    detect_active_vpn_with_system(&sys)
}

fn detect_active_vpn_with_system(sys: &System) -> VpnStatus {
    let (mut detected_dpi_tools, detected_dpi_exes, running_daemons, running_clients) =
        collect_running_processes_for_vpn(sys);

    for &(svc, label) in DPI_TOOL_SERVICES {
        if is_named_windows_service_running(svc) && !detected_dpi_tools.iter().any(|v| v == label) {
            detected_dpi_tools.push(label.to_string());
        }
    }

    let adapter_matches = collect_active_vpn_adapters();
    let system_proxy = detect_windows_system_proxy();
    let running_vpn_services = if !adapter_matches.is_empty() {
        collect_running_vpn_services()
    } else {
        Vec::new()
    };

    let (status, _) = build_vpn_status(
        detected_dpi_tools,
        detected_dpi_exes,
        &running_daemons,
        &running_clients,
        &adapter_matches,
        system_proxy,
        &running_vpn_services,
    );
    status
}

/// Stops active conflicting VPN services, VPN client/daemon processes, and resets WinHTTP proxy.
/// Only targets services/processes associated with an active TUN adapter or active system proxy.
#[cfg(windows)]
pub fn stop_conflicting_vpn_tools(user_proxy_active: bool) -> Result<Vec<String>, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let sys = refresh_system_processes_for_vpn();
    let (detected_dpi_tools, detected_dpi_exes, running_daemons, running_clients) =
        collect_running_processes_for_vpn(&sys);
    let adapter_matches = collect_active_vpn_adapters();
    let winhttp_proxy = read_winhttp_system_proxy();
    let effective_proxy = if user_proxy_active {
        Some("WinINET".to_string())
    } else {
        winhttp_proxy.clone()
    };
    let running_vpn_services = if !adapter_matches.is_empty() {
        collect_running_vpn_services()
    } else {
        Vec::new()
    };

    let (_, stop_plan) = build_vpn_status(
        detected_dpi_tools,
        detected_dpi_exes,
        &running_daemons,
        &running_clients,
        &adapter_matches,
        effective_proxy,
        &running_vpn_services,
    );

    let mut stopped: Vec<String> = Vec::new();
    let mut push_stopped = |label: String| {
        if !stopped.iter().any(|s| s.eq_ignore_ascii_case(&label)) {
            stopped.push(label);
        }
    };

    // 1. Stop matching VPN Windows services first so they don't auto-respawn daemons/TUN adapters.
    for (svc, label) in &stop_plan.services {
        let out = Command::new("sc")
            .args(["stop", svc])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if out.map(|o| o.status.success()).unwrap_or(false) {
            push_stopped(label.clone());
        }
    }

    // 2. Kill matching GUI client processes first (with /T tree kill so child cores exit too).
    for (exe, label) in &stop_plan.client_exes {
        let ok = Command::new("taskkill")
            .args(["/F", "/T", "/IM", exe])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
            || Command::new("taskkill")
                .args(["/F", "/IM", exe])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        if ok {
            push_stopped(label.clone());
        }
    }

    // 3. Kill remaining matching VPN daemon processes (e.g. standalone xray.exe / sing-box.exe).
    for (exe, label) in &stop_plan.daemon_exes {
        let ok = Command::new("taskkill")
            .args(["/F", "/IM", exe])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if ok {
            push_stopped(label.clone());
        }
    }

    // 4. Reset system-wide WinHTTP proxy if configured.
    if winhttp_proxy.is_some() {
        let out = Command::new("netsh")
            .args(["winhttp", "reset", "proxy"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if out.map(|o| o.status.success()).unwrap_or(false) {
            push_stopped(loc("Системный прокси WinHTTP", "WinHTTP system proxy").to_string());
        }
    }

    Ok(stopped)
}

#[cfg(not(windows))]
pub fn stop_conflicting_vpn_tools(_user_proxy_active: bool) -> Result<Vec<String>, String> {
    Ok(Vec::new())
}

fn is_warp_label(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.contains("cloudflare warp")
        || lower.contains("cloudflarewarp")
        || lower.contains("warp-svc.exe")
        || lower.contains("cloudflare warp.exe")
}

pub fn strip_managed_warp_from_vpn_status(vpn: &mut VpnStatus) {
    let had_non_warp_vpn_service =
        vpn.can_stop_conflict && (!vpn.detected_adapters.is_empty() || !vpn.detected_vpns.is_empty());
    let prev_adapters_len = vpn.detected_adapters.len();
    let prev_exes_len = vpn.detected_vpn_exes.len();
    let had_details = !vpn.conflict_details.is_empty();

    vpn.detected_vpns.retain(|v| !is_warp_label(v));
    vpn.detected_adapters.retain(|a| !is_warp_label(a));
    vpn.detected_vpn_exes.retain(|e| !is_warp_label(e));
    vpn.conflict_details.retain(|d| !is_warp_label(d));

    if had_details && vpn.detected_adapters.len() < prev_adapters_len && !vpn.detected_adapters.is_empty() {
        let adapter_preview = vpn
            .detected_adapters
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        vpn.conflict_details.push(format!(
            "{} {adapter_preview}",
            loc("адаптер", "adapter")
        ));
    }
    if had_details && vpn.detected_vpn_exes.len() < prev_exes_len && !vpn.detected_vpn_exes.is_empty() {
        let exes_preview = vpn
            .detected_vpn_exes
            .iter()
            .take(3)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        let proc_word = if vpn.detected_vpn_exes.len() == 1 {
            loc("процесс", "process")
        } else {
            loc("процессы", "processes")
        };
        vpn.conflict_details
            .push(format!("{proc_word} {exes_preview}"));
    }

    vpn.has_dpi_conflict = !vpn.detected_dpi_tools.is_empty();
    vpn.active = !vpn.detected_vpns.is_empty()
        || !vpn.detected_adapters.is_empty()
        || vpn.has_dpi_conflict
        || vpn.system_proxy.is_some();
    vpn.can_stop_conflict = vpn.has_dpi_conflict
        || !vpn.detected_dpi_exes.is_empty()
        || !vpn.detected_vpn_exes.is_empty()
        || vpn.system_proxy.is_some()
        || (had_non_warp_vpn_service && !vpn.detected_adapters.is_empty());
}

pub fn run_diagnostics(
    engine_running: bool,
    openway_doh_enabled: bool,
    service_status: &ServiceStatusInfo,
    ignore_managed_warp: bool,
) -> DiagnosticsReport {
    let en = is_english();
    let elevated = service_status.connected || service_status.fallback_elevated || is_process_elevated();
    let mut driver = check_driver_status();
    driver.elevated = elevated;
    let windivert_service_active = is_windivert_service_running();

    let sys = refresh_system_processes_for_vpn();
    let mut conflicts = detect_conflicting_processes_with_system(&sys);
    let mut vpn = detect_active_vpn_with_system(&sys);
    if ignore_managed_warp {
        strip_managed_warp_from_vpn_status(&mut vpn);
        conflicts.retain(|c| !is_warp_label(c));
    }
    for active_vpn in &vpn.detected_vpns {
        if !conflicts.iter().any(|c| c == active_vpn) {
            conflicts.push(active_vpn.clone());
        }
    }
    let hosts = inspect_hosts_file();
    let (dns_servers, doh_configured) = inspect_windows_dns();

    let mut checks = Vec::new();

    let (svc_check_status, svc_detail) = if service_status.connected {
        (
            "ok",
            if en {
                "Background service is running and connected – bypass is ready."
            } else {
                "Фоновая служба запущена и подключена – обход готов к работе."
            },
        )
    } else if service_status.fallback_elevated {
        (
            "ok",
            if en {
                "Running in direct Administrator mode (background service not installed)."
            } else {
                "Работает в прямом режиме Администратора (фоновая служба не установлена)."
            },
        )
    } else if service_status.installed {
        (
            "warn",
            if en {
                "Service is installed but stopped. Click \"Start Service\" on the Home screen."
            } else {
                "Служба установлена, но остановлена. Нажмите «Запустить службу» на главном экране."
            },
        )
    } else {
        (
            "error",
            if en {
                "Background service is not installed. One-time installation with Administrator rights is required."
            } else {
                "Фоновая служба не установлена. Требуется одноразовая установка с правами Администратора."
            },
        )
    };

    checks.push(DiagnosticCheck {
        id: "service".into(),
        status: svc_check_status.into(),
        title: if en {
            "Foidy OpenWay Service"
        } else {
            "Служба Foidy OpenWay"
        }
        .into(),
        detail: svc_detail.into(),
    });

    checks.push(DiagnosticCheck {
        id: "driver".into(),
        status: if driver.installed { "ok" } else { "warn" }.into(),
        title: if en {
            "Network Driver"
        } else {
            "Сетевой драйвер"
        }
        .into(),
        detail: if driver.installed {
            if en {
                "Installed and ready to use."
            } else {
                "Установлен и готов к работе."
            }
        } else if en {
            "Installed automatically on application launch."
        } else {
            "Устанавливается автоматически при запуске приложения."
        }
        .into(),
    });

    #[cfg(windows)]
    {
        let bfe_running = is_named_windows_service_running("BFE");
        checks.push(DiagnosticCheck {
            id: "bfe".into(),
            status: if bfe_running { "ok" } else { "error" }.into(),
            title: if en {
                "Base Filtering Engine (BFE)"
            } else {
                "Служба фильтрации Windows (BFE)"
            }
            .into(),
            detail: if bfe_running {
                if en {
                    "Base Filtering Engine is running – required for network filtering."
                } else {
                    "Служба BFE активна – необходима для работы сетевого драйвера."
                }
            } else if en {
                "Base Filtering Engine (BFE) is stopped! WinDivert bypass cannot work until BFE is enabled in Windows Services."
            } else {
                "Служба Base Filtering Engine (BFE) остановлена! Обход не сможет работать, пока BFE не запущена в службах Windows."
            }
            .into(),
        });
    }

    let mut conflict_items = conflicts.clone();
    for dpi in &vpn.detected_dpi_tools {
        if !conflict_items.iter().any(|c| c == dpi) {
            conflict_items.push(dpi.clone());
        }
    }
    #[cfg(windows)]
    {
        for &(svc, label) in WFP_CONFLICT_SERVICES {
            if is_named_windows_service_running(svc)
                && !conflict_items.iter().any(|c| c == label)
            {
                conflict_items.push(label.to_string());
            }
        }
    }
    if let Some(ref proxy) = vpn.system_proxy {
        let label = if en {
            format!("System Proxy ({proxy})")
        } else {
            format!("Системный прокси ({proxy})")
        };
        conflict_items.push(label);
    }

    checks.push(DiagnosticCheck {
        id: "conflicts".into(),
        status: if conflict_items.is_empty() { "ok" } else { "warn" }.into(),
        title: if en {
            "Conflicting Apps"
        } else {
            "Конфликтующие программы"
        }
        .into(),
        detail: if conflict_items.is_empty() {
            if en {
                "No conflicts with other VPNs, proxies, or DPI tools detected."
            } else {
                "Конфликтов с другими VPN, прокси и DPI-утилитами не обнаружено."
            }
            .into()
        } else if en {
            format!(
                "Detected: {}. Running these alongside OpenWay may interfere with connections.",
                conflict_items.join(", ")
            )
        } else {
            format!(
                "Обнаружено: {}. Одновременная работа может мешать OpenWay.",
                conflict_items.join(", ")
            )
        },
    });

    let windivert_health = if engine_running {
        WinDivertHealth::Healthy
    } else {
        inspect_windivert_health_with_service(driver.installed, service_status.connected || service_status.running)
    };
    let stray_service = windivert_service_active && !engine_running && !conflicts.is_empty();
    let windivert_issue = stray_service || windivert_health != WinDivertHealth::Healthy;
    checks.push(DiagnosticCheck {
        id: "windivert_svc".into(),
        status: if windivert_issue { "warn" } else { "ok" }.into(),
        title: if en {
            "Driver Service"
        } else {
            "Служба драйвера"
        }
        .into(),
        detail: if engine_running {
            if en {
                "Active and in use by OpenWay."
            } else {
                "Активна и используется OpenWay."
            }
            .into()
        } else if windivert_health == WinDivertHealth::PendingDeleteBlocked {
            if en {
                "Driver service is stuck pending deletion (error 1072). Click \"Reset Driver\" or restart Windows."
            } else {
                "Служба драйвера зависла в состоянии удаления (ошибка 1072). Нажмите «Сброс драйвера» или перезагрузите ПК."
            }
            .into()
        } else if windivert_health == WinDivertHealth::Disabled {
            if en {
                "Driver service is disabled in Windows (error 1058). Click \"Reset Driver\" to restore it."
            } else {
                "Служба драйвера отключена в Windows (ошибка 1058). Нажмите «Сброс драйвера» для восстановления."
            }
            .into()
        } else if stray_service {
            if en {
                format!(
                    "In use by another app ({}) – conflict possible.",
                    conflicts.join(", ")
                )
            } else {
                format!(
                    "Занята сторонней программой ({}) – возможен конфликт.",
                    conflicts.join(", ")
                )
            }
        } else if windivert_service_active {
            if en {
                "Loaded in memory (bypass is off, internet works directly)."
            } else {
                "Загружена в памяти (обход выключен, интернет работает напрямую)."
            }
            .into()
        } else {
            if en {
                "Stopped – network operates normally."
            } else {
                "Остановлена – сеть работает в обычном режиме."
            }
            .into()
        },
    });

    let dns_summary = if dns_servers.is_empty() {
        if en {
            "Using ISP DNS".to_string()
        } else {
            "Используется DNS провайдера".to_string()
        }
    } else if en {
        format!("Active DNS: {}", dns_servers.join(", "))
    } else {
        format!("Активные DNS: {}", dns_servers.join(", "))
    };
    let uses_public_dns = dns_servers.iter().any(|d| {
        d.starts_with("1.1.1.")
            || d.starts_with("8.8.")
            || d.starts_with("9.9.9.")
            || d.starts_with("94.140.")
            || d.starts_with("2606:4700:4700::")
            || d.starts_with("2001:4860:4860::")
            || d.starts_with("2620:fe::")
            || d.starts_with("2a10:50c0::")
    });
    let openway_doh_active = openway_doh_enabled && engine_running;
    checks.push(DiagnosticCheck {
        id: "dns".into(),
        status: if doh_configured || uses_public_dns || openway_doh_enabled {
            "ok"
        } else {
            "warn"
        }
        .into(),
        title: if en {
            "DNS Settings"
        } else {
            "Настройки DNS"
        }
        .into(),
        detail: if doh_configured {
            if en {
                format!("{dns_summary}. Encrypted DNS is enabled.")
            } else {
                format!("{dns_summary}. Защищённый DNS включён.")
            }
        } else if uses_public_dns {
            if openway_doh_active {
                if en {
                    format!("{dns_summary}. Built-in OpenWay DNS Protection is active.")
                } else {
                    format!("{dns_summary}. Встроенная защита DNS OpenWay активна.")
                }
            } else if openway_doh_enabled {
                if en {
                    format!("{dns_summary}. OpenWay DNS Protection is enabled in settings and will activate when bypass starts.")
                } else {
                    format!("{dns_summary}. Защита DNS OpenWay включена в настройках – активируется после запуска обхода.")
                }
            } else if en {
                format!("{dns_summary}. For better reliability, enable DNS Protection in OpenWay or encrypted DNS in Windows.")
            } else {
                format!("{dns_summary}. Для лучшей стабильности можно включить защищённый DNS в OpenWay или Windows.")
            }
        } else if openway_doh_active {
            if en {
                format!("{dns_summary}. Built-in OpenWay DNS Protection is active – encrypted DNS is used for non-excluded international domains.")
            } else {
                format!("{dns_summary}. Встроенная защита DNS OpenWay активна – для неисключённых зарубежных доменов используется защищённый DNS.")
            }
        } else if openway_doh_enabled {
            if en {
                format!("{dns_summary}. OpenWay DNS Protection is enabled in settings – activates when bypass starts.")
            } else {
                format!("{dns_summary}. Защита DNS OpenWay включена в настройках – активируется после запуска обхода.")
            }
        } else if en {
            format!("{dns_summary}. Enable \"DNS Protection\" in OpenWay settings or set 1.1.1.1 / 8.8.8.8 in Windows.")
        } else {
            format!("{dns_summary}. Включите «Защита DNS» в настройках OpenWay или укажите 1.1.1.1 / 8.8.8.8 в Windows.")
        },
    });

    if !hosts.is_default {
        let detail = if !hosts.conflicting_domains.is_empty() {
            let preview: Vec<&str> = hosts
                .conflicting_domains
                .iter()
                .take(4)
                .map(String::as_str)
                .collect();
            let extra = hosts.conflicting_domains.len().saturating_sub(preview.len());
            let list_text = if extra > 0 {
                if en {
                    format!("{} and {} more", preview.join(", "), extra)
                } else {
                    format!("{} и ещё {}", preview.join(", "), extra)
                }
            } else {
                preview.join(", ")
            };
            if en {
                format!(
                    "Found hosts overrides for: {list_text} (total custom entries: {}). Stale proxy entries can break video and site loading.",
                    hosts.custom_entries_count
                )
            } else {
                format!(
                    "В файле hosts найдены переопределения для: {list_text} (всего нестандартных записей: {}). Старые прокси-записи могут ломать загрузку видео и сайтов в обход OpenWay.",
                    hosts.custom_entries_count
                )
            }
        } else if hosts.custom_entries_count == 0 {
            if en {
                "Failed to read the system hosts file (it may be locked by antivirus or permissions). Check access permissions.".to_string()
            } else {
                "Не удалось прочитать системный файл hosts (возможно, доступ ограничен антивирусом или правами доступа). Проверьте права доступа.".to_string()
            }
        } else if en {
            format!(
                "System hosts file differs from Windows default (custom entries: {}). Resetting it to default is recommended to prevent routing conflicts.",
                hosts.custom_entries_count
            )
        } else {
            format!(
                "Системный файл hosts отличается от стандартного (нестандартных записей: {}). Для избежания сетевых конфликтов рекомендуется сбросить его на стандартный.",
                hosts.custom_entries_count
            )
        };
        checks.push(DiagnosticCheck {
            id: "hosts".into(),
            status: "warn".into(),
            title: if en { "hosts File" } else { "Файл hosts" }.into(),
            detail,
        });
    } else {
        let detail = if hosts.managed_entries_count > 0 {
            if en {
                format!(
                    "Managed by OpenWay (active entries: {}) – no unmanaged conflicts detected.",
                    hosts.managed_entries_count
                )
            } else {
                format!(
                    "Управляется OpenWay (активных записей: {}) – сторонних конфликтов не обнаружено.",
                    hosts.managed_entries_count
                )
            }
        } else if en {
            "Default hosts file – no conflicting overrides detected.".to_string()
        } else {
            "Стандартный файл hosts – конфликтующих переопределений не обнаружено.".to_string()
        };
        checks.push(DiagnosticCheck {
            id: "hosts".into(),
            status: "ok".into(),
            title: if en { "hosts File" } else { "Файл hosts" }.into(),
            detail,
        });
    }

    DiagnosticsReport {
        elevated,
        service_installed: service_status.installed,
        service_running: service_status.running,
        service_connected: service_status.connected,
        driver,
        windivert_service_active,
        conflicts,
        vpn,
        dns_servers,
        doh_configured,
        hosts,
        checks,
    }
}

fn detect_conflicting_processes_with_system(sys: &System) -> Vec<String> {
    let mut found = Vec::new();

    for proc in sys.processes().values() {
        let name = proc.name().to_string_lossy().to_ascii_lowercase();
        for (exe, label) in DPI_TOOL_PROCESSES.iter().chain(ALWAYS_CONFLICT_PROCESSES.iter()) {
            if name == *exe && !found.iter().any(|f: &String| f == label) {
                found.push((*label).to_string());
            }
        }
    }
    found
}

const WATCHED_HOSTS_SUFFIXES: &[&str] = &[
    "twitch.tv",
    "ttvnw.net",
    "live-video.net",
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "discord.com",
    "discordapp.com",
    "telegram.org",
    "spotify.com",
    "scdn.co",
    "roblox.com",
    "rbxcdn.com",
    "cloudflare.com",
    "chatgpt.com",
    "openai.com",
    "claude.ai",
    "anthropic.com",
    "gemini.google.com",
    "instagram.com",
    "x.com",
];

const WINDOWS_HOSTS_PATH: &str = r"C:\Windows\System32\drivers\etc\hosts";
const DEFAULT_WINDOWS_HOSTS_CONTENT: &str = "# Windows default hosts\r\n127.0.0.1 localhost\r\n::1 localhost\r\n";

fn parse_hosts_status(content: &str) -> HostsStatus {
    let mut custom_entries_count = 0usize;
    let mut managed_entries_count = 0usize;
    let mut conflicting_domains = Vec::new();
    let mut in_openway_block = false;

    for raw_line in content.lines() {
        let trimmed_raw = raw_line.trim_start_matches('\u{feff}').trim();
        if trimmed_raw == crate::hosts::OPENWAY_HOSTS_START {
            in_openway_block = true;
            continue;
        }
        if trimmed_raw == crate::hosts::OPENWAY_HOSTS_END {
            in_openway_block = false;
            continue;
        }

        let line = trimmed_raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(ip) = parts.next() else {
            continue;
        };
        let hosts: Vec<String> = parts
            .map(|h| h.trim().to_ascii_lowercase())
            .filter(|h| !h.is_empty())
            .collect();
        if hosts.is_empty() {
            continue;
        }

        let is_std_localhost = (ip == "127.0.0.1" || ip == "::1")
            && hosts.iter().all(|h| h == "localhost");
        if is_std_localhost {
            continue;
        }

        if in_openway_block {
            managed_entries_count += hosts.len();
            continue;
        }

        custom_entries_count += hosts.len();

        for dom in hosts {
            let matches_watched = WATCHED_HOSTS_SUFFIXES
                .iter()
                .any(|sfx| dom == *sfx || dom.ends_with(&format!(".{sfx}")));
            if matches_watched && !conflicting_domains.iter().any(|x| x == &dom) {
                conflicting_domains.push(dom);
            }
        }
    }

    HostsStatus {
        is_default: custom_entries_count == 0,
        custom_entries_count,
        managed_entries_count,
        conflicting_domains,
        path: WINDOWS_HOSTS_PATH.to_string(),
    }
}

fn decode_hosts_bytes(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let words: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&words);
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(slice).into_owned()
}

pub fn inspect_hosts_file() -> HostsStatus {
    match std::fs::read(WINDOWS_HOSTS_PATH) {
        Ok(bytes) => parse_hosts_status(&decode_hosts_bytes(&bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => HostsStatus {
            is_default: true,
            custom_entries_count: 0,
            managed_entries_count: 0,
            conflicting_domains: Vec::new(),
            path: WINDOWS_HOSTS_PATH.to_string(),
        },
        Err(_) => HostsStatus {
            is_default: false,
            custom_entries_count: 0,
            managed_entries_count: 0,
            conflicting_domains: Vec::new(),
            path: WINDOWS_HOSTS_PATH.to_string(),
        },
    }
}

#[cfg(windows)]
pub fn save_hosts_backup_to_desktop() -> Result<String, String> {
    use std::path::PathBuf;

    let hosts_path = PathBuf::from(WINDOWS_HOSTS_PATH);
    let existing = std::fs::read(&hosts_path).map_err(|e| {
        if is_english() {
            format!("Failed to read system hosts file: {e}")
        } else {
            format!("Не удалось прочитать системный файл hosts: {e}")
        }
    })?;

    let desktop_dir = dirs::desktop_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join("Desktop")))
        .ok_or_else(|| {
            loc(
                "Не удалось определить папку Рабочего стола для резервной копии hosts",
                "Failed to locate Desktop folder for hosts backup",
            )
            .to_string()
        })?;
    std::fs::create_dir_all(&desktop_dir).map_err(|e| {
        if is_english() {
            format!("Failed to prepare Desktop folder: {e}")
        } else {
            format!("Не удалось подготовить папку Рабочего стола: {e}")
        }
    })?;

    let stamp = chrono::Local::now().format("%Y-%m-%d_%H-%M-%S");
    let backup_path = desktop_dir.join(format!("hosts_backup_{stamp}.txt"));
    std::fs::write(&backup_path, &existing).map_err(|e| {
        if is_english() {
            format!("Failed to save hosts backup to Desktop: {e}")
        } else {
            format!("Не удалось сохранить резервную копию hosts на Рабочий стол: {e}")
        }
    })?;

    Ok(backup_path.to_string_lossy().to_string())
}

#[cfg(not(windows))]
pub fn save_hosts_backup_to_desktop() -> Result<String, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn write_default_hosts_only() -> Result<HostsStatus, String> {
    use std::path::PathBuf;

    let hosts_path = PathBuf::from(WINDOWS_HOSTS_PATH);
    if let Ok(meta) = std::fs::metadata(&hosts_path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&hosts_path, perms);
        }
    }

    std::fs::write(&hosts_path, DEFAULT_WINDOWS_HOSTS_CONTENT.as_bytes()).map_err(|e| {
        if is_english() {
            format!("Failed to update system hosts file (check OpenWay service): {e}")
        } else {
            format!(
                "Не удалось обновить системный файл hosts (проверьте службу OpenWay): {e}"
            )
        }
    })?;

    let _ = flush_windows_dns_quiet();

    crate::benchmark::clear_youtube_ggc_cache();
    Ok(inspect_hosts_file())
}

#[cfg(not(windows))]
pub fn write_default_hosts_only() -> Result<HostsStatus, String> {
    Err("Windows only".to_string())
}

#[cfg(windows)]
pub fn reset_hosts_to_default() -> Result<HostsResetResult, String> {
    let backup_path = save_hosts_backup_to_desktop()?;
    let status = write_default_hosts_only()?;
    Ok(HostsResetResult {
        backup_path,
        status,
    })
}

#[cfg(not(windows))]
pub fn reset_hosts_to_default() -> Result<HostsResetResult, String> {
    Err(loc(
        "Сброс файла hosts поддерживается только в Windows.",
        "Resetting the hosts file is only supported on Windows.",
    )
    .to_string())
}

pub fn is_windivert_service_running() -> bool {
    is_named_windows_service_running("WinDivert")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinDivertHealth {
    Healthy,
    PendingDeleteBlocked,
    Disabled,
}

pub fn classify_windivert_health(
    service_running: bool,
    pending_delete_flag: bool,
    start_disabled: bool,
    live_open_err: Option<u32>,
) -> WinDivertHealth {
    if live_open_err == Some(0) {
        return WinDivertHealth::Healthy;
    }
    if pending_delete_flag {
        if matches!(live_open_err, Some(1072) | Some(2)) || (!service_running && live_open_err.is_some()) {
            return WinDivertHealth::PendingDeleteBlocked;
        }
        if !service_running && live_open_err.is_none() {
            return WinDivertHealth::PendingDeleteBlocked;
        }
    }
    if start_disabled
        && (live_open_err == Some(1058) || (!service_running && live_open_err != Some(0)))
    {
        return WinDivertHealth::Disabled;
    }
    WinDivertHealth::Healthy
}

#[cfg(windows)]
fn read_windivert_registry_flags() -> (bool, bool) {
    use windows::core::w;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_DWORD, REG_VALUE_TYPE,
    };

    let mut hkey = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Services\WinDivert"),
            0,
            KEY_READ,
            &mut hkey,
        )
    }
    .is_err()
    {
        return (false, false);
    }

    let read_dword = |name: windows::core::PCWSTR| -> Option<u32> {
        let mut val: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut vtype = REG_VALUE_TYPE::default();
        let ok = unsafe {
            RegQueryValueExW(
                hkey,
                name,
                None,
                Some(&mut vtype),
                Some(&mut val as *mut u32 as *mut u8),
                Some(&mut size),
            )
            .is_ok()
        };
        if ok && vtype == REG_DWORD {
            Some(val)
        } else {
            None
        }
    };

    let pending_delete = read_dword(w!("DeleteFlag")).is_some_and(|v| v != 0);
    let start_disabled = read_dword(w!("Start")).is_some_and(|v| v == 4);

    unsafe {
        let _ = RegCloseKey(hkey);
    }

    (pending_delete, start_disabled)
}

#[cfg(windows)]
fn parse_os_error_code(err: &str) -> Option<u32> {
    let idx = err.find("os error ")?;
    let rest = &err[idx + 9..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

#[cfg(windows)]
fn probe_windivert_minimal_open_error() -> Option<u32> {
    use crate::driver::get_driver_dll_path;
    use crate::engine::windivert_ffi::{
        WinDivertApi, WINDIVERT_FLAG_SNIFF, WINDIVERT_LAYER_NETWORK,
    };

    let dll_path = get_driver_dll_path();
    let api = WinDivertApi::load(&dll_path).ok()?;
    match api.open_handle("false", WINDIVERT_LAYER_NETWORK, 0, WINDIVERT_FLAG_SNIFF) {
        Ok(h) => {
            api.close_handle(h);
            Some(0)
        }
        Err(err) => Some(parse_os_error_code(&err).unwrap_or(1)),
    }
}

#[cfg(windows)]
fn inspect_windivert_health_with_service(
    driver_installed: bool,
    service_active: bool,
) -> WinDivertHealth {
    let (pending_delete, start_disabled) = read_windivert_registry_flags();
    if !pending_delete && !start_disabled {
        return WinDivertHealth::Healthy;
    }
    let running = is_windivert_service_running();
    if is_process_elevated() {
        let live_err = if driver_installed {
            probe_windivert_minimal_open_error()
        } else {
            None
        };
        classify_windivert_health(running, pending_delete, start_disabled, live_err)
    } else if service_active {
        // In unelevated Service mode, we cannot probe WinDivert directly from the GUI process.
        // Do not emit a false PendingDeleteBlocked warning from a stale DeleteFlag=1 while the
        // elevated service is healthy; still report an explicitly Disabled (Start=4) driver.
        if start_disabled && !running {
            WinDivertHealth::Disabled
        } else {
            WinDivertHealth::Healthy
        }
    } else {
        classify_windivert_health(running, pending_delete, start_disabled, None)
    }
}

#[cfg(not(windows))]
fn inspect_windivert_health_with_service(
    _driver_installed: bool,
    _service_active: bool,
) -> WinDivertHealth {
    WinDivertHealth::Healthy
}

pub fn redact_sensitive_text(input: &str) -> String {
    let redacted_paths = redact_windows_user_paths(input);
    redact_explicit_client_ips(&redacted_paths)
}

fn redact_windows_user_paths(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let is_drive_users = i + 8 <= bytes.len()
            && bytes[i].is_ascii_alphabetic()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
            && bytes[i + 3..i + 8].eq_ignore_ascii_case(b"users")
            && (i + 8 < bytes.len() && (bytes[i + 8] == b'\\' || bytes[i + 8] == b'/'))
            && (i == 0
                || !bytes[i - 1].is_ascii_alphanumeric());

        if is_drive_users {
            let sep = bytes[i + 2] as char;
            let name_start = i + 9;
            let mut name_end = name_start;
            while name_end < bytes.len() {
                let b = bytes[name_end];
                if matches!(b, b'\\' | b'/' | b'\r' | b'\n' | b'"' | b'\'' | b')' | b']' | b'>' | b'|') {
                    break;
                }
                name_end += 1;
            }
            if name_end > name_start {
                let user_seg = &input[name_start..name_end];
                let is_public_or_default = user_seg.eq_ignore_ascii_case("Public")
                    || user_seg.eq_ignore_ascii_case("Default")
                    || user_seg.eq_ignore_ascii_case("All Users");
                if !is_public_or_default {
                    out.push_str("%USERPROFILE%");
                    if name_end < bytes.len() && (bytes[name_end] == b'\\' || bytes[name_end] == b'/') {
                        out.push(sep);
                        i = name_end + 1;
                    } else {
                        i = name_end;
                    }
                    continue;
                }
            }
        }

        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_private_or_special_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || (ip.octets()[0] == 100 && (ip.octets()[1] & 0xC0) == 64)
}

fn redact_explicit_client_ips(input: &str) -> String {
    const PREFIXES: &[&str] = &["client_ip=", "public_ip=", "my_ip=", "ip="];
    let mut out = String::with_capacity(input.len());

    for (line_idx, line) in input.split('\n').enumerate() {
        if line_idx > 0 {
            out.push('\n');
        }
        let lower = line.to_ascii_lowercase();
        let mut cursor = 0usize;
        while cursor < line.len() {
            let mut matched_prefix: Option<(usize, usize)> = None;
            for &pref in PREFIXES {
                if let Some(pos) = lower[cursor..].find(pref) {
                    let abs = cursor + pos;
                    let boundary_ok = abs == 0
                        || !line.as_bytes()[abs - 1].is_ascii_alphanumeric()
                            && line.as_bytes()[abs - 1] != b'_';
                    if boundary_ok {
                        match matched_prefix {
                            None => matched_prefix = Some((abs, pref.len())),
                            Some((best_pos, _)) if abs < best_pos => {
                                matched_prefix = Some((abs, pref.len()))
                            }
                            _ => {}
                        }
                    }
                }
            }

            let Some((pref_pos, pref_len)) = matched_prefix else {
                out.push_str(&line[cursor..]);
                break;
            };
            let val_start = pref_pos + pref_len;
            out.push_str(&line[cursor..val_start]);
            let val_end = line[val_start..]
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .map(|rel| val_start + rel)
                .unwrap_or(line.len());
            let token = &line[val_start..val_end];
            if let Ok(ip) = token.parse::<Ipv4Addr>() {
                if !is_private_or_special_v4(ip) {
                    out.push_str("<redacted-ip>");
                } else {
                    out.push_str(token);
                }
            } else {
                out.push_str(token);
            }
            cursor = val_end;
        }
    }

    out
}

#[cfg(windows)]
fn is_windows_doh_configured_registry() -> bool {
    use windows::core::{w, PCWSTR};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_DWORD, REG_VALUE_TYPE,
    };

    let mut params_key = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters"),
            0,
            KEY_READ,
            &mut params_key,
        )
    }
    .is_ok()
    {
        let mut val: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut vtype = REG_VALUE_TYPE::default();
        let ok = unsafe {
            RegQueryValueExW(
                params_key,
                w!("EnableAutoDoh"),
                None,
                Some(&mut vtype),
                Some(&mut val as *mut u32 as *mut u8),
                Some(&mut size),
            )
            .is_ok()
        };
        unsafe {
            let _ = RegCloseKey(params_key);
        }
        if ok && vtype == REG_DWORD && val >= 2 {
            return true;
        }
    }

    let mut isp_key = HKEY::default();
    if unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!(r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters"),
            0,
            KEY_READ,
            &mut isp_key,
        )
    }
    .is_err()
    {
        return false;
    }

    let mut found_doh = false;
    let mut idx = 0u32;
    let mut name_buf = [0u16; 256];
    loop {
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                isp_key,
                idx,
                windows::core::PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                windows::core::PWSTR::null(),
                None,
                None,
            )
        };
        if rc.is_err() {
            break;
        }
        idx += 1;

        let guid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        let sub_path: Vec<u16> = format!(r"{guid}\DohInterfaceSettings\Doh")
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut doh_key = HKEY::default();
        if unsafe {
            RegOpenKeyExW(
                isp_key,
                PCWSTR(sub_path.as_ptr()),
                0,
                KEY_READ,
                &mut doh_key,
            )
        }
        .is_ok()
        {
            let mut inner_buf = [0u16; 128];
            let mut inner_len = inner_buf.len() as u32;
            let has_entry = unsafe {
                RegEnumKeyExW(
                    doh_key,
                    0,
                    windows::core::PWSTR(inner_buf.as_mut_ptr()),
                    &mut inner_len,
                    None,
                    windows::core::PWSTR::null(),
                    None,
                    None,
                )
                .is_ok()
            };
            unsafe {
                let _ = RegCloseKey(doh_key);
            }
            if has_entry {
                found_doh = true;
                break;
            }
        }
    }

    unsafe {
        let _ = RegCloseKey(isp_key);
    }
    found_doh
}

#[cfg(windows)]
fn inspect_windows_dns() -> (Vec<String>, bool) {
    use std::net::Ipv6Addr;
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            )
        };
        if rc == 0 {
            break;
        }
        if rc == ERROR_BUFFER_OVERFLOW.0 {
            buf.resize(buf_len as usize, 0);
            continue;
        }
        return (Vec::new(), is_windows_doh_configured_registry());
    }

    let mut dns_servers: Vec<String> = Vec::new();
    let mut ptr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !ptr.is_null() {
        let adapter = unsafe { &*ptr };
        if adapter.OperStatus == IfOperStatusUp {
            let friendly = unsafe { adapter.FriendlyName.to_string().unwrap_or_default() };
            let desc = unsafe { adapter.Description.to_string().unwrap_or_default() };
            let name_lower = friendly.trim().to_ascii_lowercase();
            let desc_lower = desc.trim().to_ascii_lowercase();
            if is_excluded_adapter(&name_lower, &desc_lower) {
                ptr = adapter.Next;
                continue;
            }
            let mut dptr = adapter.FirstDnsServerAddress;
            while !dptr.is_null() {
                let da = unsafe { &*dptr };
                let sa = da.Address.lpSockaddr;
                if !sa.is_null() {
                    let family = unsafe { (*sa).sa_family };
                    let ip_opt = if family == AF_INET {
                        let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                        let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                        if !ip.is_loopback() && !ip.is_unspecified() {
                            Some(ip.to_string())
                        } else {
                            None
                        }
                    } else if family == AF_INET6 {
                        let sin6 = unsafe { &*(sa as *const SOCKADDR_IN6) };
                        let octets = unsafe { sin6.sin6_addr.u.Byte };
                        let ip = Ipv6Addr::from(octets);
                        let is_site_local_fec0 = (ip.segments()[0] & 0xFFC0) == 0xFEC0;
                        if !ip.is_loopback()
                            && !ip.is_unspecified()
                            && !is_site_local_fec0
                            && !ip.is_unicast_link_local()
                        {
                            Some(ip.to_string())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    if let Some(ip_str) = ip_opt {
                        if !dns_servers.contains(&ip_str) {
                            dns_servers.push(ip_str);
                            if dns_servers.len() >= 6 {
                                break;
                            }
                        }
                    }
                }
                dptr = da.Next;
            }
            if dns_servers.len() >= 6 {
                break;
            }
        }
        ptr = adapter.Next;
    }

    let doh_configured = is_windows_doh_configured_registry();
    (dns_servers, doh_configured)
}

#[cfg(not(windows))]
fn inspect_windows_dns() -> (Vec<String>, bool) {
    (Vec::new(), false)
}

#[cfg(windows)]
pub fn repair_stopped_windivert_service(force_stop: bool) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    let running = is_windivert_service_running();
    if running && !force_stop {
        return;
    }
    if running && force_stop {
        let _ = Command::new("sc")
            .args(["stop", "WinDivert"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        std::thread::sleep(Duration::from_millis(250));
    }

    if !is_windivert_service_running() {
        let _ = Command::new("sc")
            .args(["config", "WinDivert", "start=", "demand"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("sc")
            .args(["delete", "WinDivert"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        std::thread::sleep(Duration::from_millis(160));
    }
}

#[cfg(not(windows))]
pub fn repair_stopped_windivert_service(_force_stop: bool) {}

#[cfg(windows)]
pub fn ensure_windows_tcp_timestamps_enabled() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::sync::Once;

    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let out = Command::new("netsh")
            .args(["interface", "tcp", "show", "global"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let already_enabled = out
            .ok()
            .map(|o| {
                const RU_TS_CP866: &[u8] = &[0x8C, 0xA5, 0xE2, 0xAA];
                const RU_TS_LOW_CP866: &[u8] = &[0xAC, 0xA5, 0xE2, 0xAA];
                const RU_ENABLED_CP866: &[u8] = &[0xA2, 0xAA, 0xAB, 0xEE, 0xE7, 0xA5, 0xAD];
                o.stdout.split(|&b| b == b'\n').any(|raw_line| {
                    let text = String::from_utf8_lossy(raw_line).to_ascii_lowercase();
                    let is_ts_line = text.contains("timestamp")
                        || text.contains("метк")
                        || raw_line.windows(RU_TS_CP866.len()).any(|w| w == RU_TS_CP866 || w == RU_TS_LOW_CP866);
                    if !is_ts_line {
                        return false;
                    }
                    text.contains("enabled")
                        || text.contains("включен")
                        || raw_line.windows(RU_ENABLED_CP866.len()).any(|w| w == RU_ENABLED_CP866)
                })
            })
            .unwrap_or(false);
        if !already_enabled {
            let _ = Command::new("netsh")
                .args(["interface", "tcp", "set", "global", "timestamps=enabled"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    });
}

#[cfg(not(windows))]
pub fn ensure_windows_tcp_timestamps_enabled() {}

#[cfg(windows)]
pub fn emergency_reset_network_driver() -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::time::Duration;

    let was_running = is_windivert_service_running();
    if was_running {
        let _ = Command::new("sc")
            .args(["stop", "WinDivert"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        std::thread::sleep(Duration::from_millis(250));
    }

    let still_running = is_windivert_service_running();
    if !still_running {
        let _ = Command::new("sc")
            .args(["config", "WinDivert", "start=", "demand"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("sc")
            .args(["delete", "WinDivert"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        std::thread::sleep(Duration::from_millis(100));
    }

    let dns_ok = flush_windows_dns_quiet();

    let en = is_english();
    let driver_note = if !was_running {
        if en {
            "Driver service cleared"
        } else {
            "Служба драйвера очищена"
        }
    } else if !still_running {
        if en {
            "Network driver stopped and reset"
        } else {
            "Служба сетевого драйвера остановлена и сброшена"
        }
    } else if en {
        "Network driver is busy by another process (check conflicts)"
    } else {
        "Служба сетевого драйвера занята другим процессом (проверьте конфликты)"
    };
    let dns_note = if dns_ok {
        if en {
            "Windows DNS cache flushed"
        } else {
            "DNS-кэш Windows очищен"
        }
    } else if en {
        "failed to flush DNS cache"
    } else {
        "не удалось очистить DNS-кэш"
    };

    Ok(format!("{driver_note}, {dns_note}."))
}

#[cfg(not(windows))]
pub fn emergency_reset_network_driver() -> Result<String, String> {
    Ok("OK".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_default_windows_hosts() {
        let status = parse_hosts_status(DEFAULT_WINDOWS_HOSTS_CONTENT);
        assert!(status.is_default);
        assert_eq!(status.custom_entries_count, 0);
        assert!(status.conflicting_domains.is_empty());
    }

    #[test]
    fn detects_non_default_and_conflicting_hosts_entries() {
        let sample = "# comment\r\n127.0.0.1 localhost\r\n::1 localhost\r\n31.58.216.201 usher.ttvnw.net\r\n0.0.0.0 ads.example.com\r\n";
        let status = parse_hosts_status(sample);
        assert!(!status.is_default);
        assert_eq!(status.custom_entries_count, 2);
        assert_eq!(status.conflicting_domains, vec!["usher.ttvnw.net".to_string()]);
    }

    #[test]
    fn recognizes_openway_managed_hosts_block_without_warning() {
        let sample = "\
# Windows default hosts\r\n\
127.0.0.1 localhost\r\n\
::1 localhost\r\n\
\r\n\
# >>> FOIDY OPENWAY HOSTS START >>>\r\n\
# Service A\r\n\
1.2.3.4 app.example.com\r\n\
5.6.7.8 portal.example.org\r\n\
# <<< FOIDY OPENWAY HOSTS END <<<\r\n";
        let status = parse_hosts_status(sample);
        assert!(status.is_default);
        assert_eq!(status.custom_entries_count, 0);
        assert_eq!(status.managed_entries_count, 2);
        assert!(status.conflicting_domains.is_empty());
    }

    #[test]
    fn decodes_windows_1251_comments_in_hosts_without_failing() {
        let mut raw = b"# Windows default hosts\r\n127.0.0.1 localhost\r\n# ".to_vec();
        raw.extend_from_slice(&[0xCF, 0xF0, 0xEE, 0xEA, 0xF1, 0xE8]); // "Прокси" in CP1251
        raw.extend_from_slice(b"\r\n31.58.216.201 usher.ttvnw.net\r\n");
        let status = parse_hosts_status(&decode_hosts_bytes(&raw));
        assert!(!status.is_default);
        assert_eq!(status.custom_entries_count, 1);
        assert_eq!(status.conflicting_domains, vec!["usher.ttvnw.net".to_string()]);
    }

    #[test]
    fn classifies_wintun_and_rfc2544_tun_vpn_adapters_without_false_positives() {
        assert_eq!(
            classify_vpn_adapter("Meta", "Wintun Userspace Tunnel", true, &[Ipv4Addr::new(198, 18, 0, 1)]),
            Some("Wintun VPN")
        );
        assert_eq!(
            classify_vpn_adapter("Local Area Connection", "Custom Tunnel", true, &[Ipv4Addr::new(198, 18, 0, 1)]),
            Some("VPN TUN")
        );
        assert_eq!(
            classify_vpn_adapter("Ethernet", "Intel(R) Ethernet Connection (17) I219-V", false, &[Ipv4Addr::new(192, 168, 1, 10)]),
            None
        );
        assert_eq!(
            classify_vpn_adapter("Radmin VPN", "Famatech Radmin VPN Ethernet Adapter", true, &[Ipv4Addr::new(26, 1, 2, 3)]),
            None
        );
        assert_eq!(
            classify_vpn_adapter("Ethernet 2", "VirtualBox Host-Only Ethernet Adapter", true, &[Ipv4Addr::new(192, 168, 56, 1)]),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn parses_winhttp_proxy_binary_blob() {
        let mut blob = Vec::new();
        blob.extend_from_slice(&0x28u32.to_le_bytes()); // version
        blob.extend_from_slice(&1u32.to_le_bytes()); // counter
        blob.extend_from_slice(&0x03u32.to_le_bytes()); // direct + proxy flag (0x02)
        let proxy = b"127.0.0.1:7890";
        blob.extend_from_slice(&(proxy.len() as u32).to_le_bytes());
        blob.extend_from_slice(proxy);
        assert_eq!(
            parse_winhttp_proxy_blob(&blob),
            Some("WinHTTP: 127.0.0.1:7890".to_string())
        );

        blob[8..12].copy_from_slice(&0x01u32.to_le_bytes());
        assert_eq!(parse_winhttp_proxy_blob(&blob), None);
    }

    #[test]
    fn windivert_health_treats_live_marked_for_delete_as_healthy() {
        assert_eq!(
            classify_windivert_health(true, true, false, Some(0)),
            WinDivertHealth::Healthy
        );
        assert_eq!(
            classify_windivert_health(true, true, true, Some(0)),
            WinDivertHealth::Healthy
        );
        assert_eq!(
            classify_windivert_health(false, true, false, Some(1072)),
            WinDivertHealth::PendingDeleteBlocked
        );
        assert_eq!(
            classify_windivert_health(false, true, false, Some(2)),
            WinDivertHealth::PendingDeleteBlocked
        );
        assert_eq!(
            classify_windivert_health(false, false, true, Some(1058)),
            WinDivertHealth::Disabled
        );
        assert_eq!(
            classify_windivert_health(false, false, false, None),
            WinDivertHealth::Healthy
        );
    }

    #[test]
    fn redact_sensitive_text_masks_windows_user_paths_and_client_ip() {
        let raw = "Path: C:\\Users\\Пользователь\\AppData\\Roaming\\FoidyOpenWay\\config.json\n\
                   Alt: D:/Users/Ivan/Desktop/report.txt\n\
                   Public: C:\\Users\\Public\\Documents\\test.txt\n\
                   Trace: ip=91.108.4.55 local ip=192.168.1.10\n\
                   Activity: youtube.com -> 142.250.74.46:443";
        let scrubbed = redact_sensitive_text(raw);
        assert!(scrubbed.contains("%USERPROFILE%\\AppData\\Roaming\\FoidyOpenWay\\config.json"));
        assert!(scrubbed.contains("%USERPROFILE%/Desktop/report.txt"));
        assert!(scrubbed.contains("C:\\Users\\Public\\Documents\\test.txt"));
        assert!(scrubbed.contains("ip=<redacted-ip>"));
        assert!(scrubbed.contains("local ip=192.168.1.10"));
        assert!(scrubbed.contains("142.250.74.46:443"));
        assert!(!scrubbed.contains("Пользователь"));
        assert!(!scrubbed.contains("Ivan"));
    }

    #[test]
    fn idle_vpn_daemons_and_clients_do_not_trigger_false_active_vpn() {
        let daemons = vec![
            RunningDaemon {
                exe: "xray.exe".into(),
                resolved_label: "v2RayTun",
                always_on_service: false,
                adapter_labels: &["Xray TUN"],
            },
            RunningDaemon {
                exe: "warp-svc.exe".into(),
                resolved_label: "Cloudflare WARP",
                always_on_service: true,
                adapter_labels: &["Cloudflare WARP"],
            },
        ];
        let clients = vec![RunningClient {
            exe: "v2raytun.exe".into(),
            label: "v2RayTun",
            pat: "v2raytun",
        }];
        let (status, plan) = build_vpn_status(
            Vec::new(),
            Vec::new(),
            &daemons,
            &clients,
            &[],
            None,
            &[],
        );
        assert!(!status.active);
        assert!(status.detected_vpns.is_empty());
        assert!(status.detected_vpn_exes.is_empty());
        assert!(!status.can_stop_conflict);
        assert!(plan.client_exes.is_empty());
        assert!(plan.daemon_exes.is_empty());
    }

    #[test]
    fn active_proxy_identifies_xray_parent_app_and_excludes_idle_warp() {
        let daemons = vec![
            RunningDaemon {
                exe: "xray.exe".into(),
                resolved_label: "v2RayTun",
                always_on_service: false,
                adapter_labels: &["Xray TUN"],
            },
            RunningDaemon {
                exe: "warp-svc.exe".into(),
                resolved_label: "Cloudflare WARP",
                always_on_service: true,
                adapter_labels: &["Cloudflare WARP"],
            },
        ];
        let (status, plan) = build_vpn_status(
            Vec::new(),
            Vec::new(),
            &daemons,
            &[],
            &[],
            Some("127.0.0.1:10808".into()),
            &[],
        );
        assert!(status.active);
        assert!(status.can_stop_conflict);
        assert_eq!(status.detected_vpns.len(), 1);
        assert!(status.detected_vpns[0].starts_with("v2RayTun ("));
        assert_eq!(status.detected_vpn_exes, vec!["xray.exe".to_string()]);
        assert!(status.conflict_details.iter().any(|d| d.contains("127.0.0.1:10808")));
        assert!(status.conflict_details.iter().any(|d| d.contains("xray.exe")));
        assert_eq!(plan.daemon_exes.len(), 1);
        assert_eq!(plan.daemon_exes[0].0, "xray.exe");
    }

    #[test]
    fn active_wintun_adapter_links_xray_and_ignores_unrelated_always_on_service() {
        let daemons = vec![
            RunningDaemon {
                exe: "xray.exe".into(),
                resolved_label: "Xray / VLESS",
                always_on_service: false,
                adapter_labels: &["Xray TUN"],
            },
            RunningDaemon {
                exe: "warp-svc.exe".into(),
                resolved_label: "Cloudflare WARP",
                always_on_service: true,
                adapter_labels: &["Cloudflare WARP"],
            },
        ];
        let adapters = vec![("Meta".to_string(), "Wintun VPN")];
        let (status, plan) = build_vpn_status(
            Vec::new(),
            Vec::new(),
            &daemons,
            &[],
            &adapters,
            None,
            &[],
        );
        assert!(status.active);
        assert!(status.can_stop_conflict);
        assert_eq!(status.detected_vpns, vec!["Xray / VLESS (TUN)".to_string()]);
        assert_eq!(status.detected_vpn_exes, vec!["xray.exe".to_string()]);
        assert_eq!(plan.daemon_exes.len(), 1);
        assert_eq!(plan.daemon_exes[0].0, "xray.exe");
    }

    #[test]
    fn strict_client_patterns_avoid_unrelated_executables_and_identify_paths() {
        assert!(match_client_in_name("throneandliberty.exe").is_none());
        assert!(match_client_in_name("happywheels.exe").is_none());
        assert!(match_client_in_name("whatsapp.exe").is_none());
        assert_eq!(match_client_in_name("happ.exe").map(|p| p.label), Some("Happ"));
        assert_eq!(
            match_client_in_name("happ-desktop.exe").map(|p| p.label),
            Some("Happ")
        );
        assert_eq!(
            match_client_in_name("throne.exe").map(|p| p.label),
            Some("Throne")
        );
        assert_eq!(
            identify_client_from_path(std::path::Path::new(r"C:\Program Files\v2RayTun\xray.exe")),
            Some("v2RayTun")
        );
        assert_eq!(
            identify_client_from_path(std::path::Path::new(r"C:\Users\User\AppData\Local\Happ\bin\xray.exe")),
            Some("Happ")
        );
    }

    #[test]
    fn strip_managed_warp_clears_warp_only_and_keeps_other_vpns() {
        let mut vpn = VpnStatus {
            active: true,
            detected_vpns: vec!["Cloudflare WARP".into()],
            detected_adapters: vec!["CloudflareWARP (Cloudflare WARP)".into()],
            detected_vpn_exes: vec!["warp-svc.exe".into()],
            conflict_details: vec![
                "VPN: Cloudflare WARP".into(),
                "процесс warp-svc.exe".into(),
                "process warp-svc.exe".into(),
            ],
            can_stop_conflict: true,
            ..Default::default()
        };
        strip_managed_warp_from_vpn_status(&mut vpn);
        assert!(!vpn.active);
        assert!(vpn.detected_vpns.is_empty());
        assert!(vpn.detected_adapters.is_empty());
        assert!(vpn.detected_vpn_exes.is_empty());
        assert!(vpn.conflict_details.is_empty());
        assert!(!vpn.can_stop_conflict);

        let mut mixed = VpnStatus {
            active: true,
            detected_vpns: vec!["Cloudflare WARP".into(), "Xray".into()],
            detected_adapters: vec!["CloudflareWARP".into(), "Wintun VPN".into()],
            detected_vpn_exes: vec!["warp-svc.exe".into(), "xray.exe".into()],
            conflict_details: vec![
                "адаптер CloudflareWARP, Wintun VPN".into(),
                "процессы warp-svc.exe, xray.exe".into(),
            ],
            can_stop_conflict: true,
            ..Default::default()
        };
        strip_managed_warp_from_vpn_status(&mut mixed);
        assert!(mixed.active);
        assert_eq!(mixed.detected_vpns, vec!["Xray".to_string()]);
        assert_eq!(mixed.detected_vpn_exes, vec!["xray.exe".to_string()]);
        assert!(mixed.conflict_details.iter().all(|d| !d.contains("warp-svc.exe") && !d.contains("CloudflareWARP")));
        assert!(mixed.conflict_details.iter().any(|d| d.contains("xray.exe")));
        assert!(mixed.conflict_details.iter().any(|d| d.contains("Wintun VPN")));

        // DPI Windows service without exe must remain stoppable after stripping WARP
        let mut dpi_svc_only = VpnStatus {
            active: true,
            detected_vpns: vec!["Cloudflare WARP".into()],
            detected_adapters: vec!["CloudflareWARP".into()],
            detected_dpi_tools: vec!["GoodbyeDPI Service".into()],
            has_dpi_conflict: true,
            can_stop_conflict: true,
            ..Default::default()
        };
        strip_managed_warp_from_vpn_status(&mut dpi_svc_only);
        assert!(dpi_svc_only.active);
        assert!(dpi_svc_only.has_dpi_conflict);
        assert!(dpi_svc_only.can_stop_conflict);
    }

    #[test]
    fn system_proxy_only_does_not_force_kill_unrelated_idle_vpn_clients() {
        let clients = vec![RunningClient {
            exe: "flclash.exe".into(),
            label: "FlClash",
            pat: "flclash",
        }];
        let (status, plan) = build_vpn_status(
            Vec::new(),
            Vec::new(),
            &[],
            &clients,
            &[],
            Some("127.0.0.1:8080".into()),
            &[],
        );
        assert!(status.active);
        assert!(status.can_stop_conflict);
        assert!(
            plan.client_exes.is_empty(),
            "proxy-only conflict must not add idle GUI VPN clients to taskkill plan"
        );
    }

    #[test]
    fn hosts_status_flags_external_sinkholes_and_new_watched_services() {
        let sample = "127.0.0.1 localhost\r\n\
                      0.0.0.0 youtube.com\r\n\
                      127.0.0.1 open.spotify.com\r\n\
                      5.6.7.8 rbxcdn.com\r\n";
        let status = parse_hosts_status(sample);
        assert!(!status.is_default);
        assert_eq!(status.custom_entries_count, 3);
        assert!(status.conflicting_domains.iter().any(|d| d == "youtube.com"));
        assert!(status
            .conflicting_domains
            .iter()
            .any(|d| d == "open.spotify.com"));
        assert!(status.conflicting_domains.iter().any(|d| d == "rbxcdn.com"));
    }
}
