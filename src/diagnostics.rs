use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use sysinfo::{Networks, System};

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

const CONFLICT_PROCESSES: &[(&str, &str)] = &[
    ("openvpn.exe", "OpenVPN"),
    ("wireguard.exe", "WireGuard VPN"),
    ("xray.exe", "Xray / VLESS VPN"),
    ("v2ray.exe", "V2Ray VPN"),
    ("v2rayn.exe", "v2rayN VPN"),
    ("v2raytun.exe", "v2RayTun VPN"),
    ("sing-box.exe", "sing-box VPN"),
    ("nekobox.exe", "NekoBox VPN"),
    ("nekoray.exe", "NekoRay VPN"),
    ("hiddify.exe", "Hiddify VPN"),
    ("amneziawg.exe", "AmneziaWG"),
    ("amneziavpn.exe", "AmneziaVPN"),
    ("warp-svc.exe", "Cloudflare WARP"),
    ("tailscaled.exe", "Tailscale"),
    ("mullvad-daemon.exe", "Mullvad VPN"),
    ("mihomo.exe", "Clash / Mihomo"),
    ("verge-mihomo.exe", "Clash Verge"),
    ("clash-verge.exe", "Clash Verge"),
    ("flclash.exe", "FlClash"),
    ("flclashcore.exe", "FlClash"),
    ("mihomo-party.exe", "Mihomo Party"),
    ("happ.exe", "Happ VPN"),
    ("karing.exe", "Karing VPN"),
    ("throne.exe", "Throne VPN"),
    ("adguardvpn.exe", "AdGuard VPN"),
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

const VPN_DAEMON_PROCESSES: &[(&str, &str)] = &[
    ("openvpn.exe", "OpenVPN"),
    ("wireguard.exe", "WireGuard"),
    ("xray.exe", "Xray / VLESS"),
    ("v2ray.exe", "V2Ray"),
    ("sing-box.exe", "sing-box"),
    ("amneziawg.exe", "AmneziaWG"),
    ("warp-svc.exe", "Cloudflare WARP"),
    ("mullvad-daemon.exe", "Mullvad VPN"),
    ("nordvpn-service.exe", "NordVPN"),
    ("protonvpn-service.exe", "ProtonVPN"),
    ("expressvpnd.exe", "ExpressVPN"),
    ("tun2socks.exe", "TUN VPN"),
];

const VPN_CLIENT_PROCESS_PATTERNS: &[(&str, &str)] = &[
    ("flclash", "FlClash"),
    ("clash-verge", "Clash Verge"),
    ("verge-mihomo", "Clash Verge"),
    ("mihomo-party", "Mihomo Party"),
    ("mihomo", "Clash / Mihomo"),
    ("clash-meta", "Clash Meta"),
    ("clash-nyanpasu", "Clash Nyanpasu"),
    ("hiddify", "Hiddify"),
    ("nekobox", "NekoBox"),
    ("nekoray", "NekoRay"),
    ("v2rayn", "v2rayN"),
    ("v2raytun", "v2RayTun"),
    ("amnezia", "AmneziaVPN"),
    ("karing", "Karing"),
    ("happ", "Happ"),
    ("throne", "Throne"),
    ("adguardvpn", "AdGuard VPN"),
    ("surfshark", "Surfshark VPN"),
    ("windscribe", "Windscribe VPN"),
    ("outline", "Outline VPN"),
    ("psiphon", "Psiphon"),
    ("planetvpn", "Planet VPN"),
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

pub fn detect_active_vpn() -> VpnStatus {
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        sysinfo::ProcessRefreshKind::new(),
    );
    detect_active_vpn_with_system(&sys)
}

fn detect_active_vpn_with_system(sys: &System) -> VpnStatus {
    let mut detected_vpns: Vec<String> = Vec::new();
    let mut detected_adapters: Vec<String> = Vec::new();
    let mut running_clients: Vec<&'static str> = Vec::new();
    let mut detected_dpi_tools: Vec<String> = Vec::new();
    let mut detected_dpi_exes: Vec<String> = Vec::new();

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
        for &(exe, label) in VPN_DAEMON_PROCESSES {
            if name == exe && !detected_vpns.iter().any(|v| v == label) {
                detected_vpns.push(label.to_string());
            }
        }
        for &(pat, label) in VPN_CLIENT_PROCESS_PATTERNS {
            if name.contains(pat) && !running_clients.contains(&label) {
                running_clients.push(label);
            }
        }
    }

    for &(svc, label) in DPI_TOOL_SERVICES {
        if is_named_windows_service_running(svc) && !detected_dpi_tools.iter().any(|v| v == label) {
            detected_dpi_tools.push(label.to_string());
        }
    }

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
            if !adapter_matches.iter().any(|(n, _)| n.eq_ignore_ascii_case(iface_name)) {
                adapter_matches.push((iface_name.clone(), label));
            }
        }
    }

    let has_active_tun = !adapter_matches.is_empty();
    for (iface_name, label) in adapter_matches {
        if !detected_adapters.iter().any(|a| a.eq_ignore_ascii_case(&iface_name)) {
            detected_adapters.push(iface_name);
        }
        let is_generic = label == "Wintun VPN" || label == "VPN TUN";
        if is_generic && !running_clients.is_empty() {
            for client in &running_clients {
                let tag = format!("{client} (TUN)");
                if !detected_vpns.iter().any(|v| v == &tag) {
                    detected_vpns.push(tag);
                }
            }
        } else if !detected_vpns.iter().any(|v| v == label) {
            detected_vpns.push(label.to_string());
        }
    }

    let system_proxy = detect_windows_system_proxy();
    if !has_active_tun && !running_clients.is_empty() && system_proxy.is_some() {
        let proxy_suffix = loc("Прокси", "Proxy");
        for client in &running_clients {
            let tag = format!("{client} ({proxy_suffix})");
            if !detected_vpns.iter().any(|v| v == &tag) {
                detected_vpns.push(tag);
            }
        }
    }

    let has_dpi_conflict = !detected_dpi_tools.is_empty();
    VpnStatus {
        active: !detected_vpns.is_empty()
            || !detected_adapters.is_empty()
            || has_dpi_conflict
            || system_proxy.is_some(),
        detected_vpns,
        detected_adapters,
        detected_dpi_tools,
        detected_dpi_exes,
        system_proxy,
        has_dpi_conflict,
    }
}

pub fn run_diagnostics(
    engine_running: bool,
    openway_doh_enabled: bool,
    service_status: &ServiceStatusInfo,
) -> DiagnosticsReport {
    let en = is_english();
    let elevated = service_status.connected || service_status.fallback_elevated || is_process_elevated();
    let mut driver = check_driver_status();
    driver.elevated = elevated;
    let windivert_service_active = is_windivert_service_running();

    let mut sys = System::new();
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        sysinfo::ProcessRefreshKind::new(),
    );
    let conflicts = detect_conflicting_processes_with_system(&sys);
    let vpn = detect_active_vpn_with_system(&sys);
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
        inspect_windivert_health(driver.installed)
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
    });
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
            if openway_doh_enabled {
                if en {
                    format!("{dns_summary}. Built-in OpenWay DNS Protection is active.")
                } else {
                    format!("{dns_summary}. Встроенная защита DNS OpenWay активна.")
                }
            } else if en {
                format!("{dns_summary}. For better reliability, enable DNS Protection in OpenWay or encrypted DNS in Windows.")
            } else {
                format!("{dns_summary}. Для лучшей стабильности можно включить защищённый DNS в OpenWay или Windows.")
            }
        } else if openway_doh_enabled {
            if en {
                format!("{dns_summary}. Built-in OpenWay DNS Protection is active – encrypted DNS is used for bypass lists.")
            } else {
                format!("{dns_summary}. Встроенная защита DNS OpenWay активна – для сайтов из списков используется защищённый DNS.")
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
        checks.push(DiagnosticCheck {
            id: "hosts".into(),
            status: "ok".into(),
            title: if en { "hosts File" } else { "Файл hosts" }.into(),
            detail: if en {
                "Default hosts file – no conflicting overrides detected."
            } else {
                "Стандартный файл hosts – конфликтующих переопределений не обнаружено."
            }
            .into(),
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
        for (exe, label) in DPI_TOOL_PROCESSES.iter().chain(CONFLICT_PROCESSES.iter()) {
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
    "googlevideo.com",
    "ytimg.com",
    "discord.com",
    "discordapp.com",
    "telegram.org",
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
    let mut conflicting_domains = Vec::new();

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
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

        custom_entries_count += hosts.len();

        let is_local_or_sinkhole =
            ip == "0.0.0.0" || ip.starts_with("127.") || ip == "::1" || ip == "::";
        if !is_local_or_sinkhole {
            for dom in hosts {
                let matches_watched = WATCHED_HOSTS_SUFFIXES
                    .iter()
                    .any(|sfx| dom == *sfx || dom.ends_with(&format!(".{sfx}")));
                if matches_watched && !conflicting_domains.iter().any(|x| x == &dom) {
                    conflicting_domains.push(dom);
                }
            }
        }
    }

    HostsStatus {
        is_default: custom_entries_count == 0,
        custom_entries_count,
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
        Err(_) => HostsStatus {
            is_default: true,
            custom_entries_count: 0,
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
    if start_disabled {
        if live_open_err == Some(1058) || (!service_running && live_open_err != Some(0)) {
            return WinDivertHealth::Disabled;
        }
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
pub fn inspect_windivert_health(driver_installed: bool) -> WinDivertHealth {
    let (pending_delete, start_disabled) = read_windivert_registry_flags();
    if !pending_delete && !start_disabled {
        return WinDivertHealth::Healthy;
    }
    let running = is_windivert_service_running();
    let live_err = if driver_installed && is_process_elevated() {
        probe_windivert_minimal_open_error()
    } else {
        None
    };
    classify_windivert_health(running, pending_delete, start_disabled, live_err)
}

#[cfg(not(windows))]
pub fn inspect_windivert_health(_driver_installed: bool) -> WinDivertHealth {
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
    use windows::Win32::Foundation::ERROR_BUFFER_OVERFLOW;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf: Vec<u8> = vec![0u8; buf_len as usize];

    for _ in 0..3 {
        let rc = unsafe {
            GetAdaptersAddresses(
                AF_INET.0 as u32,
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
            let mut dptr = adapter.FirstDnsServerAddress;
            while !dptr.is_null() {
                let da = unsafe { &*dptr };
                let sa = da.Address.lpSockaddr;
                if !sa.is_null() && unsafe { (*sa).sa_family } == AF_INET {
                    let sin = unsafe { &*(sa as *const SOCKADDR_IN) };
                    let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr }));
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        let ip_str = ip.to_string();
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
                let text = String::from_utf8_lossy(&o.stdout).to_ascii_lowercase();
                text.lines()
                    .any(|l| (l.contains("timestamp") || l.contains("метк")) && l.contains("enabled"))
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
}
