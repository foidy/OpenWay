use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::ecosystem::{
    get_app_data_dir, is_english, loc, normalize_language, normalize_theme,
    normalize_theme_mode, read_hub_snapshot, set_current_language,
};
use crate::warp::WarpRoutingMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseAction {
    MinimizeToTray,
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartInTrayMode {
    #[default]
    Autostart,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterMode {
    IncludeLists,
    AllExceptExclude,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicMode {
    Desync,
    CryptoSplit,
    DropFallbackTcp,
    Passthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpDesyncMethod {
    Split,
    MultiSplit,
    Disorder,
    Disorder2,
    MultiDisorder,
    FakeSplit,
    FakeMultiSplit,
    FakeDisorder,
    FakeMultiDisorder,
    SeqOvlSplit,
    FakeSeqOvl,
    FakedSplit,
    #[serde(alias = "fakeddisorder")]
    FakedDisorder,
    HostFakeSplit,
    FakeOnly,
    TlsRecSplit,
    FakeTlsRecSplit,
    OobSplit,
}

impl TcpDesyncMethod {
    #[inline]
    pub fn uses_tlsrec(self) -> bool {
        matches!(self, Self::TlsRecSplit | Self::FakeTlsRecSplit | Self::OobSplit)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceRouteOverride {
    pub service_key: String,
    pub strategy_id: String,
    #[serde(default)]
    pub strategy_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStrategyCheck {
    pub reachable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

pub const VALID_ROUTE_OVERRIDE_KEYS: [&str; 4] = ["youtube", "discord", "cloudflare", "spotify"];

#[inline]
pub fn is_valid_route_override_key(key: &str) -> bool {
    VALID_ROUTE_OVERRIDE_KEYS.contains(&key)
}

pub(crate) fn sanitize_service_results(
    raw: &std::collections::BTreeMap<String, ServiceStrategyCheck>,
) -> std::collections::BTreeMap<String, ServiceStrategyCheck> {
    let mut out = std::collections::BTreeMap::new();
    for (k, v) in raw {
        let clean = k.trim().to_ascii_lowercase();
        if is_valid_route_override_key(&clean) {
            out.insert(clean, v.clone());
        }
    }
    out
}

pub(crate) fn sanitize_route_overrides(
    owner_id: &str,
    overrides: &[ServiceRouteOverride],
    builtins: &[StrategyProfile],
) -> Vec<ServiceRouteOverride> {
    let mut out = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();
    for ov in overrides {
        let key = ov.service_key.trim().to_ascii_lowercase();
        if !is_valid_route_override_key(&key) {
            continue;
        }
        if ov.strategy_id == owner_id {
            continue;
        }
        let Some(target) = builtins
            .iter()
            .find(|s| s.builtin && s.id == ov.strategy_id)
        else {
            continue;
        };
        if !seen_keys.insert(key.clone()) {
            continue;
        }
        out.push(ServiceRouteOverride {
            service_key: key,
            strategy_id: target.id.clone(),
            strategy_name: target.name.clone(),
        });
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FoolingMode {
    BadSeq,
    BadAck,
    BadSum,
    BadTs,
    LowTtl,
    AutoTtl,
    Md5Sig,
    DataNoAck,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrategyProfile {
    pub id: String,
    pub name: String,
    pub description: String,
    pub builtin: bool,
    #[serde(default)]
    pub auto_generated: bool,
    pub tcp_method: TcpDesyncMethod,
    pub split_positions: Vec<String>,
    pub fooling: Vec<FoolingMode>,
    pub fake_ttl: u8,
    pub auto_ttl_delta: u8,
    #[serde(default)]
    pub tspu_hop_ttl: Option<u8>,
    pub fake_repeats: u8,
    pub fake_sni: String,
    pub udp_fake_enabled: bool,
    pub udp_fake_repeats: u8,
    pub udp_cutoff: u8,
    pub http_host_mix: bool,
    #[serde(default)]
    pub ip_id_zero: bool,
    #[serde(default)]
    pub bad_seq_delta: i32,
    #[serde(default)]
    pub send_precursor_zero: bool,
    #[serde(default)]
    pub send_precursor_stun: bool,
    #[serde(default)]
    pub seqovl_len: u16,
    #[serde(default)]
    pub dupsid: bool,
    #[serde(default)]
    pub syndata_enabled: bool,
    #[serde(default)]
    pub nofake4: bool,
    #[serde(default)]
    pub udp_len_pad: u16,
    #[serde(default)]
    pub quic_upgrade: bool,
    #[serde(default)]
    pub clone_client_hello: bool,
    #[serde(default)]
    pub fake_stutter: bool,
    #[serde(default)]
    pub tcpseg_repeats: u8,
    #[serde(default)]
    pub route_overrides: Vec<ServiceRouteOverride>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub service_results: std::collections::BTreeMap<String, ServiceStrategyCheck>,
    pub last_score: Option<u8>,
    pub last_latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteListKind {
    Include,
    Exclude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteSubgroup {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub domains: Vec<String>,
    #[serde(default)]
    pub cidrs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub icon_key: String,
    pub enabled: bool,
    pub builtin: bool,
    pub list_kind: SiteListKind,
    pub domains: Vec<String>,
    #[serde(default)]
    pub subgroups: Vec<SiteSubgroup>,
}

pub const MAX_USER_SITE_GROUPS_PER_KIND: usize = 20;

pub const USER_GROUP_COLORS: [&str; 10] = [
    "blue", "indigo", "violet", "pink", "red", "orange", "amber", "green", "teal", "slate",
];

pub const USER_GROUP_ICONS: [&str; 10] = [
    "folder", "work", "games", "media", "code", "globe", "star", "study", "music", "shield",
];

pub fn default_user_group_color() -> String {
    "blue".to_string()
}

pub fn default_user_group_icon() -> String {
    "folder".to_string()
}

pub fn normalize_user_group_color(raw: &str) -> String {
    let clean = raw.trim().to_ascii_lowercase();
    if USER_GROUP_COLORS.contains(&clean.as_str()) {
        clean
    } else {
        default_user_group_color()
    }
}

pub fn normalize_user_group_icon(raw: &str) -> String {
    let clean = raw.trim().to_ascii_lowercase();
    if USER_GROUP_ICONS.contains(&clean.as_str()) {
        clean
    } else {
        default_user_group_icon()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSiteGroup {
    pub id: String,
    pub name: String,
    #[serde(default = "default_user_group_color")]
    pub color: String,
    #[serde(default = "default_user_group_icon")]
    pub icon_key: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub list_kind: SiteListKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSiteEntry {
    pub id: String,
    pub label: String,
    pub domain: String,
    pub original_url: Option<String>,
    pub related_domains: Vec<String>,
    pub enabled: bool,
    pub list_kind: SiteListKind,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpRuleEntry {
    pub id: String,
    pub cidr: String,
    pub label: String,
    pub enabled: bool,
    pub list_kind: SiteListKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpSubgroup {
    pub id: String,
    pub name: String,
    pub cidr: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub icon_key: String,
    pub enabled: bool,
    pub builtin: bool,
    pub list_kind: SiteListKind,
    #[serde(default)]
    pub subgroups: Vec<IpSubgroup>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    OpenWayPack,
    DomainInclude,
    DomainExclude,
    IpInclude,
    IpExclude,
    MixedInclude,
    MixedExclude,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalSource {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: SourceKind,
    #[serde(default)]
    pub list_kind: Option<SiteListKind>,
    #[serde(default)]
    pub detected_format: Option<String>,
    pub enabled: bool,
    pub last_updated: Option<String>,
    pub item_count: usize,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing)]
    pub cached_domains: Vec<String>,
    #[serde(default, skip_serializing)]
    pub cached_cidrs: Vec<String>,
    #[serde(default)]
    pub domain_count: usize,
    #[serde(default)]
    pub cidr_count: usize,
    #[serde(default)]
    pub skipped_existing: usize,
}

impl ExternalSource {
    #[inline]
    pub fn effective_list_kind(&self) -> SiteListKind {
        if let Some(kind) = self.list_kind {
            return kind;
        }
        match self.kind {
            SourceKind::DomainExclude | SourceKind::IpExclude | SourceKind::MixedExclude => {
                SiteListKind::Exclude
            }
            SourceKind::OpenWayPack
            | SourceKind::DomainInclude
            | SourceKind::IpInclude
            | SourceKind::MixedInclude => SiteListKind::Include,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeTarget {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub extra_urls: Vec<String>,
    pub enabled: bool,
    pub builtin: bool,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub list_group_id: Option<String>,
    #[serde(default)]
    pub list_subgroup_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdBlockGroup {
    pub id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub builtin: bool,
    pub domains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdBlockUserRule {
    pub id: String,
    pub domain: String,
    pub enabled: bool,
    #[serde(default)]
    pub allow: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdBlockSource {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub last_updated: Option<String>,
    pub item_count: usize,
    pub last_error: Option<String>,
    #[serde(default, skip_serializing)]
    pub cached_domains: Vec<String>,
    #[serde(default)]
    pub skipped_existing: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AdBlockCoverageInfo {
    pub already_in_user_rules: bool,
    pub user_rule_allow: bool,
    pub user_rule_enabled: bool,
    pub covered_by_group: Option<String>,
    #[serde(default)]
    pub covered_by_group_id: Option<String>,
    pub covered_group_enabled: bool,
    pub covered_by_source: Option<String>,
    #[serde(default)]
    pub covered_by_bypass: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsSourceEntry {
    pub ip: String,
    pub domain: String,
    #[serde(default)]
    pub comment: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsSourceSection {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub entries: Vec<HostsSourceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsSource {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub last_updated: Option<String>,
    #[serde(default)]
    pub entry_count: usize,
    #[serde(default)]
    pub filtered_sinkhole_count: usize,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub sections: Vec<HostsSourceSection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostsCustomEntry {
    pub id: String,
    pub ip: String,
    pub domain: String,
    #[serde(default)]
    pub comment: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

fn default_tg_proxy_port() -> u16 {
    1080
}

fn default_auto_sync_sources() -> String {
    "manual".to_string()
}

pub fn default_doh_provider() -> String {
    "auto".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub theme: String,
    pub theme_mode: String,
    pub language: String,
    #[serde(default)]
    pub high_contrast: bool,
    #[serde(default)]
    pub reduce_motion: bool,
    #[serde(default)]
    pub sync_with_hub: bool,
    #[serde(default)]
    pub autostart: bool,
    #[serde(default = "default_true")]
    pub auto_update: bool,
    #[serde(default)]
    pub onboarding_completed: bool,
    #[serde(rename = "isp_tuned")]
    pub first_run_tuned: bool,
    pub auto_start_bypass: bool,
    #[serde(default)]
    pub auto_pause_on_vpn: bool,
    #[serde(default)]
    pub show_tray_status_icon: bool,
    #[serde(default = "default_auto_sync_sources")]
    pub auto_sync_sources: String,
    pub start_minimized: bool,
    #[serde(default)]
    pub start_in_tray_mode: Option<StartInTrayMode>,
    pub close_action: CloseAction,
    pub active_strategy_id: String,
    pub filter_mode: FilterMode,
    pub game_filter_enabled: bool,
    pub game_filter_ports: String,
    pub auto_hostlist_enabled: bool,
    #[serde(default)]
    pub youtube_ws_enabled: bool,
    #[serde(default = "default_true")]
    pub doh_enabled: bool,
    #[serde(default = "default_doh_provider")]
    pub doh_provider: String,
    #[serde(default)]
    pub tg_proxy_enabled: bool,
    #[serde(default = "default_tg_proxy_port")]
    pub tg_proxy_port: u16,
    #[serde(default)]
    pub warp_routing_mode: WarpRoutingMode,
    #[serde(default = "default_true")]
    pub warp_exclude_ru_tlds: bool,
    #[serde(default = "default_true")]
    pub warp_force_masque_h2: bool,
    #[serde(default)]
    pub warp_tos_accepted: bool,
    #[serde(default = "default_true")]
    pub user_include_enabled: bool,
    #[serde(default = "default_true")]
    pub user_exclude_enabled: bool,
    pub quic_mode: QuicMode,
    pub strategies: Vec<StrategyProfile>,
    pub site_groups: Vec<SiteGroup>,
    #[serde(default)]
    pub user_site_groups: Vec<UserSiteGroup>,
    pub user_sites: Vec<UserSiteEntry>,
    pub ip_rules: Vec<IpRuleEntry>,
    #[serde(default = "default_ip_groups")]
    pub ip_groups: Vec<IpGroup>,
    pub sources: Vec<ExternalSource>,
    pub probe_targets: Vec<ProbeTarget>,
    #[serde(default)]
    pub probe_targets_customized: bool,
    #[serde(default)]
    pub benchmark_targets_snapshot: Vec<String>,
    #[serde(default)]
    pub adblock_enabled: bool,
    #[serde(default = "default_adblock_groups")]
    pub adblock_groups: Vec<AdBlockGroup>,
    #[serde(default)]
    pub adblock_user_rules: Vec<AdBlockUserRule>,
    #[serde(default)]
    pub adblock_sources: Vec<AdBlockSource>,
    #[serde(default = "default_true")]
    pub hosts_managed_enabled: bool,
    #[serde(default)]
    pub hosts_sources: Vec<HostsSource>,
    #[serde(default)]
    pub hosts_custom_entries: Vec<HostsCustomEntry>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: "monochrome".to_string(),
            theme_mode: "dark".to_string(),
            language: "ru".to_string(),
            high_contrast: false,
            reduce_motion: false,
            sync_with_hub: false,
            autostart: false,
            auto_update: true,
            onboarding_completed: false,
            first_run_tuned: false,
            auto_start_bypass: false,
            auto_pause_on_vpn: false,
            show_tray_status_icon: false,
            auto_sync_sources: default_auto_sync_sources(),
            start_minimized: false,
            start_in_tray_mode: Some(StartInTrayMode::Autostart),
            close_action: CloseAction::MinimizeToTray,
            active_strategy_id: "ow-fakedsplit-ts".to_string(),
            filter_mode: FilterMode::IncludeLists,
            game_filter_enabled: false,
            game_filter_ports: "1024-65535".to_string(),
            auto_hostlist_enabled: false,
            youtube_ws_enabled: false,
            doh_enabled: true,
            doh_provider: default_doh_provider(),
            tg_proxy_enabled: false,
            tg_proxy_port: 1080,
            warp_routing_mode: WarpRoutingMode::OpenwayExcludes,
            warp_exclude_ru_tlds: true,
            warp_force_masque_h2: true,
            warp_tos_accepted: false,
            user_include_enabled: true,
            user_exclude_enabled: true,
            quic_mode: QuicMode::DropFallbackTcp,
            strategies: default_strategies(),
            site_groups: default_site_groups(),
            user_site_groups: Vec::new(),
            user_sites: Vec::new(),
            ip_rules: Vec::new(),
            ip_groups: default_ip_groups(),
            sources: Vec::new(),
            probe_targets: default_probe_targets(),
            probe_targets_customized: false,
            benchmark_targets_snapshot: Vec::new(),
            adblock_enabled: false,
            adblock_groups: default_adblock_groups(),
            adblock_user_rules: Vec::new(),
            adblock_sources: Vec::new(),
            hosts_managed_enabled: true,
            hosts_sources: Vec::new(),
            hosts_custom_entries: Vec::new(),
        }
    }
}

impl AppConfig {
    #[inline]
    pub fn needs_mandatory_retune(&self) -> bool {
        !self.first_run_tuned
    }

    #[inline]
    pub fn is_user_site_group_enabled(&self, site: &UserSiteEntry) -> bool {
        let Some(gid) = site.group_id.as_deref() else {
            return true;
        };
        self.user_site_groups
            .iter()
            .find(|g| g.id == gid && g.list_kind == site.list_kind)
            .map(|g| g.enabled)
            .unwrap_or(true)
    }

    #[inline]
    pub fn is_user_site_effectively_enabled(&self, site: &UserSiteEntry) -> bool {
        let section_enabled = match site.list_kind {
            SiteListKind::Include => self.user_include_enabled,
            SiteListKind::Exclude => self.user_exclude_enabled,
        };
        section_enabled && site.enabled && self.is_user_site_group_enabled(site)
    }
}

pub fn default_strategies() -> Vec<StrategyProfile> {
    vec![
        StrategyProfile {
            id: "ow-fakedsplit-ts".to_string(),
            name: "OpenWay Гибридный".to_string(),
            description: "Усиленный обход для YouTube, Discord и строгих провайдеров"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakedSplit,
            split_positions: vec![
                "1".to_string(),
                "sld+1".to_string(),
                "midsld+1".to_string(),
            ],
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 6,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 620,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-fakedsplit-tcp".to_string(),
            name: "OpenWay Стабильный TCP".to_string(),
            description: "Классический стабильный режим – хорошо подходит для видео и стримов"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakedSplit,
            split_positions: vec!["2".to_string()],
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 6,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-fakeddisorder-ts".to_string(),
            name: "OpenWay Обратный сдвиг".to_string(),
            description: "Альтернативный порядок отправки – если базовый режим не помогает"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakedDisorder,
            split_positions: vec![
                "1".to_string(),
                "sld+1".to_string(),
                "midsld+1".to_string(),
            ],
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 6,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-hostfakesplit".to_string(),
            name: "OpenWay Подмена хоста".to_string(),
            description: "Маскирует домен внутри запроса – для современных фильтров"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::HostFakeSplit,
            split_positions: vec!["midsld-1".to_string()],
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 4,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-fake-seqovl-ts".to_string(),
            name: "OpenWay Перекрытие Плюс".to_string(),
            description: "Усиленная маскировка трафика – для сложных провайдеров"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakeSeqOvl,
            split_positions: vec![
                "1".to_string(),
                "midsld-1".to_string(),
                "endhost-1".to_string(),
            ],
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 6,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: true,
            send_precursor_stun: false,
            seqovl_len: 681,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-seqovl".to_string(),
            name: "OpenWay Перекрытие".to_string(),
            description: "Лёгкий сбалансированный режим – быстро и без лишней нагрузки"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::SeqOvlSplit,
            split_positions: vec!["1".to_string(), "midsld".to_string()],
            fooling: Vec::new(),
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 0,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 681,
            dupsid: false,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-fake-tls-auto".to_string(),
            name: "OpenWay Авто-маскировка".to_string(),
            description: "Многоступенчатая маскировка и перестановка для жёсткой фильтрации"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakeMultiDisorder,
            split_positions: vec![
                "1".to_string(),
                "sld+2".to_string(),
                "midsld+2".to_string(),
                "endhost-3".to_string(),
            ],
            fooling: vec![FoolingMode::BadSeq, FoolingMode::BadAck],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 7,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: -10_000,
            send_precursor_zero: true,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-fakedsplit-seq2".to_string(),
            name: "OpenWay Сдвиг окна".to_string(),
            description: "Резервный режим для сетей, где не срабатывают базовые профили"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakedSplit,
            split_positions: vec![
                "1".to_string(),
                "sld+2".to_string(),
                "midsld-1".to_string(),
            ],
            fooling: vec![FoolingMode::BadSeq, FoolingMode::BadAck],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 6,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 2,
            send_precursor_zero: true,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: true,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-fake-only-ts".to_string(),
            name: "OpenWay Мягкий".to_string(),
            description: "Щадящий режим – подходит для капризных роутеров и мобильной сети"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakeOnly,
            split_positions: Vec::new(),
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 6,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-turbo-disorder".to_string(),
            name: "OpenWay Быстрый".to_string(),
            description: "Баланс минимальной задержки и стабильного обхода".to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakeMultiDisorder,
            split_positions: vec!["1".to_string(), "midsld".to_string()],
            fooling: vec![FoolingMode::BadAck],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 2,
            fake_sni: "www.gosuslugi.ru".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: false,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: false,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-disorder".to_string(),
            name: "OpenWay Прямой".to_string(),
            description: "Минимальная задержка – максимально лёгкий режим обхода".to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::MultiDisorder,
            split_positions: vec!["1".to_string(), "midsld".to_string()],
            fooling: Vec::new(),
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 0,
            fake_sni: "ya.ru".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: false,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: false,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-disorder2".to_string(),
            name: "OpenWay Обратное перекрытие".to_string(),
            description: "Быстрый альтернативный режим с минимальным пингом"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::Disorder2,
            split_positions: vec!["1".to_string(), "midsld".to_string()],
            fooling: Vec::new(),
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 0,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 652,
            dupsid: false,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-multisplit".to_string(),
            name: "OpenWay Совместимый".to_string(),
            description: "Максимальная совместимость с любыми роутерами и сетями".to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::MultiSplit,
            split_positions: vec!["1".to_string(), "midsld".to_string()],
            fooling: Vec::new(),
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 0,
            fake_sni: "ya.ru".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: false,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: false,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-autottl".to_string(),
            name: "OpenWay Адаптивный".to_string(),
            description: "Подстраивается под длину маршрута до серверов".to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakeMultiDisorder,
            split_positions: vec!["2".to_string(), "midsld".to_string()],
            fooling: vec![FoolingMode::AutoTtl],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 3,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: false,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-md5sig".to_string(),
            name: "OpenWay Защищённый".to_string(),
            description: "Специальный режим для корпоративных сетей и редких фильтров"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakeMultiDisorder,
            split_positions: vec!["1".to_string(), "midsld".to_string()],
            fooling: vec![FoolingMode::Md5Sig],
            fake_ttl: 6,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 3,
            fake_sni: "ya.ru".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: false,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-tlsrec".to_string(),
            name: "OpenWay Разделение TLS".to_string(),
            description: "Глубокий режим обхода для особо строгих фильтров"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::TlsRecSplit,
            split_positions: vec!["midsld".to_string()],
            fooling: Vec::new(),
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 0,
            fake_sni: "www.gosuslugi.ru".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: false,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: false,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-syndata".to_string(),
            name: "OpenWay Ранний старт".to_string(),
            description: "Маскировка с самого начала соединения – резерв для сложных сетей"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakedSplit,
            split_positions: vec!["1".to_string(), "midsld+1".to_string()],
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 4,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: true,
            syndata_enabled: true,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-mobile".to_string(),
            name: "OpenWay Мобильный".to_string(),
            description: "Оптимизирован для раздачи мобильного интернета и нестабильных сетей"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::FakedSplit,
            split_positions: vec![
                "1".to_string(),
                "sld+1".to_string(),
                "midsld+1".to_string(),
            ],
            fooling: vec![FoolingMode::BadTs],
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 5,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 4,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: true,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 620,
            dupsid: true,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: true,
            udp_len_pad: 32,
            quic_upgrade: true,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
        StrategyProfile {
            id: "ow-oob".to_string(),
            name: "OpenWay Альтернативный".to_string(),
            description: "Запасной режим без фейковых пакетов – если обычные профили не помогли"
                .to_string(),
            builtin: true,
            auto_generated: false,
            tcp_method: TcpDesyncMethod::OobSplit,
            split_positions: vec!["midsld".to_string()],
            fooling: Vec::new(),
            fake_ttl: 5,
            auto_ttl_delta: 2,
            tspu_hop_ttl: None,
            fake_repeats: 0,
            fake_sni: "www.google.com".to_string(),
            udp_fake_enabled: true,
            udp_fake_repeats: 6,
            udp_cutoff: 4,
            http_host_mix: true,
            ip_id_zero: false,
            bad_seq_delta: 0,
            send_precursor_zero: false,
            send_precursor_stun: false,
            seqovl_len: 0,
            dupsid: false,
            syndata_enabled: false,
            route_overrides: Vec::new(),
            nofake4: false,
            udp_len_pad: 0,
            quic_upgrade: false,
            clone_client_hello: false,
            fake_stutter: false,
            tcpseg_repeats: 0,
            last_score: None,
            last_latency_ms: None,
            service_results: std::collections::BTreeMap::new(),
        },
    ]
}

pub fn default_adblock_groups() -> Vec<AdBlockGroup> {
    vec![
        AdBlockGroup {
            id: "ab-ads".to_string(),
            name: "Реклама (Россия и мир)".to_string(),
            description: "Баннеры, РСЯ, Google Ads, VK/Mail.ru, Ozon и Wildberries Ads".to_string(),
            enabled: true,
            builtin: true,
            domains: vec![
                "an.yandex.ru".into(),
                "yabs.yandex.ru".into(),
                "adfox.ru".into(),
                "adfox.yandex.ru".into(),
                "adfstat.yandex.ru".into(),
                "ads.yandex.ru".into(),
                "ads.yandex.com".into(),
                "adsdk.yandex.ru".into(),
                "adv.yandex.ru".into(),
                "adv.yandex.com".into(),
                "amc.yandex.ru".into(),
                "bs.yandex.ru".into(),
                "ads.yango.com".into(),
                "yango-ads.com".into(),
                "yads.tech".into(),
                "ad.mail.ru".into(),
                "ad4.mail.ru".into(),
                "alt-ad.mail.ru".into(),
                "an.mail.ru".into(),
                "b2.mail.ru".into(),
                "bs.mail.ru".into(),
                "reklama.mail.ru".into(),
                "relap.mail.ru".into(),
                "rs.mail.ru".into(),
                "whiteline.mail.ru".into(),
                "ads.vk.ru".into(),
                "adv.vk.com".into(),
                "adv.vk.ru".into(),
                "advk.vk.ru".into(),
                "adblogger.vk.com".into(),
                "adblogger.vk.ru".into(),
                "target.vk.com".into(),
                "target.vk.ru".into(),
                "target.my.com".into(),
                "myadx.net".into(),
                "r0.mradx.net".into(),
                "ads.icq.com".into(),
                "ads.viqeo.tv".into(),
                "ad.ozone.ru".into(),
                "adv.ozon.ru".into(),
                "agency-adv.ozon.ru".into(),
                "beginners-adv.ozon.ru".into(),
                "loyalnost-adv.ozon.ru".into(),
                "new-adv.ozon.ru".into(),
                "prodvizhenie-adv.ozon.ru".into(),
                "questions-adv.ozon.ru".into(),
                "ads.wildberries.ru".into(),
                "ads-gate.wildberries.ru".into(),
                "ads-media.wildberries.ru".into(),
                "marketing-info.wildberries.ru".into(),
                "2mdn.net".into(),
                "2mdn-cn.net".into(),
                "admob.com".into(),
                "admob-cn.com".into(),
                "ads.youtube.com".into(),
                "adsadvisor.io".into(),
                "adsense.com".into(),
                "adsensecustomsearchads.com".into(),
                "adsenseformobileapps.com".into(),
                "adservice.google.com".into(),
                "adtrafficquality.google".into(),
                "adwords.com".into(),
                "adwordsexpress.com".into(),
                "doubleclick.net".into(),
                "doubleclick.com".into(),
                "doubleclick.cn".into(),
                "doubleclick-cn.net".into(),
                "fcmatch.google.com".into(),
                "googleadapis.com".into(),
                "googleadapis.l.google.com".into(),
                "googleads.com".into(),
                "googleads-cn.com".into(),
                "googleadservices.com".into(),
                "googleadservices-cn.com".into(),
                "googleadsserving.cn".into(),
                "googlesyndication.com".into(),
                "googlesyndication-cn.com".into(),
                "googletagservices.com".into(),
                "googletagservices-cn.com".into(),
                "googletraveladservices.com".into(),
                "googletraveladservices-cn.com".into(),
                "googlevads-cn.com".into(),
                "mail-ads.google.com".into(),
                "mobileads.google.com".into(),
                "pagead.l.google.com".into(),
                "partnerad.l.google.com".into(),
                "microsoftads.com".into(),
                "msads.net".into(),
                "facebookads.com".into(),
                "adstudio-assets.scdn.co".into(),
                "ad.xiaomi.com".into(),
                "ad1.xiaomi.com".into(),
                "ad.intl.xiaomi.com".into(),
                "ad.mi.com".into(),
                "admob.xiaomi.com".into(),
                "a.market.xiaomi.com".into(),
                "admetrica.ru".into(),
            ],
        },
        AdBlockGroup {
            id: "ab-trackers".to_string(),
            name: "Трекеры и аналитика".to_string(),
            description: "Счётчики, метрики, вебвизор и рекламные пиксели на сайтах".to_string(),
            enabled: true,
            builtin: true,
            domains: vec![
                "mc.yandex.ru".into(),
                "mc.yandex.com".into(),
                "mc.yandex.net".into(),
                "mc.yango.com".into(),
                "metrika.yandex.ru".into(),
                "metrika.yandex.com".into(),
                "metrika.yandex.net".into(),
                "yandex-metrica.ru".into(),
                "yandexmetrica.com".into(),
                "appmetrica.yandex.ru".into(),
                "appmetrica.yandex.com".into(),
                "appmetrica.yandex.net".into(),
                "appmetrica.yango.com".into(),
                "analytics.mobile.yandex.net".into(),
                "counter.yandex.ru".into(),
                "informer.yandex.ru".into(),
                "pixel.yandex.com".into(),
                "report.ap.yandex-net.ru".into(),
                "webvisor.com".into(),
                "webvisor.org".into(),
                "google-analytics.com".into(),
                "google-analytics-cn.com".into(),
                "googleanalytics.com".into(),
                "analytics-alv.google.com".into(),
                "app-analytics-services.com".into(),
                "app-analytics-services-att.com".into(),
                "app-measurement.com".into(),
                "app-measurement-cn.com".into(),
                "googleoptimize.com".into(),
                "googleoptimize-cn.com".into(),
                "googletagmanager.com".into(),
                "googletagmanager-cn.com".into(),
                "marketingplatform.google.com".into(),
                "urchin.com".into(),
                "1l-hit.mail.ru".into(),
                "1l-hit.vkplay.ru".into(),
                "r.mail.ru".into(),
                "r0.mail.ru".into(),
                "r1.mail.ru".into(),
                "t.mail.ru".into(),
                "top-fwz1.mail.ru".into(),
                "top-staging.mail.ru".into(),
                "radar.imgsmail.ru".into(),
                "xray.mail.ru".into(),
                "alt-r.my.com".into(),
                "tracker.my.com".into(),
                "tracker-api.my.com".into(),
                "mytrk.link".into(),
                "analytics.vk.com".into(),
                "vk-analytics.ru".into(),
                "ms.vk.com".into(),
                "ms.vk.ru".into(),
                "stacks.vk-portal.net".into(),
                "stats.vk-portal.net".into(),
                "analytics-adv.ozon.ru".into(),
                "google-analytics-suite.ozon.ru".into(),
                "analytics.wildberries.ru".into(),
                "analytics-stage.wildberries.ru".into(),
                "web-analytics.wildberries.ru".into(),
                "apptracer.ru".into(),
                "metrics.viqeo.tv".into(),
                "clarity.ms".into(),
                "pixel.facebook.com".into(),
                "analytics.facebook.com".into(),
                "adeventtracker.spotify.com".into(),
                "bloodhound.spotify.com".into(),
                "nelreports.net".into(),
            ],
        },
        AdBlockGroup {
            id: "ab-telemetry".to_string(),
            name: "Телеметрия ОС и устройств".to_string(),
            description: "Фоновый сбор диагностики Windows, Xiaomi и сторонних SDK".to_string(),
            enabled: false,
            builtin: true,
            domains: vec![
                "telemetry.microsoft.com".into(),
                "vortex.data.microsoft.com".into(),
                "vortex-win.data.microsoft.com".into(),
                "telecommand.telemetry.microsoft.com".into(),
                "oca.telemetry.microsoft.com".into(),
                "sqm.telemetry.microsoft.com".into(),
                "watson.telemetry.microsoft.com".into(),
                "watson.ppe.telemetry.microsoft.com".into(),
                "telemetry.appex.bing.net".into(),
                "telemetry.urs.microsoft.com".into(),
                "settings-win.data.microsoft.com".into(),
                "v10.events.data.microsoft.com".into(),
                "v20.events.data.microsoft.com".into(),
                "data.mistat.xiaomi.com".into(),
                "data.mistat.intl.xiaomi.com".into(),
                "data.mistat.rus.xiaomi.com".into(),
                "data.mistat.india.xiaomi.com".into(),
                "adv.sec.miui.com".into(),
                "adv.sec.intl.miui.com".into(),
                "tracking.miui.com".into(),
                "tracker.ai.xiaomi.com".into(),
                "tracker.xiaomixiaoai.com".into(),
                "logupdate.avlyun.sec.miui.com".into(),
                "stats.music.xiaomi.com".into(),
                "misc.in.duokanbox.com".into(),
                "srch-telemeter10.g.smailru.net".into(),
                "sentry.d.mi.com".into(),
                "sentry.d.xiaomi.net".into(),
                "sentry.dev-my.com".into(),
                "sentry.dev-my.games".into(),
                "sentry-ng.g.smailru.net".into(),
                "sentry.viqeo.tv".into(),
                "marketplace-sentry.wb.ru".into(),
                "tjqonline.cn".into(),
            ],
        },
    ]
}

pub fn default_site_groups() -> Vec<SiteGroup> {
    vec![
        SiteGroup {
            id: "grp-youtube".to_string(),
            name: "YouTube и Google".to_string(),
            description: "Видео, превью, плеер и сервисы Google".to_string(),
            icon_key: "video".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-youtube".into(),
                    name: "YouTube".into(),
                    enabled: true,
                    domains: vec![
                        "youtube.com".into(),
                        "youtu.be".into(),
                        "googlevideo.com".into(),
                        "ytimg.com".into(),
                        "ytimg.l.google.com".into(),
                        "ggpht.com".into(),
                        "yt3.ggpht.com".into(),
                        "yt4.ggpht.com".into(),
                        "yt3.googleusercontent.com".into(),
                        "youtubei.googleapis.com".into(),
                        "youtube.googleapis.com".into(),
                        "youtubeembeddedplayer.googleapis.com".into(),
                        "youtube-nocookie.com".into(),
                        "youtubekids.com".into(),
                        "wide-youtube.l.google.com".into(),
                        "youtube-ui.l.google.com".into(),
                        "yt-video-upload.l.google.com".into(),
                        "jnn-pa.googleapis.com".into(),
                        "withyoutube.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-google".into(),
                    name: "Сервисы Google".into(),
                    enabled: true,
                    domains: vec![
                        "google.com".into(),
                        "google.ru".into(),
                        "google.dev".into(),
                        "labs.google".into(),
                        "gemini.google".into(),
                        "dns.google".into(),
                        "googleapis.com".into(),
                        "fonts.googleapis.com".into(),
                        "gstatic.com".into(),
                        "googleusercontent.com".into(),
                        "gvt1.com".into(),
                        "gvt2.com".into(),
                        "play.google.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
            ],
        },
        SiteGroup {
            id: "grp-discord".to_string(),
            name: "Discord".to_string(),
            description: "Чаты, голос, звонки, обновления и медиа Discord".to_string(),
            icon_key: "message".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-discord-core".into(),
                    name: "Discord (чаты, голос, обновления)".into(),
                    enabled: true,
                    domains: vec![
                        "discord.com".into(),
                        "discord.gg".into(),
                        "discord.app".into(),
                        "discordapp.com".into(),
                        "discordapp.net".into(),
                        "stable.dl2.discordapp.net".into(),
                        "discord.media".into(),
                        "discordcdn.com".into(),
                        "discord.co".into(),
                        "discord.status".into(),
                        "discordstatus.com".into(),
                        "dis.gd".into(),
                        "discord.new".into(),
                        "discord.gift".into(),
                        "discord.gifts".into(),
                        "discord.design".into(),
                        "discord.dev".into(),
                        "discord.store".into(),
                        "discord.tools".into(),
                        "discord-activities.com".into(),
                        "discordactivities.com".into(),
                        "discordsays.com".into(),
                        "discordsez.com".into(),
                        "discordpartygames.com".into(),
                        "discordmerch.com".into(),
                        "discord-attachments-uploads-prd.storage.googleapis.com".into(),
                        "storage.googleapis.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-discord-cdn".into(),
                    name: "CDN, GIF и клиенты (Tenor, Giphy, Vencord)".into(),
                    enabled: true,
                    domains: vec![
                        "cloudflare-ech.com".into(),
                        "encryptedsni.com".into(),
                        "cloudflaressl.com".into(),
                        "cloudflareinsights.com".into(),
                        "challenges.cloudflare.com".into(),
                        "cloudflarestorage.com".into(),
                        "cloudflarestream.com".into(),
                        "cloudflare-dns.com".into(),
                        "cloudflareclient.com".into(),
                        "cloudfront.net".into(),
                        "fastly.net".into(),
                        "tenor.com".into(),
                        "media.tenor.com".into(),
                        "giphy.com".into(),
                        "klipy.com".into(),
                        "zendesk.com".into(),
                        "vencord.dev".into(),
                        "equicord.org".into(),
                        "sentry.io".into(),
                    ],
                    cidrs: Vec::new(),
                },
            ],
        },
        SiteGroup {
            id: "grp-telegram".to_string(),
            name: "Telegram Web".to_string(),
            description: "Веб-клиент, ссылки t.me и Telegraph".to_string(),
            icon_key: "send".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-telegram-web".into(),
                    name: "Telegram Web и ссылки t.me".into(),
                    enabled: true,
                    domains: vec![
                        "telegram.org".into(),
                        "t.me".into(),
                        "telegram.me".into(),
                        "telegram.dog".into(),
                        "telegram.space".into(),
                        "telesco.pe".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-telegram-extra".into(),
                    name: "Telegraph, TDesktop и Fragment".into(),
                    enabled: true,
                    domains: vec![
                        "telegra.ph".into(),
                        "tdesktop.com".into(),
                        "tg.dev".into(),
                        "fragment.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
            ],
        },
        SiteGroup {
            id: "grp-social-media".to_string(),
            name: "Соцсети".to_string(),
            description: "Instagram, X, Facebook, Threads, Pinterest, Medium".to_string(),
            icon_key: "globe".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-x".into(),
                    name: "X (Twitter)".into(),
                    enabled: true,
                    domains: vec![
                        "x.com".into(),
                        "twitter.com".into(),
                        "twimg.com".into(),
                        "t.co".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-instagram".into(),
                    name: "Instagram и Threads".into(),
                    enabled: true,
                    domains: vec![
                        "instagram.com".into(),
                        "cdninstagram.com".into(),
                        "threads.net".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-facebook".into(),
                    name: "Facebook и Messenger".into(),
                    enabled: true,
                    domains: vec![
                        "facebook.com".into(),
                        "fbcdn.net".into(),
                        "fb.com".into(),
                        "messenger.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-pinterest".into(),
                    name: "Pinterest".into(),
                    enabled: true,
                    domains: vec!["pinterest.com".into(), "pinimg.com".into()],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-medium".into(),
                    name: "Medium".into(),
                    enabled: true,
                    domains: vec!["medium.com".into()],
                    cidrs: Vec::new(),
                },
            ],
        },
        SiteGroup {
            id: "grp-streaming".to_string(),
            name: "Стриминг и музыка".to_string(),
            description: "Twitch, Spotify, SoundCloud, Vimeo".to_string(),
            icon_key: "play".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-twitch".into(),
                    name: "Twitch".into(),
                    enabled: true,
                    domains: vec![
                        "twitch.tv".into(),
                        "ttvnw.net".into(),
                        "jtvnw.net".into(),
                        "twitchcdn.net".into(),
                        "ext-twitch.tv".into(),
                        "live-video.net".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-twitch-ext".into(),
                    name: "Расширения Twitch (7TV, BTTV, FFZ)".into(),
                    enabled: true,
                    domains: vec![
                        "7tv.app".into(),
                        "7tv.io".into(),
                        "betterttv.net".into(),
                        "frankerfacez.com".into(),
                        "ffzap.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-spotify".into(),
                    name: "Spotify".into(),
                    enabled: true,
                    domains: vec![
                        "spotify.com".into(),
                        "open.spotify.com".into(),
                        "scdn.co".into(),
                        "pscdn.co".into(),
                        "spotifycdn.com".into(),
                        "spotifycdn.net".into(),
                        "spoti.fi".into(),
                        "byspotify.com".into(),
                        "spotify.app.link".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-soundcloud".into(),
                    name: "SoundCloud".into(),
                    enabled: true,
                    domains: vec!["soundcloud.com".into(), "sndcdn.com".into()],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-vimeo".into(),
                    name: "Vimeo".into(),
                    enabled: true,
                    domains: vec!["vimeo.com".into(), "vimeocdn.com".into()],
                    cidrs: Vec::new(),
                },
            ],
        },
        SiteGroup {
            id: "grp-ai-dev".to_string(),
            name: "ИИ и разработка".to_string(),
            description: "Gemini, Cursor, Cline, GitHub, Figma, Hugging Face, Vercel, Docker"
                .to_string(),
            icon_key: "code".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-github".into(),
                    name: "GitHub".into(),
                    enabled: true,
                    domains: vec![
                        "github.com".into(),
                        "githubusercontent.com".into(),
                        "githubassets.com".into(),
                        "github.io".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-cursor-ai".into(),
                    name: "Cursor и Cline".into(),
                    enabled: true,
                    domains: vec![
                        "cursor.sh".into(),
                        "cursor.com".into(),
                        "cline.bot".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-gemini".into(),
                    name: "Google Gemini и Labs".into(),
                    enabled: true,
                    domains: vec![
                        "google.dev".into(),
                        "labs.google".into(),
                        "gemini.google".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-dev-tools".into(),
                    name: "Figma, Hugging Face, Vercel, Docker".into(),
                    enabled: true,
                    domains: vec![
                        "figma.com".into(),
                        "huggingface.co".into(),
                        "vercel.com".into(),
                        "docker.com".into(),
                        "docker.io".into(),
                    ],
                    cidrs: Vec::new(),
                },
            ],
        },
        SiteGroup {
            id: "grp-games".to_string(),
            name: "Игры".to_string(),
            description: "Photon (Phasmophobia, R.E.P.O., PEAK), Steam, Riot, Roblox, Epic, EA, Blizzard и моды".to_string(),
            icon_key: "gamepad".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-photon".into(),
                    name: "Photon (Phasmophobia, R.E.P.O., PEAK, VRChat)".into(),
                    enabled: true,
                    domains: vec![
                        "photonengine.io".into(),
                        "ns.exitgames.com".into(),
                        "exitgames.com".into(),
                        "photonindustries.io".into(),
                        "photonengine.com".into(),
                        "exitgamescloud.com".into(),
                        "playfabapi.com".into(),
                        "kineticgames.co.uk".into(),
                    ],
                    cidrs: vec![
                        "216.120.180.0/23".into(),
                        "80.93.214.0/24".into(),
                        "87.120.167.0/24".into(),
                        "92.223.80.0/20".into(),
                        "5.188.120.0/22".into(),
                    ],
                },
                SiteSubgroup {
                    id: "sub-steam".into(),
                    name: "Steam".into(),
                    enabled: false,
                    domains: vec![
                        "steamcommunity.com".into(),
                        "steampowered.com".into(),
                        "steamstatic.com".into(),
                        "steamcontent.com".into(),
                        "steamusercontent.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-riot".into(),
                    name: "Riot Games".into(),
                    enabled: false,
                    domains: vec![
                        "riotgames.com".into(),
                        "leagueoflegends.com".into(),
                        "valorant.com".into(),
                        "rgpub.io".into(),
                        "pvp.net".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-roblox".into(),
                    name: "Roblox".into(),
                    enabled: true,
                    domains: vec![
                        "roblox.com".into(),
                        "rbxcdn.com".into(),
                        "rbxcdn.net".into(),
                        "rbxcdn.site".into(),
                        "rbx.com".into(),
                        "rblx.com".into(),
                        "rblx.co".into(),
                        "rblx.org".into(),
                        "robloxapp.com".into(),
                        "robloxgames.com".into(),
                        "robloxlabs.com".into(),
                        "rbxlabs.com".into(),
                        "rbxinfra.net".into(),
                        "rbxtrk.com".into(),
                        "roblox-api.arkoselabs.com".into(),
                        "cdn.arkoselabs.com".into(),
                        "d1unuk07s6td74.cloudfront.net".into(),
                        "roblox-load-generator-configuration.s3.us-east-2.amazonaws.com".into(),
                        "roblox-poc.global.ssl.fastly.net".into(),
                        "robloxcorp.s.llnwi.net".into(),
                        "s3.amazonaws.com".into(),
                    ],
                    cidrs: vec![
                        "128.116.0.0/17".into(),
                        "103.140.28.0/23".into(),
                        "141.193.3.0/24".into(),
                        "205.201.62.0/24".into(),
                    ],
                },
                SiteSubgroup {
                    id: "sub-epic".into(),
                    name: "Epic Games / EAC".into(),
                    enabled: false,
                    domains: vec![
                        "epicgames.com".into(),
                        "unrealengine.com".into(),
                        "easy.ac".into(),
                        "eac-cdn.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-ea".into(),
                    name: "EA / Apex Legends".into(),
                    enabled: false,
                    domains: vec![
                        "ea.com".into(),
                        "origin.com".into(),
                        "respawn.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-blizzard".into(),
                    name: "Blizzard".into(),
                    enabled: false,
                    domains: vec!["blizzard.com".into(), "battle.net".into(), "battlenet.com".into()],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-ubisoft-faceit".into(),
                    name: "Ubisoft, Faceit и DBD".into(),
                    enabled: false,
                    domains: vec![
                        "ubisoft.com".into(),
                        "ubi.com".into(),
                        "faceit.com".into(),
                        "bhvrdbd.com".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-mods".into(),
                    name: "Minecraft и моды".into(),
                    enabled: false,
                    domains: vec![
                        "minecraft.net".into(),
                        "mojang.com".into(),
                        "nexusmods.com".into(),
                        "curseforge.com".into(),
                        "modrinth.com".into(),
                        "thunderstore.io".into(),
                    ],
                    cidrs: Vec::new(),
                },
            ],
        },
        SiteGroup {
            id: "grp-cloudflare".to_string(),
            name: "Cloudflare".to_string(),
            description: "Домены Cloudflare, 1.1.1.1 и защищённые CDN-узлы".to_string(),
            icon_key: "cloudflare".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Include,
            domains: vec![
                "cloudflare.com".into(),
                "cloudflare-dns.com".into(),
                "cloudflare-ech.com".into(),
                "cloudflareclient.com".into(),
                "cloudflareaccess.com".into(),
                "cloudflareapps.com".into(),
                "cloudflarebolt.com".into(),
                "cloudflareinsights.com".into(),
                "cloudflareok.com".into(),
                "cloudflarepartners.com".into(),
                "cloudflareportal.com".into(),
                "cloudflarepreview.com".into(),
                "cloudflareresolve.com".into(),
                "cloudflaressl.com".into(),
                "cloudflarestatus.com".into(),
                "cloudflarestorage.com".into(),
                "cloudflarestream.com".into(),
                "cloudflaretest.com".into(),
            ],
            subgroups: Vec::new(),
        },
        SiteGroup {
            id: "grp-exclude-ru".to_string(),
            name: "Российские сервисы и банки".to_string(),
            description: "Всегда работают напрямую без обхода".to_string(),
            icon_key: "shield".to_string(),
            enabled: true,
            builtin: true,
            list_kind: SiteListKind::Exclude,
            domains: Vec::new(),
            subgroups: vec![
                SiteSubgroup {
                    id: "sub-ru-banks".into(),
                    name: "Банки и госсервисы".into(),
                    enabled: true,
                    domains: vec![
                        "gosuslugi.ru".into(),
                        "sberbank.ru".into(),
                        "online.sberbank.ru".into(),
                        "tbank.ru".into(),
                        "tinkoff.ru".into(),
                        "vtb.ru".into(),
                        "alfabank.ru".into(),
                        "gazprombank.ru".into(),
                        "raiffeisen.ru".into(),
                        "nalog.gov.ru".into(),
                        "mos.ru".into(),
                        "pochta.ru".into(),
                        "rzd.ru".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-ru-services".into(),
                    name: "Яндекс, VK и маркетплейсы".into(),
                    enabled: true,
                    domains: vec![
                        "yandex.ru".into(),
                        "ya.ru".into(),
                        "yandex.net".into(),
                        "yastatic.net".into(),
                        "vk.com".into(),
                        "vk.ru".into(),
                        "vkvideo.ru".into(),
                        "userapi.com".into(),
                        "ozon.ru".into(),
                        "wildberries.ru".into(),
                        "wb.ru".into(),
                        "avito.ru".into(),
                        "mail.ru".into(),
                        "ok.ru".into(),
                        "2gis.ru".into(),
                    ],
                    cidrs: Vec::new(),
                },
                SiteSubgroup {
                    id: "sub-ru-media-isp".into(),
                    name: "Медиа и операторы связи".into(),
                    enabled: true,
                    domains: vec![
                        "kinopoisk.ru".into(),
                        "rutube.ru".into(),
                        "dzen.ru".into(),
                        "mts.ru".into(),
                        "megafon.ru".into(),
                        "beeline.ru".into(),
                        "rt.ru".into(),
                        "domru.ru".into(),
                    ],
                    cidrs: Vec::new(),
                },
            ],
        },
    ]
}

pub fn default_ip_groups() -> Vec<IpGroup> {
    vec![IpGroup {
        id: "ip-grp-local".to_string(),
        name: "Локальные сети и Loopback".to_string(),
        description: "Локальный компьютер и домашняя/корпоративная сеть всегда идут напрямую"
            .to_string(),
        icon_key: "shield".to_string(),
        enabled: true,
        builtin: true,
        list_kind: SiteListKind::Exclude,
        subgroups: vec![
            IpSubgroup {
                id: "ip-sub-loopback".to_string(),
                name: "Локальный компьютер (Loopback)".to_string(),
                cidr: "127.0.0.0/8".to_string(),
                enabled: true,
            },
            IpSubgroup {
                id: "ip-sub-lan-10".to_string(),
                name: "Локальная сеть (10.x)".to_string(),
                cidr: "10.0.0.0/8".to_string(),
                enabled: true,
            },
            IpSubgroup {
                id: "ip-sub-lan-192".to_string(),
                name: "Домашняя сеть (192.168.x)".to_string(),
                cidr: "192.168.0.0/16".to_string(),
                enabled: true,
            },
            IpSubgroup {
                id: "ip-sub-lan-172".to_string(),
                name: "Корпоративная сеть (172.16.x)".to_string(),
                cidr: "172.16.0.0/12".to_string(),
                enabled: true,
            },
        ],
    }]
}

impl AppConfig {
    pub fn is_probe_target_in_lists(&self, target: &ProbeTarget) -> bool {
        if self.filter_mode == FilterMode::AllExceptExclude {
            return true;
        }
        let Some(ref group_id) = target.list_group_id else {
            return true;
        };
        let Some(group) = self.site_groups.iter().find(|g| g.id == *group_id) else {
            return true;
        };
        if !group.enabled {
            return false;
        }
        if let Some(ref sub_id) = target.list_subgroup_id {
            if let Some(sub) = group.subgroups.iter().find(|s| s.id == *sub_id) {
                return sub.enabled;
            }
        }
        true
    }

    pub fn effective_benchmark_target_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .probe_targets
            .iter()
            .filter(|t| t.enabled && self.is_probe_target_in_lists(t))
            .map(|t| t.id.clone())
            .collect();
        ids.sort();
        ids.dedup();
        ids
    }
}

pub fn default_probe_targets() -> Vec<ProbeTarget> {
    vec![
        ProbeTarget {
            id: "probe-youtube".to_string(),
            name: "YouTube".to_string(),
            url: "https://i.ytimg.com/generate_204".to_string(),
            extra_urls: Vec::new(),
            enabled: true,
            builtin: true,
            required: true,
            list_group_id: Some("grp-youtube".to_string()),
            list_subgroup_id: Some("sub-youtube".to_string()),
        },
        ProbeTarget {
            id: "probe-google".to_string(),
            name: "Google".to_string(),
            url: "https://www.google.com/generate_204".to_string(),
            extra_urls: Vec::new(),
            enabled: true,
            builtin: true,
            required: true,
            list_group_id: Some("grp-youtube".to_string()),
            list_subgroup_id: Some("sub-google".to_string()),
        },
        ProbeTarget {
            id: "probe-discord".to_string(),
            name: "Discord".to_string(),
            url: "https://discord.com/api/v10/gateway".to_string(),
            extra_urls: vec![
                "https://cdn.discordapp.com/embed/avatars/0.png".to_string(),
                "https://gateway.discord.gg/".to_string(),
            ],
            enabled: true,
            builtin: true,
            required: true,
            list_group_id: Some("grp-discord".to_string()),
            list_subgroup_id: Some("sub-discord-core".to_string()),
        },
        ProbeTarget {
            id: "probe-cloudflare".to_string(),
            name: "Cloudflare".to_string(),
            url: "https://1.1.1.1/cdn-cgi/trace".to_string(),
            extra_urls: vec![
                "https://speed.cloudflare.com/__down?bytes=45000".to_string(),
            ],
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-cloudflare".to_string()),
            list_subgroup_id: None,
        },
        ProbeTarget {
            id: "probe-telegram".to_string(),
            name: "Telegram".to_string(),
            url: "https://telegram.org/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-telegram".to_string()),
            list_subgroup_id: Some("sub-telegram-web".to_string()),
        },
        ProbeTarget {
            id: "probe-twitch".to_string(),
            name: "Twitch".to_string(),
            url: "https://www.twitch.tv/".to_string(),
            extra_urls: vec!["https://usher.ttvnw.net/".to_string()],
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-streaming".to_string()),
            list_subgroup_id: Some("sub-twitch".to_string()),
        },
        ProbeTarget {
            id: "probe-spotify".to_string(),
            name: "Spotify".to_string(),
            url: "https://open.spotify.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-streaming".to_string()),
            list_subgroup_id: Some("sub-spotify".to_string()),
        },
        ProbeTarget {
            id: "probe-x".to_string(),
            name: "X (Twitter)".to_string(),
            url: "https://x.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-social-media".to_string()),
            list_subgroup_id: Some("sub-x".to_string()),
        },
        ProbeTarget {
            id: "probe-soundcloud".to_string(),
            name: "SoundCloud".to_string(),
            url: "https://soundcloud.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-streaming".to_string()),
            list_subgroup_id: Some("sub-soundcloud".to_string()),
        },
        ProbeTarget {
            id: "probe-steam".to_string(),
            name: "Steam".to_string(),
            url: "https://steamcommunity.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-games".to_string()),
            list_subgroup_id: Some("sub-steam".to_string()),
        },
        ProbeTarget {
            id: "probe-roblox".to_string(),
            name: "Roblox".to_string(),
            url: "https://www.roblox.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-games".to_string()),
            list_subgroup_id: Some("sub-roblox".to_string()),
        },
        ProbeTarget {
            id: "probe-photon".to_string(),
            name: "Photon".to_string(),
            url: "https://www.photonengine.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-games".to_string()),
            list_subgroup_id: Some("sub-photon".to_string()),
        },
        ProbeTarget {
            id: "probe-riot".to_string(),
            name: "Riot Games".to_string(),
            url: "https://www.riotgames.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-games".to_string()),
            list_subgroup_id: Some("sub-riot".to_string()),
        },
        ProbeTarget {
            id: "probe-epic".to_string(),
            name: "Epic Games".to_string(),
            url: "https://www.epicgames.com/".to_string(),
            extra_urls: Vec::new(),
            enabled: false,
            builtin: true,
            required: false,
            list_group_id: Some("grp-games".to_string()),
            list_subgroup_id: Some("sub-epic".to_string()),
        },
    ]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedSiteInfo {
    pub domain: String,
    pub label: String,
    pub original_url: Option<String>,
    pub related_domains: Vec<String>,
}

pub fn parse_site_input(raw: &str) -> Result<ParsedSiteInfo, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(loc("Введите ссылку или домен", "Enter a URL or domain").to_string());
    }

    let original_url = if trimmed.contains("://") || trimmed.contains('/') {
        Some(trimmed.to_string())
    } else {
        None
    };

    let mut host = trimmed;
    if let Some(idx) = host.find("://") {
        host = &host[idx + 3..];
    }
    if let Some(idx) = host.find(['/', '?', '#']) {
        host = &host[..idx];
    }
    if let Some(idx) = host.rfind('@') {
        host = &host[idx + 1..];
    }
    if let Some(idx) = host.rfind(':') {
        if !host.starts_with('[') {
            host = &host[..idx];
        }
    }

    let mut clean = host.trim().to_ascii_lowercase();
    while let Some(stripped) = clean.strip_prefix("*.") {
        clean = stripped.to_string();
    }
    while let Some(stripped) = clean.strip_prefix("www.") {
        clean = stripped.to_string();
    }
    clean = clean.trim_matches('.').to_string();

    if clean.is_empty()
        || !clean.contains('.')
        || clean.len() > 253
        || clean
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        || clean.split('.').any(|part| {
            part.is_empty() || part.starts_with('-') || part.ends_with('-') || part.len() > 63
        })
    {
        return Err(if is_english() {
            format!("Invalid domain or URL: {trimmed}")
        } else {
            format!("Некорректный домен или ссылка: {trimmed}")
        });
    }

    let (canonical, label, related) = enrich_known_site(&clean);
    Ok(ParsedSiteInfo {
        domain: canonical,
        label,
        original_url,
        related_domains: related,
    })
}

fn enrich_known_site(domain: &str) -> (String, String, Vec<String>) {
    let matches_suffix = |suffix: &str| -> bool {
        domain == suffix || domain.ends_with(&format!(".{suffix}"))
    };

    if matches_suffix("youtube.com") || matches_suffix("youtu.be") {
        return (
            "youtube.com".into(),
            "YouTube".into(),
            vec![
                "youtu.be".into(),
                "googlevideo.com".into(),
                "ytimg.com".into(),
                "ggpht.com".into(),
            ],
        );
    }
    if matches_suffix("discord.com")
        || matches_suffix("discord.gg")
        || matches_suffix("discordapp.com")
    {
        return (
            "discord.com".into(),
            "Discord".into(),
            vec![
                "discord.gg".into(),
                "discordapp.com".into(),
                "discordapp.net".into(),
                "discord.media".into(),
                "discordcdn.com".into(),
            ],
        );
    }
    if matches_suffix("instagram.com") || matches_suffix("cdninstagram.com") {
        return (
            "instagram.com".into(),
            "Instagram".into(),
            vec!["cdninstagram.com".into(), "fbcdn.net".into()],
        );
    }
    if matches_suffix("x.com") || matches_suffix("twitter.com") {
        return (
            "x.com".into(),
            "X (Twitter)".into(),
            vec!["twitter.com".into(), "twimg.com".into(), "t.co".into()],
        );
    }
    if matches_suffix("soundcloud.com") {
        return (
            "soundcloud.com".into(),
            "SoundCloud".into(),
            vec!["sndcdn.com".into()],
        );
    }
    if matches_suffix("spotify.com") {
        return (
            "spotify.com".into(),
            "Spotify".into(),
            vec![
                "scdn.co".into(),
                "pscdn.co".into(),
                "spotifycdn.com".into(),
                "spotifycdn.net".into(),
                "spoti.fi".into(),
            ],
        );
    }
    if matches_suffix("chatgpt.com") || matches_suffix("openai.com") {
        return (
            "chatgpt.com".into(),
            "ChatGPT".into(),
            vec![
                "openai.com".into(),
                "oaistatic.com".into(),
                "oaiusercontent.com".into(),
            ],
        );
    }
    if matches_suffix("claude.ai")
        || matches_suffix("claude.com")
        || matches_suffix("anthropic.com")
    {
        return (
            "claude.ai".into(),
            "Claude".into(),
            vec![
                "claude.com".into(),
                "claude.site".into(),
                "claudeusercontent.com".into(),
                "anthropic.com".into(),
            ],
        );
    }
    if matches_suffix("cursor.sh") || matches_suffix("cursor.com") {
        return (
            "cursor.sh".into(),
            "Cursor".into(),
            vec!["cursor.com".into()],
        );
    }
    if matches_suffix("twitch.tv") {
        return (
            "twitch.tv".into(),
            "Twitch".into(),
            vec!["ttvnw.net".into(), "jtvnw.net".into()],
        );
    }
    if matches_suffix("telegram.org") || matches_suffix("t.me") {
        return (
            "telegram.org".into(),
            "Telegram".into(),
            vec!["t.me".into(), "telegra.ph".into(), "telesco.pe".into()],
        );
    }
    if matches_suffix("github.com") {
        return (
            "github.com".into(),
            "GitHub".into(),
            vec!["githubusercontent.com".into(), "githubassets.com".into()],
        );
    }
    if matches_suffix("notion.so") || matches_suffix("notion.site") {
        return (
            "notion.so".into(),
            "Notion".into(),
            vec!["notion.site".into(), "notion-static.com".into()],
        );
    }
    if matches_suffix("roblox.com") {
        return (
            "roblox.com".into(),
            "Roblox".into(),
            vec![
                "rbxcdn.com".into(),
                "rbx.com".into(),
                "rblx.com".into(),
                "roblox-api.arkoselabs.com".into(),
            ],
        );
    }
    if matches_suffix("steampowered.com") || matches_suffix("steamcommunity.com") {
        return (
            "steamcommunity.com".into(),
            "Steam".into(),
            vec![
                "steampowered.com".into(),
                "steamstatic.com".into(),
                "steamcontent.com".into(),
            ],
        );
    }

    let parts: Vec<&str> = domain.split('.').collect();
    let label_base = if parts.len() >= 2 {
        parts[parts.len() - 2]
    } else {
        domain
    };
    let mut chars = label_base.chars();
    let nice_label = match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => domain.to_string(),
    };

    (domain.to_string(), nice_label, Vec::new())
}

pub fn create_user_site_entry(
    raw_input: &str,
    custom_label: Option<&str>,
    list_kind: SiteListKind,
) -> Result<UserSiteEntry, String> {
    let parsed = parse_site_input(raw_input)?;
    let label = custom_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or(parsed.label);

    Ok(UserSiteEntry {
        id: format!("site-{}", Uuid::new_v4().simple()),
        label,
        domain: parsed.domain,
        original_url: parsed.original_url,
        related_domains: parsed.related_domains,
        enabled: true,
        list_kind,
        group_id: None,
        tags: Vec::new(),
        note: String::new(),
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SiteCoverageInfo {
    pub already_in_user_sites: bool,
    pub user_site_label: Option<String>,
    pub user_site_enabled: bool,
    pub covered_by_group: Option<String>,
    #[serde(default)]
    pub covered_by_group_id: Option<String>,
    pub covered_group_enabled: bool,
    pub covered_by_source: Option<String>,
    #[serde(default)]
    pub blocked_by_adblock: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SitePreviewResponse {
    pub domain: String,
    pub label: String,
    pub original_url: Option<String>,
    pub related_domains: Vec<String>,
    pub coverage: SiteCoverageInfo,
}

fn domain_matches_rule(candidate: &str, rule_domain: &str) -> bool {
    let r = rule_domain
        .trim()
        .to_ascii_lowercase();
    let r = r.strip_prefix("*.").unwrap_or(&r).trim_matches('.');
    if r.is_empty() {
        return false;
    }
    candidate == r || candidate.ends_with(&format!(".{r}"))
}

pub fn find_domain_coverage(
    cfg: &AppConfig,
    raw_domain: &str,
    list_kind: SiteListKind,
) -> SiteCoverageInfo {
    let mut info = SiteCoverageInfo::default();
    let cand = raw_domain.trim().to_ascii_lowercase();
    let cand = cand.strip_prefix("*.").unwrap_or(&cand).trim_matches('.');
    if cand.is_empty() {
        return info;
    }

    for site in &cfg.user_sites {
        if site.list_kind != list_kind {
            continue;
        }
        let matches = domain_matches_rule(cand, &site.domain)
            || site
                .related_domains
                .iter()
                .any(|d| domain_matches_rule(cand, d));
        if matches {
            info.already_in_user_sites = true;
            info.user_site_label = Some(site.label.clone());
            info.user_site_enabled = site.enabled && cfg.is_user_site_group_enabled(site);
            break;
        }
    }

    let mut disabled_group_match: Option<(String, String)> = None;
    for group in &cfg.site_groups {
        if group.list_kind != list_kind {
            continue;
        }
        let in_root = group.domains.iter().any(|d| domain_matches_rule(cand, d));
        let mut matched_sub_enabled = false;
        let mut matched_sub_any = false;
        for sub in &group.subgroups {
            if sub.domains.iter().any(|d| domain_matches_rule(cand, d)) {
                matched_sub_any = true;
                if sub.enabled {
                    matched_sub_enabled = true;
                }
            }
        }
        if in_root || matched_sub_any {
            let effective_enabled = group.enabled && (in_root || matched_sub_enabled);
            if effective_enabled {
                info.covered_by_group = Some(group.name.clone());
                info.covered_by_group_id = Some(group.id.clone());
                info.covered_group_enabled = true;
                break;
            } else if disabled_group_match.is_none() {
                disabled_group_match = Some((group.name.clone(), group.id.clone()));
            }
        }
    }
    if info.covered_by_group.is_none() {
        if let Some((name, gid)) = disabled_group_match {
            info.covered_by_group = Some(name);
            info.covered_by_group_id = Some(gid);
            info.covered_group_enabled = false;
        }
    }

    for src in &cfg.sources {
        if !src.enabled {
            continue;
        }
        if src.effective_list_kind() != list_kind {
            continue;
        }
        let matched = if !src.cached_domains.is_empty() {
            src.cached_domains
                .iter()
                .any(|d| domain_matches_rule(cand, d))
        } else {
            let cached = crate::sources::load_external_source_cache_arc(&src.id);
            cached.domains.iter().any(|d| domain_matches_rule(cand, d))
        };
        if matched {
            info.covered_by_source = Some(src.name.clone());
            break;
        }
    }

    if list_kind == SiteListKind::Include && cfg.adblock_enabled {
        let ab = find_adblock_domain_coverage(cfg, cand, false);
        if ab.already_in_user_rules && ab.user_rule_enabled {
            info.blocked_by_adblock =
                Some(loc("Мои правила антирекламы", "My AdBlock Rules").to_string());
        } else if ab.covered_group_enabled {
            info.blocked_by_adblock = ab.covered_by_group;
        } else if ab.covered_by_source.is_some() {
            info.blocked_by_adblock = ab.covered_by_source;
        }
    }

    info
}

pub fn find_adblock_domain_coverage(
    cfg: &AppConfig,
    raw_domain: &str,
    allow: bool,
) -> AdBlockCoverageInfo {
    let mut info = AdBlockCoverageInfo::default();
    let cand = raw_domain.trim().to_ascii_lowercase();
    let cand = cand.strip_prefix("*.").unwrap_or(&cand).trim_matches('.');
    if cand.is_empty() {
        return info;
    }

    for rule in &cfg.adblock_user_rules {
        if rule.allow == allow && domain_matches_rule(cand, &rule.domain) {
            info.already_in_user_rules = true;
            info.user_rule_allow = rule.allow;
            info.user_rule_enabled = rule.enabled;
            break;
        }
    }

    if !allow {
        let mut disabled_group: Option<(String, String)> = None;
        for group in &cfg.adblock_groups {
            if group.domains.iter().any(|d| domain_matches_rule(cand, d)) {
                if group.enabled {
                    info.covered_by_group = Some(group.name.clone());
                    info.covered_by_group_id = Some(group.id.clone());
                    info.covered_group_enabled = true;
                    break;
                } else if disabled_group.is_none() {
                    disabled_group = Some((group.name.clone(), group.id.clone()));
                }
            }
        }
        if info.covered_by_group.is_none() {
            if let Some((name, gid)) = disabled_group {
                info.covered_by_group = Some(name);
                info.covered_by_group_id = Some(gid);
                info.covered_group_enabled = false;
            }
        }

        for src in &cfg.adblock_sources {
            if !src.enabled {
                continue;
            }
            let matched = if !src.cached_domains.is_empty() {
                src.cached_domains
                    .iter()
                    .any(|d| domain_matches_rule(cand, d))
            } else {
                let cached = crate::sources::load_adblock_source_cache_arc(&src.id);
                cached.iter().any(|d| domain_matches_rule(cand, d))
            };
            if matched {
                info.covered_by_source = Some(src.name.clone());
                break;
            }
        }

        info.covered_by_bypass = find_domain_coverage_only_bypass(cfg, cand);
    }

    info
}

fn find_domain_coverage_only_bypass(cfg: &AppConfig, cand: &str) -> Option<String> {
    if cfg.user_include_enabled {
        for site in &cfg.user_sites {
            if site.list_kind == SiteListKind::Include
                && cfg.is_user_site_effectively_enabled(site)
                && (domain_matches_rule(cand, &site.domain)
                    || site
                        .related_domains
                        .iter()
                        .any(|d| domain_matches_rule(cand, d)))
            {
                return Some(site.label.clone());
            }
        }
    }
    for group in &cfg.site_groups {
        if group.list_kind != SiteListKind::Include || !group.enabled {
            continue;
        }
        if group.domains.iter().any(|d| domain_matches_rule(cand, d)) {
            return Some(group.name.clone());
        }
        for sub in &group.subgroups {
            if sub.enabled && sub.domains.iter().any(|d| domain_matches_rule(cand, d)) {
                return Some(format!("{} / {}", group.name, sub.name));
            }
        }
    }
    None
}

pub fn parse_exact_domain(raw: &str) -> Result<String, String> {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>' | ',' | ';'));
    if trimmed.is_empty() || trimmed.contains('<') || trimmed.contains('>') {
        return Err(loc("Введите корректный домен", "Enter a valid domain").to_string());
    }

    let mut host = trimmed;
    if let Some(idx) = host.find("://") {
        host = &host[idx + 3..];
    }
    if let Some(idx) = host.find(['/', '?', '#']) {
        host = &host[..idx];
    }
    if let Some(idx) = host.rfind('@') {
        host = &host[idx + 1..];
    }
    if let Some(idx) = host.rfind(':') {
        if !host.starts_with('[') {
            host = &host[..idx];
        }
    }

    let mut clean = host.trim().to_ascii_lowercase();
    while let Some(stripped) = clean.strip_prefix("*.") {
        clean = stripped.to_string();
    }
    clean = clean.trim_matches('.').to_string();

    if clean.is_empty()
        || !clean.contains('.')
        || clean.len() > 253
        || clean
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
        || clean.split('.').any(|part| {
            part.is_empty() || part.starts_with('-') || part.ends_with('-') || part.len() > 63
        })
    {
        return Err(if is_english() {
            format!("Invalid domain: {trimmed}")
        } else {
            format!("Некорректный домен: {trimmed}")
        });
    }

    Ok(clean)
}

pub fn parse_bulk_exact_domains(raw: &str) -> (Vec<String>, usize) {
    let mut valid = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut invalid = 0usize;

    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() || stripped.starts_with("//") || stripped.starts_with('!') {
            continue;
        }
        for segment in stripped.split([',', ';']) {
            let seg = segment.trim();
            if seg.is_empty() {
                continue;
            }
            let tokens: Vec<&str> = seg.split_whitespace().collect();
            let candidates: Vec<&str> = if tokens.len() >= 2
                && matches!(tokens[0], "0.0.0.0" | "127.0.0.1" | "::" | "::1")
            {
                tokens[1..].to_vec()
            } else {
                tokens
            };
            for tok in candidates {
                let mut t = tok.trim_matches(|c| matches!(c, '"' | '\'' | '<' | '>'));
                if let Some(rest) = t.strip_prefix("||") {
                    t = rest.split(['^', '$']).next().unwrap_or("").trim();
                }
                if t.is_empty() {
                    continue;
                }
                match parse_exact_domain(t) {
                    Ok(domain) => {
                        if seen.insert(domain.clone()) {
                            valid.push(domain);
                        }
                    }
                    Err(_) => {
                        invalid += 1;
                    }
                }
            }
        }
    }

    (valid, invalid)
}

pub fn parse_bulk_site_inputs(raw: &str) -> (Vec<ParsedSiteInfo>, usize) {
    let mut valid = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut invalid = 0usize;

    for line in raw.lines() {
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() || stripped.starts_with("//") {
            continue;
        }
        for segment in stripped.split([',', ';']) {
            let seg = segment.trim();
            if seg.is_empty() {
                continue;
            }
            let tokens: Vec<&str> = seg.split_whitespace().collect();
            let candidates: Vec<&str> = if tokens.len() >= 2
                && (tokens[0] == "0.0.0.0" || tokens[0] == "127.0.0.1" || tokens[0] == "::1")
            {
                tokens[1..].to_vec()
            } else {
                tokens
            };
            for tok in candidates {
                let t = tok.trim_matches(|c| c == '"' || c == '\'' || c == '<' || c == '>');
                if t.is_empty() {
                    continue;
                }
                match parse_site_input(t) {
                    Ok(info) => {
                        if seen.insert(info.domain.clone()) {
                            valid.push(info);
                        }
                    }
                    Err(_) => {
                        invalid += 1;
                    }
                }
            }
        }
    }

    (valid, invalid)
}

pub fn get_config_path() -> PathBuf {
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(dir) = exe_path.parent() {
            let portable = dir.join("settings.json");
            if portable.exists() {
                return portable;
            }
        }
    }
    get_app_data_dir().join("settings.json")
}

pub fn load_config() -> AppConfig {
    let path = get_config_path();
    let mut cfg = if path.exists() {
        fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<AppConfig>(&raw).ok())
            .unwrap_or_default()
    } else {
        AppConfig::default()
    };

    ensure_builtin_defaults(&mut cfg);
    if cfg.sync_with_hub && !crate::ecosystem::is_foidy_hub_installed() {
        cfg.sync_with_hub = false;
        let _ = save_config(&cfg);
    }
    apply_hub_sync(&mut cfg);

    for src in &mut cfg.sources {
        if !src.cached_domains.is_empty() || !src.cached_cidrs.is_empty() {
            src.domain_count = src.cached_domains.len();
            src.cidr_count = src.cached_cidrs.len();
            crate::sources::save_external_source_cache(
                &src.id,
                &src.cached_domains,
                &src.cached_cidrs,
            );
            src.cached_domains.clear();
            src.cached_cidrs.clear();
        } else if src.domain_count == 0 && src.cidr_count == 0 && src.item_count > 0 {
            let cached = crate::sources::load_external_source_cache_arc(&src.id);
            src.domain_count = cached.domains.len();
            src.cidr_count = cached.cidrs.len();
        }
    }

    cfg
}

pub fn apply_hub_sync(cfg: &mut AppConfig) {
    let snap = read_hub_snapshot();
    if cfg.sync_with_hub && snap.hub_installed {
        if let Some(t) = snap.theme {
            cfg.theme = normalize_theme(&t);
        } else {
            cfg.theme = normalize_theme(&cfg.theme);
        }
        if let Some(m) = snap.theme_mode {
            cfg.theme_mode = normalize_theme_mode(&m);
        } else {
            cfg.theme_mode = normalize_theme_mode(&cfg.theme_mode);
        }
        if let Some(l) = snap.language {
            cfg.language = normalize_language(&l);
        } else {
            cfg.language = normalize_language(&cfg.language);
        }
        if let Some(hc) = snap.high_contrast {
            cfg.high_contrast = hc;
        }
        if let Some(rm) = snap.reduce_motion {
            cfg.reduce_motion = rm;
        }
    } else {
        cfg.theme = normalize_theme(&cfg.theme);
        cfg.theme_mode = normalize_theme_mode(&cfg.theme_mode);
        cfg.language = normalize_language(&cfg.language);
    }
    set_current_language(&cfg.language);
}

pub(crate) fn ensure_builtin_defaults(cfg: &mut AppConfig) {
    let tuning_outdated = !cfg.first_run_tuned;

    let preserved: Vec<StrategyProfile> = if tuning_outdated {
        Vec::new()
    } else {
        cfg.strategies
            .iter()
            .filter(|s| !s.builtin && s.auto_generated)
            .cloned()
            .collect()
    };

    let builtin_ref = default_strategies();
    let mut fresh = builtin_ref.clone();
    for old in &cfg.strategies {
        if let Some(target) = fresh.iter_mut().find(|s| s.id == old.id) {
            target.route_overrides =
                sanitize_route_overrides(&target.id, &old.route_overrides, &builtin_ref);
            if !tuning_outdated {
                target.last_score = old.last_score;
                target.last_latency_ms = old.last_latency_ms;
                target.service_results = sanitize_service_results(&old.service_results);
                if target.id == "ow-autottl" && old.tspu_hop_ttl.is_some() {
                    target.tspu_hop_ttl = old.tspu_hop_ttl;
                    target.fake_ttl = old.fake_ttl;
                    target.auto_ttl_delta = old.auto_ttl_delta;
                }
            }
        }
    }
    for mut extra in preserved {
        extra.route_overrides =
            sanitize_route_overrides(&extra.id, &extra.route_overrides, &builtin_ref);
        extra.service_results = sanitize_service_results(&extra.service_results);
        if extra.id == "ow-auto-isp" {
            if cfg.language == "en" {
                extra.name = "Auto-profile (my ISP)".to_string();
                extra.description = "Automatically tuned for your ISP".to_string();
            } else {
                extra.name = "Авто-профиль (мой провайдер)".to_string();
                extra.description = "Автоматически подобран для вашего провайдера".to_string();
            }
        }
        if !fresh.iter().any(|s| s.id == extra.id) {
            fresh.insert(0, extra);
        }
    }
    cfg.strategies = fresh;

    if !cfg
        .strategies
        .iter()
        .any(|s| s.id == cfg.active_strategy_id)
    {
        if let Some(first) = cfg.strategies.first() {
            cfg.active_strategy_id = first.id.clone();
        }
    }
    let defaults_groups = default_site_groups();
    let mut merged_groups = Vec::with_capacity(defaults_groups.len());
    for mut def_g in defaults_groups {
        if let Some(old_g) = cfg.site_groups.iter().find(|g| g.id == def_g.id) {
            def_g.enabled = old_g.enabled;
            for def_sub in &mut def_g.subgroups {
                if let Some(old_sub) = old_g.subgroups.iter().find(|s| s.id == def_sub.id) {
                    def_sub.enabled = old_sub.enabled;
                }
            }
        }
        merged_groups.push(def_g);
    }
    for custom_g in &cfg.site_groups {
        if !custom_g.builtin && !merged_groups.iter().any(|g| g.id == custom_g.id) {
            merged_groups.push(custom_g.clone());
        }
    }
    cfg.site_groups = merged_groups;

    let defaults_ip_groups = default_ip_groups();
    let mut merged_ip_groups = Vec::with_capacity(defaults_ip_groups.len());
    for mut def_g in defaults_ip_groups {
        if let Some(old_g) = cfg.ip_groups.iter().find(|g| g.id == def_g.id) {
            def_g.enabled = old_g.enabled;
            for def_sub in &mut def_g.subgroups {
                if let Some(old_sub) = old_g.subgroups.iter().find(|s| s.id == def_sub.id) {
                    def_sub.enabled = old_sub.enabled;
                }
            }
        }
        merged_ip_groups.push(def_g);
    }
    for custom_g in &cfg.ip_groups {
        if !custom_g.builtin && !merged_ip_groups.iter().any(|g| g.id == custom_g.id) {
            merged_ip_groups.push(custom_g.clone());
        }
    }
    cfg.ip_groups = merged_ip_groups;

    const LEGACY_LOCAL_IP_MAP: [(&str, &str); 4] = [
        ("ip-ex-local-1", "ip-sub-loopback"),
        ("ip-ex-local-2", "ip-sub-lan-10"),
        ("ip-ex-local-3", "ip-sub-lan-192"),
        ("ip-ex-local-4", "ip-sub-lan-172"),
    ];
    let has_legacy_local_ips = cfg
        .ip_rules
        .iter()
        .any(|r| LEGACY_LOCAL_IP_MAP.iter().any(|(legacy_id, _)| r.id == *legacy_id));
    if has_legacy_local_ips {
        if let Some(local_grp) = cfg.ip_groups.iter_mut().find(|g| g.id == "ip-grp-local") {
            let mut matched_any = false;
            let mut any_enabled = false;
            for (legacy_id, sub_id) in LEGACY_LOCAL_IP_MAP {
                if let Some(legacy_rule) = cfg.ip_rules.iter().find(|r| r.id == legacy_id) {
                    matched_any = true;
                    if legacy_rule.enabled {
                        any_enabled = true;
                    }
                    if let Some(sub) = local_grp.subgroups.iter_mut().find(|s| s.id == sub_id) {
                        sub.enabled = legacy_rule.enabled;
                    }
                }
            }
            if matched_any && !any_enabled {
                local_grp.enabled = false;
            }
        }
        cfg.ip_rules
            .retain(|r| !LEGACY_LOCAL_IP_MAP.iter().any(|(legacy_id, _)| r.id == *legacy_id));
    }

    let default_probes = default_probe_targets();
    let mut merged_probes = Vec::with_capacity(default_probes.len() + cfg.probe_targets.len());
    for mut def_p in default_probes {
        if def_p.required {
            def_p.enabled = true;
        } else if cfg.probe_targets_customized {
            if let Some(old_p) = cfg.probe_targets.iter().find(|p| p.id == def_p.id) {
                def_p.enabled = old_p.enabled;
            }
        }
        merged_probes.push(def_p);
    }
    for custom_p in &cfg.probe_targets {
        if !custom_p.builtin && !merged_probes.iter().any(|p| p.id == custom_p.id) {
            merged_probes.push(custom_p.clone());
        }
    }
    cfg.probe_targets = merged_probes;

    let defaults_ab = default_adblock_groups();
    let mut merged_ab = Vec::with_capacity(defaults_ab.len());
    for mut def_g in defaults_ab {
        if let Some(old_g) = cfg.adblock_groups.iter().find(|g| g.id == def_g.id) {
            def_g.enabled = old_g.enabled;
        }
        merged_ab.push(def_g);
    }
    for custom_g in &cfg.adblock_groups {
        if !custom_g.builtin && !merged_ab.iter().any(|g| g.id == custom_g.id) {
            merged_ab.push(custom_g.clone());
        }
    }
    cfg.adblock_groups = merged_ab;

    if !matches!(
        cfg.doh_provider.as_str(),
        "google" | "auto" | "cloudflare" | "quad9" | "adguard"
    ) {
        cfg.doh_provider = default_doh_provider();
    }
    if !matches!(cfg.auto_sync_sources.as_str(), "manual" | "on_startup") {
        cfg.auto_sync_sources = default_auto_sync_sources();
    }
    sanitize_user_settings(cfg);

    // Normalize user site groups (cap per list_kind so dropdowns stay clean)
    let mut seen_group_ids = std::collections::HashSet::new();
    let mut include_grp_count = 0usize;
    let mut exclude_grp_count = 0usize;
    cfg.user_site_groups.retain_mut(|g| {
        g.name = g.name.trim().to_string();
        if g.name.is_empty() {
            return false;
        }
        if g.id.trim().is_empty() {
            g.id = format!("ugrp-{}", Uuid::new_v4().simple());
        }
        if !seen_group_ids.insert(g.id.clone()) {
            return false;
        }
        let counter = match g.list_kind {
            SiteListKind::Include => &mut include_grp_count,
            SiteListKind::Exclude => &mut exclude_grp_count,
        };
        if *counter >= MAX_USER_SITE_GROUPS_PER_KIND {
            return false;
        }
        *counter += 1;
        g.color = normalize_user_group_color(&g.color);
        g.icon_key = normalize_user_group_icon(&g.icon_key);
        true
    });

    // One-time seamless migration: legacy user_sites.tags -> user_site_groups
    let mut migrated_color_idx = cfg.user_site_groups.len();
    for site in &mut cfg.user_sites {
        if site.group_id.is_none() {
            if let Some(first_tag) = site
                .tags
                .iter()
                .map(|t| t.trim())
                .find(|t| !t.is_empty())
                .map(ToString::to_string)
            {
                let tag_lower = first_tag.to_lowercase();
                if let Some(existing) = cfg
                    .user_site_groups
                    .iter()
                    .find(|g| g.list_kind == site.list_kind && g.name.to_lowercase() == tag_lower)
                {
                    site.group_id = Some(existing.id.clone());
                } else {
                    let kind_count = cfg
                        .user_site_groups
                        .iter()
                        .filter(|g| g.list_kind == site.list_kind)
                        .count();
                    if kind_count < MAX_USER_SITE_GROUPS_PER_KIND {
                        let (preset_color, preset_icon) = match tag_lower.as_str() {
                            "работа" | "work" => ("indigo", "work"),
                            "учёба" | "учеба" | "study" => ("teal", "study"),
                            "игры" | "games" => ("amber", "games"),
                            "медиа" | "media" => ("pink", "media"),
                            _ => (
                                USER_GROUP_COLORS[migrated_color_idx % USER_GROUP_COLORS.len()],
                                "folder",
                            ),
                        };
                        migrated_color_idx += 1;
                        let new_id = format!("ugrp-{}", Uuid::new_v4().simple());
                        cfg.user_site_groups.push(UserSiteGroup {
                            id: new_id.clone(),
                            name: first_tag,
                            color: preset_color.to_string(),
                            icon_key: preset_icon.to_string(),
                            enabled: true,
                            list_kind: site.list_kind,
                        });
                        site.group_id = Some(new_id);
                    }
                }
            }
        }
        site.tags.clear();
    }

    // Clear any stale or cross-kind group_id references
    for site in &mut cfg.user_sites {
        if let Some(gid) = site.group_id.as_deref() {
            let valid = cfg
                .user_site_groups
                .iter()
                .any(|g| g.id == gid && g.list_kind == site.list_kind);
            if !valid {
                site.group_id = None;
            }
        }
    }
}

fn is_valid_game_port_spec(spec: &str) -> bool {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for part in trimmed.split([',', ';']) {
        let token = part.trim();
        if token.is_empty() {
            return false;
        }
        if let Some((a, b)) = token.split_once('-') {
            let Ok(start) = a.trim().parse::<u16>() else {
                return false;
            };
            let Ok(end) = b.trim().parse::<u16>() else {
                return false;
            };
            if start == 0 || end == 0 || start > end {
                return false;
            }
        } else {
            let Ok(port) = token.parse::<u16>() else {
                return false;
            };
            if port == 0 {
                return false;
            }
        }
        count += 1;
    }
    count > 0
}

pub fn sanitize_user_settings(cfg: &mut AppConfig) {
    if cfg.tg_proxy_port < 1024 {
        cfg.tg_proxy_port = default_tg_proxy_port();
    }
    let trimmed_ports = cfg.game_filter_ports.trim();
    if !is_valid_game_port_spec(trimmed_ports) {
        cfg.game_filter_ports = "1024-65535".to_string();
    } else if trimmed_ports.len() != cfg.game_filter_ports.len() {
        cfg.game_filter_ports = trimmed_ports.to_string();
    }
    if !matches!(
        cfg.doh_provider.as_str(),
        "auto" | "google" | "cloudflare" | "quad9" | "adguard"
    ) {
        cfg.doh_provider = default_doh_provider();
    }
    if !matches!(cfg.auto_sync_sources.as_str(), "manual" | "on_startup") {
        cfg.auto_sync_sources = default_auto_sync_sources();
    }
    if cfg.sync_with_hub && !crate::ecosystem::is_foidy_hub_installed() {
        cfg.sync_with_hub = false;
    }
    let tray_mode = cfg.resolved_start_in_tray_mode();
    cfg.start_in_tray_mode = Some(tray_mode);
    cfg.start_minimized =
        cfg.close_action == CloseAction::MinimizeToTray && tray_mode == StartInTrayMode::Always;
}

impl AppConfig {
    #[inline]
    pub fn resolved_start_in_tray_mode(&self) -> StartInTrayMode {
        self.start_in_tray_mode.unwrap_or(if self.start_minimized {
            StartInTrayMode::Always
        } else {
            StartInTrayMode::Autostart
        })
    }
}

pub fn save_config(cfg: &AppConfig) -> Result<(), String> {
    let mut to_save = cfg.clone();
    apply_hub_sync(&mut to_save);

    let path = get_config_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            if is_english() {
                format!("Failed to create settings folder: {e}")
            } else {
                format!("Не удалось создать папку настроек: {e}")
            }
        })?;
    }

    let serialized = serde_json::to_string_pretty(&to_save).map_err(|e| {
        if is_english() {
            format!("Failed to serialize settings: {e}")
        } else {
            format!("Ошибка сериализации настроек: {e}")
        }
    })?;

    let tmp_path = path.with_extension("json.tmp");
    fs::write(&tmp_path, serialized.as_bytes()).map_err(|e| {
        if is_english() {
            format!("Failed to write temporary settings file: {e}")
        } else {
            format!("Не удалось записать временный файл настроек: {e}")
        }
    })?;

    if fs::rename(&tmp_path, &path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        fs::write(&path, serialized.as_bytes()).map_err(|e| {
            if is_english() {
                format!("Failed to save settings: {e}")
            } else {
                format!("Не удалось сохранить настройки: {e}")
            }
        })?;
    }

    Ok(())
}

pub const PROFILE_BACKUP_APP_ID: &str = "Foidy OpenWay";
pub const PROFILE_BACKUP_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileBackup {
    pub app: String,
    #[serde(default = "default_profile_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub app_version: String,
    #[serde(default)]
    pub exported_at: String,
    pub config: AppConfig,
}

fn default_profile_schema_version() -> u32 {
    PROFILE_BACKUP_SCHEMA_VERSION
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub user_sites: usize,
    pub ip_rules: usize,
    pub sources: usize,
    pub adblock_rules: usize,
    pub adblock_sources: usize,
}

pub fn summarize_profile(cfg: &AppConfig) -> ProfileSummary {
    ProfileSummary {
        user_sites: cfg.user_sites.len(),
        ip_rules: cfg.ip_rules.len(),
        sources: cfg.sources.len(),
        adblock_rules: cfg.adblock_user_rules.len(),
        adblock_sources: cfg.adblock_sources.len(),
    }
}

pub fn build_profile_backup(cfg: &AppConfig) -> ProfileBackup {
    let mut exported_cfg = cfg.clone();
    // Do not transfer device-local Cloudflare ToS consent to another machine
    exported_cfg.warp_tos_accepted = false;
    ProfileBackup {
        app: PROFILE_BACKUP_APP_ID.to_string(),
        schema_version: PROFILE_BACKUP_SCHEMA_VERSION,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        exported_at: chrono::Local::now().to_rfc3339(),
        config: exported_cfg,
    }
}

pub struct ParsedProfileBackup {
    pub app_version: Option<String>,
    pub exported_at: Option<String>,
    pub config: AppConfig,
    pub summary: ProfileSummary,
}

pub fn parse_profile_backup_json(raw: &str) -> Result<ParsedProfileBackup, String> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(loc(
            "Файл профиля пуст",
            "Profile file is empty",
        )
        .to_string());
    }

    let val: serde_json::Value = serde_json::from_str(trimmed).map_err(|_| {
        loc(
            "Файл повреждён или не является корректным JSON",
            "File is corrupted or not valid JSON",
        )
        .to_string()
    })?;

    let obj = val.as_object().ok_or_else(|| {
        loc(
            "Неверный формат файла профиля Foidy OpenWay",
            "Invalid Foidy OpenWay profile file format",
        )
        .to_string()
    })?;

    let (mut cfg, app_version, exported_at) = if let Some(cfg_val) = obj.get("config") {
        if let Some(app_name) = obj.get("app").and_then(|v| v.as_str()) {
            let low = app_name.to_ascii_lowercase();
            if !low.contains("openway") {
                return Err(loc(
                    "Этот файл создан другой программой и не подходит для Foidy OpenWay",
                    "This file belongs to a different application and cannot be imported into Foidy OpenWay",
                )
                .to_string());
            }
        }
        if !cfg_val.is_object() {
            return Err(loc(
                "Раздел настроек в файле профиля повреждён",
                "Settings section in the profile file is corrupted",
            )
            .to_string());
        }
        let parsed: AppConfig = serde_json::from_value(cfg_val.clone()).map_err(|_| {
            loc(
                "Не удалось прочитать настройки из файла профиля",
                "Failed to read settings from the profile file",
            )
            .to_string()
        })?;
        let ver = obj
            .get("app_version")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string());
        let exp = obj
            .get("exported_at")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().to_string());
        (parsed, ver, exp)
    } else {
        // Fallback: allow importing a raw OpenWay config.json directly if recognizable keys exist
        let has_known_key = obj.contains_key("active_strategy_id")
            || obj.contains_key("site_groups")
            || obj.contains_key("user_sites")
            || obj.contains_key("filter_mode")
            || obj.contains_key("quic_mode")
            || obj.contains_key("adblock_groups");
        if !has_known_key {
            return Err(loc(
                "Выбранный файл не является профилем Foidy OpenWay",
                "Selected file is not a Foidy OpenWay profile",
            )
            .to_string());
        }
        let parsed: AppConfig = serde_json::from_value(val).map_err(|_| {
            loc(
                "Не удалось прочитать настройки из файла профиля",
                "Failed to read settings from the profile file",
            )
            .to_string()
        })?;
        (parsed, None, None)
    };

    ensure_builtin_defaults(&mut cfg);
    cfg.onboarding_completed = true;
    cfg.auto_sync_sources = "manual".to_string();
    cfg.tg_proxy_port = cfg.tg_proxy_port.clamp(1024, 65535);
    if cfg.game_filter_ports.trim().is_empty() {
        cfg.game_filter_ports = "1024-65535".to_string();
    }
    cfg.sources
        .retain(|s| crate::sources::is_safe_remote_url(&s.url));
    cfg.sources.truncate(100);
    cfg.adblock_sources
        .retain(|s| crate::sources::is_safe_remote_url(&s.url));
    cfg.adblock_sources.truncate(100);
    cfg.hosts_sources
        .retain(|s| crate::sources::is_safe_remote_url(&s.url));
    cfg.hosts_sources.truncate(50);
    for src in &mut cfg.hosts_sources {
        src.sections.truncate(200);
        for sec in &mut src.sections {
            sec.entries.retain(|e| {
                e.ip.trim()
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| !crate::hosts::is_sinkhole_or_non_routable_ip(ip))
                    && crate::hosts::normalize_hosts_domain(&e.domain)
                        .is_some_and(|d| !crate::engine::matcher::is_protected_update_domain(&d))
            });
            sec.entries.truncate(4000);
        }
    }
    cfg.hosts_custom_entries.retain(|e| {
        crate::hosts::validate_and_sanitize_custom_entry(&e.ip, &e.domain, &e.comment).is_ok()
    });
    cfg.hosts_custom_entries.truncate(2000);
    cfg.probe_targets
        .retain(|p| p.builtin || crate::sources::is_safe_remote_url(&p.url));
    for pt in &mut cfg.probe_targets {
        if !pt.builtin {
            pt.extra_urls
                .retain(|u| crate::sources::is_safe_remote_url(u));
            pt.extra_urls.truncate(8);
        }
    }
    cfg.probe_targets.truncate(100);
    cfg.user_sites.truncate(5000);
    cfg.user_site_groups.truncate(200);
    for strat in &mut cfg.strategies {
        strat.split_positions.truncate(16);
    }
    let summary = summarize_profile(&cfg);

    Ok(ParsedProfileBackup {
        app_version,
        exported_at,
        config: cfg,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_youtube_url() {
        let info = parse_site_input("https://www.youtube.com/watch?v=example1234&t=12s")
            .expect("should parse");
        assert_eq!(info.domain, "youtube.com");
        assert_eq!(info.label, "YouTube");
        assert!(info.related_domains.iter().any(|d| d == "googlevideo.com"));
    }

    #[test]
    fn parses_wildcard_and_port() {
        let info = parse_site_input("https://*.sub.example.org:8443/path?a=1#frag")
            .expect("should parse");
        assert_eq!(info.domain, "sub.example.org");
        assert_eq!(info.label, "Example");
    }

    #[test]
    fn rejects_invalid_input() {
        assert!(parse_site_input("").is_err());
        assert!(parse_site_input("not a domain").is_err());
        assert!(parse_site_input("localhost").is_err());
    }

    #[test]
    fn detects_duplicate_coverage_in_builtin_groups() {
        let cfg = AppConfig::default();
        let yt = find_domain_coverage(&cfg, "youtu.be", SiteListKind::Include);
        assert!(yt.covered_by_group.is_some());
        assert!(yt.covered_group_enabled);

        let sub = find_domain_coverage(&cfg, "m.youtube.com", SiteListKind::Include);
        assert!(sub.covered_by_group.is_some());
        assert!(sub.covered_group_enabled);

        let bank = find_domain_coverage(&cfg, "online.sberbank.ru", SiteListKind::Exclude);
        assert!(bank.covered_by_group.is_some());
        assert!(bank.covered_group_enabled);

        let unknown = find_domain_coverage(&cfg, "my-custom-app.example", SiteListKind::Include);
        assert!(unknown.covered_by_group.is_none());
        assert!(!unknown.already_in_user_sites);
    }

    #[test]
    fn parses_bulk_text_imports() {
        let raw = "# comment\nhttps://notion.so/page\n0.0.0.0 example.org\nfigma.com, linear.app\nnot-a-domain\nnotion.so";
        let (items, invalid) = parse_bulk_site_inputs(raw);
        let domains: Vec<&str> = items.iter().map(|i| i.domain.as_str()).collect();
        assert_eq!(domains, vec!["notion.so", "example.org", "figma.com", "linear.app"]);
        assert_eq!(invalid, 1);
    }

    #[test]
    fn probe_targets_respect_required_and_list_enablement() {
        let mut cfg = AppConfig::default();
        assert_eq!(
            cfg.effective_benchmark_target_ids(),
            vec![
                "probe-discord",
                "probe-google",
                "probe-youtube",
            ]
        );

        cfg.probe_targets
            .iter_mut()
            .find(|p| p.id == "probe-steam")
            .unwrap()
            .enabled = true;
        assert!(!cfg
            .effective_benchmark_target_ids()
            .iter()
            .any(|id| id == "probe-steam"));

        cfg.site_groups
            .iter_mut()
            .find(|g| g.id == "grp-games")
            .unwrap()
            .subgroups
            .iter_mut()
            .find(|s| s.id == "sub-steam")
            .unwrap()
            .enabled = true;
        assert!(cfg
            .effective_benchmark_target_ids()
            .iter()
            .any(|id| id == "probe-steam"));

        cfg.site_groups
            .iter_mut()
            .find(|g| g.id == "grp-games")
            .unwrap()
            .enabled = false;
        assert!(!cfg
            .effective_benchmark_target_ids()
            .iter()
            .any(|id| id == "probe-steam"));

        cfg.site_groups
            .iter_mut()
            .find(|g| g.id == "grp-games")
            .unwrap()
            .enabled = true;
        cfg.site_groups
            .iter_mut()
            .find(|g| g.id == "grp-games")
            .unwrap()
            .subgroups
            .iter_mut()
            .find(|s| s.id == "sub-steam")
            .unwrap()
            .enabled = false;
        assert!(!cfg
            .effective_benchmark_target_ids()
            .iter()
            .any(|id| id == "probe-steam"));

        cfg.filter_mode = FilterMode::AllExceptExclude;
        assert!(cfg
            .effective_benchmark_target_ids()
            .iter()
            .any(|id| id == "probe-steam"));
    }

    #[test]
    fn profile_backup_roundtrip_and_validation() {
        let mut cfg = AppConfig {
            theme: "purple".to_string(),
            youtube_ws_enabled: true,
            tg_proxy_port: 1090,
            ..AppConfig::default()
        };
        cfg.user_sites.push(UserSiteEntry {
            id: "u1".to_string(),
            label: "Example".to_string(),
            domain: "example.com".to_string(),
            original_url: None,
            related_domains: vec![],
            enabled: true,
            list_kind: SiteListKind::Include,
            group_id: None,
            tags: vec![],
            note: "test".to_string(),
        });

        let backup = build_profile_backup(&cfg);
        let json = serde_json::to_string_pretty(&backup).expect("serialize");
        let parsed = parse_profile_backup_json(&json).expect("parse backup");
        assert_eq!(parsed.config.theme, "purple");
        assert!(parsed.config.youtube_ws_enabled);
        assert_eq!(parsed.config.tg_proxy_port, 1090);
        assert_eq!(parsed.summary.user_sites, 1);
        assert!(parsed.config.onboarding_completed);

        // Raw config.json fallback also works
        let raw_json = serde_json::to_string(&cfg).expect("serialize raw");
        let parsed_raw = parse_profile_backup_json(&raw_json).expect("parse raw");
        assert_eq!(parsed_raw.summary.user_sites, 1);

        // Unrelated JSON is rejected
        assert!(parse_profile_backup_json("{}").is_err());
        assert!(parse_profile_backup_json(r#"{"app":"OtherApp","config":{}}"#).is_err());
        assert!(parse_profile_backup_json("not json").is_err());
    }

    #[test]
    fn legacy_tuned_config_requires_retune_and_clears_stale_auto_profile() {
        let mut stale = default_strategies().into_iter().next().unwrap();
        stale.id = "ow-auto-isp".to_string();
        stale.builtin = false;
        stale.auto_generated = true;
        stale.last_score = Some(100);
        let legacy_json = serde_json::json!({
            "onboarding_completed": true,
            "first_run_tuned": true,
            "active_strategy_id": "ow-auto-isp",
            "strategies": [stale],
        })
        .to_string();

        let mut cfg: AppConfig = serde_json::from_str(&legacy_json).expect("deserialize legacy");
        ensure_builtin_defaults(&mut cfg);

        assert!(cfg.needs_mandatory_retune());
        assert!(!cfg.first_run_tuned);
        assert!(!cfg.strategies.iter().any(|s| s.id == "ow-auto-isp"));
        assert_ne!(cfg.active_strategy_id, "ow-auto-isp");
        assert!(cfg.onboarding_completed);

        cfg.first_run_tuned = true;
        let saved = serde_json::to_string(&cfg).expect("serialize");
        assert!(saved.contains("\"isp_tuned\":true"));
        let mut reloaded: AppConfig = serde_json::from_str(&saved).expect("reload");
        ensure_builtin_defaults(&mut reloaded);
        assert!(!reloaded.needs_mandatory_retune());
    }

    #[test]
    fn default_ip_groups_and_legacy_local_ip_migration() {
        let mut cfg = AppConfig::default();
        assert!(cfg.ip_rules.is_empty());
        assert_eq!(cfg.ip_groups.len(), 1);
        let grp = &cfg.ip_groups[0];
        assert_eq!(grp.id, "ip-grp-local");
        assert!(grp.enabled);
        assert_eq!(grp.subgroups.len(), 4);

        let matcher_on = crate::engine::matcher::TrafficMatcher::from_config(&cfg);
        assert!(matcher_on.is_ip_excluded("192.168.1.1".parse().unwrap()));
        assert!(matcher_on.is_ip_excluded("10.0.0.5".parse().unwrap()));

        cfg.ip_groups[0]
            .subgroups
            .iter_mut()
            .find(|s| s.id == "ip-sub-lan-192")
            .unwrap()
            .enabled = false;
        let matcher_sub_off = crate::engine::matcher::TrafficMatcher::from_config(&cfg);
        assert!(!matcher_sub_off.is_ip_excluded("192.168.1.1".parse().unwrap()));
        assert!(matcher_sub_off.is_ip_excluded("10.0.0.5".parse().unwrap()));

        cfg.ip_groups[0].enabled = false;
        let matcher_grp_off = crate::engine::matcher::TrafficMatcher::from_config(&cfg);
        assert!(!matcher_grp_off.is_ip_excluded("10.0.0.5".parse().unwrap()));

        // Legacy config migration strips ip-ex-local-1..4 and preserves disabled flags
        let legacy_json = serde_json::json!({
            "ip_rules": [
                { "id": "ip-ex-local-1", "cidr": "127.0.0.0/8", "label": "Loopback", "enabled": true, "list_kind": "exclude" },
                { "id": "ip-ex-local-2", "cidr": "10.0.0.0/8", "label": "LAN (10.x)", "enabled": false, "list_kind": "exclude" },
                { "id": "ip-ex-local-3", "cidr": "192.168.0.0/16", "label": "LAN (192.168.x)", "enabled": true, "list_kind": "exclude" },
                { "id": "ip-ex-local-4", "cidr": "172.16.0.0/12", "label": "LAN (172.16.x)", "enabled": true, "list_kind": "exclude" },
                { "id": "ip-custom-1", "cidr": "1.2.3.4/32", "label": "Custom", "enabled": true, "list_kind": "include" }
            ]
        })
        .to_string();
        let mut migrated: AppConfig = serde_json::from_str(&legacy_json).expect("legacy json");
        ensure_builtin_defaults(&mut migrated);
        assert_eq!(migrated.ip_rules.len(), 1);
        assert_eq!(migrated.ip_rules[0].id, "ip-custom-1");
        let local_grp = migrated
            .ip_groups
            .iter()
            .find(|g| g.id == "ip-grp-local")
            .unwrap();
        assert!(local_grp.enabled);
        assert!(!local_grp
            .subgroups
            .iter()
            .find(|s| s.id == "ip-sub-lan-10")
            .unwrap()
            .enabled);
        assert!(local_grp
            .subgroups
            .iter()
            .find(|s| s.id == "ip-sub-lan-192")
            .unwrap()
            .enabled);
    }

    #[test]
    fn user_site_groups_migration_and_matcher_toggle() {
        let legacy_json = serde_json::json!({
            "user_sites": [
                {
                    "id": "s1",
                    "label": "Alpha",
                    "domain": "alpha-work.example",
                    "original_url": null,
                    "related_domains": [],
                    "enabled": true,
                    "list_kind": "include",
                    "tags": ["Работа", "Extra"],
                    "note": "main"
                },
                {
                    "id": "s2",
                    "label": "Beta",
                    "domain": "beta-work.example",
                    "original_url": null,
                    "related_domains": [],
                    "enabled": true,
                    "list_kind": "include",
                    "tags": ["работа"],
                    "note": ""
                },
                {
                    "id": "s3",
                    "label": "Solo",
                    "domain": "solo-site.example",
                    "original_url": null,
                    "related_domains": [],
                    "enabled": true,
                    "list_kind": "include",
                    "tags": [],
                    "note": ""
                }
            ]
        })
        .to_string();

        let mut cfg: AppConfig = serde_json::from_str(&legacy_json).expect("legacy json");
        ensure_builtin_defaults(&mut cfg);

        assert_eq!(cfg.user_site_groups.len(), 1);
        assert_eq!(cfg.user_site_groups[0].name, "Работа");
        assert_eq!(cfg.user_site_groups[0].color, "indigo");
        assert_eq!(cfg.user_site_groups[0].icon_key, "work");
        let gid = cfg.user_site_groups[0].id.clone();

        assert_eq!(cfg.user_sites[0].group_id.as_deref(), Some(gid.as_str()));
        assert_eq!(cfg.user_sites[1].group_id.as_deref(), Some(gid.as_str()));
        assert_eq!(cfg.user_sites[2].group_id, None);
        assert!(cfg.user_sites.iter().all(|s| s.tags.is_empty()));

        // Matcher honors group enabled toggle
        let pub_ip: std::net::IpAddr = "93.184.216.34".parse().unwrap();
        let matcher_on = crate::engine::matcher::TrafficMatcher::from_config(&cfg);
        assert!(matcher_on.should_desync_domain("alpha-work.example", pub_ip));
        assert!(matcher_on.should_desync_domain("solo-site.example", pub_ip));

        cfg.user_site_groups[0].enabled = false;
        let matcher_off = crate::engine::matcher::TrafficMatcher::from_config(&cfg);
        assert!(!matcher_off.should_desync_domain("alpha-work.example", pub_ip));
        assert!(!matcher_off.should_desync_domain("beta-work.example", pub_ip));
        assert!(matcher_off.should_desync_domain("solo-site.example", pub_ip));

        // Profile backup preserves user_site_groups & group_id
        let backup = build_profile_backup(&cfg);
        let backup_json = serde_json::to_string(&backup).expect("serialize backup");
        let restored = parse_profile_backup_json(&backup_json).expect("restore backup");
        assert_eq!(restored.config.user_site_groups.len(), 1);
        assert!(!restored.config.user_site_groups[0].enabled);
        assert_eq!(
            restored.config.user_sites[0].group_id.as_deref(),
            Some(gid.as_str())
        );
    }

    #[test]
    fn ensure_builtin_defaults_preserves_and_validates_route_overrides_and_calibrated_ttl() {
        let mut cfg = AppConfig {
            first_run_tuned: true,
            language: "en".to_string(),
            ..Default::default()
        };

        // Attach valid, invalid, self-referential, duplicate, and dangling overrides to a built-in strategy
        let hybrid = cfg
            .strategies
            .iter_mut()
            .find(|s| s.id == "ow-fakedsplit-ts")
            .unwrap();
        hybrid.route_overrides = vec![
            ServiceRouteOverride {
                service_key: "youtube".to_string(),
                strategy_id: "ow-disorder2".to_string(),
                strategy_name: "Stale Name".to_string(),
            },
            ServiceRouteOverride {
                service_key: "youtube".to_string(),
                strategy_id: "ow-fakedsplit-tcp".to_string(),
                strategy_name: "Duplicate Key".to_string(),
            },
            ServiceRouteOverride {
                service_key: "spotify".to_string(),
                strategy_id: "ow-fakedsplit-tcp".to_string(),
                strategy_name: "Old Spotify Name".to_string(),
            },
            ServiceRouteOverride {
                service_key: "discord".to_string(),
                strategy_id: "ow-fakedsplit-ts".to_string(), // self-reference
                strategy_name: "Self".to_string(),
            },
            ServiceRouteOverride {
                service_key: "cloudflare".to_string(),
                strategy_id: "ow-auto-isp".to_string(), // non-builtin target
                strategy_name: "Auto".to_string(),
            },
            ServiceRouteOverride {
                service_key: "unknown-svc".to_string(),
                strategy_id: "ow-disorder2".to_string(),
                strategy_name: "Invalid Key".to_string(),
            },
        ];

        // Calibrate ow-autottl
        let autottl = cfg
            .strategies
            .iter_mut()
            .find(|s| s.id == "ow-autottl")
            .unwrap();
        autottl.tspu_hop_ttl = Some(4);
        autottl.fake_ttl = 4;
        autottl.auto_ttl_delta = 3;

        // Add ow-auto-isp to check English localization
        let mut auto_isp = default_strategies().into_iter().next().unwrap();
        auto_isp.id = "ow-auto-isp".to_string();
        auto_isp.builtin = false;
        auto_isp.auto_generated = true;
        cfg.strategies.insert(0, auto_isp);

        ensure_builtin_defaults(&mut cfg);

        let hybrid_after = cfg
            .strategies
            .iter()
            .find(|s| s.id == "ow-fakedsplit-ts")
            .unwrap();
        assert_eq!(hybrid_after.route_overrides.len(), 2);
        assert_eq!(hybrid_after.route_overrides[0].service_key, "youtube");
        assert_eq!(hybrid_after.route_overrides[0].strategy_id, "ow-disorder2");
        assert_eq!(
            hybrid_after.route_overrides[0].strategy_name,
            "OpenWay Обратное перекрытие"
        );
        assert_eq!(hybrid_after.route_overrides[1].service_key, "spotify");
        assert_eq!(
            hybrid_after.route_overrides[1].strategy_id,
            "ow-fakedsplit-tcp"
        );
        assert_eq!(
            hybrid_after.route_overrides[1].strategy_name,
            "OpenWay Стабильный TCP"
        );

        let autottl_after = cfg
            .strategies
            .iter()
            .find(|s| s.id == "ow-autottl")
            .unwrap();
        assert_eq!(autottl_after.tspu_hop_ttl, Some(4));
        assert_eq!(autottl_after.fake_ttl, 4);
        assert_eq!(autottl_after.auto_ttl_delta, 3);

        let auto_after = cfg
            .strategies
            .iter()
            .find(|s| s.id == "ow-auto-isp")
            .unwrap();
        assert_eq!(auto_after.name, "Auto-profile (my ISP)");

        // Profile backup roundtrip preserves built-in route_overrides
        let backup = build_profile_backup(&cfg);
        let json = serde_json::to_string(&backup).expect("serialize backup");
        let parsed = parse_profile_backup_json(&json).expect("parse backup");
        let hybrid_restored = parsed
            .config
            .strategies
            .iter()
            .find(|s| s.id == "ow-fakedsplit-ts")
            .unwrap();
        assert_eq!(hybrid_restored.route_overrides.len(), 2);
        assert_eq!(hybrid_restored.route_overrides[0].strategy_id, "ow-disorder2");
        assert_eq!(
            hybrid_restored.route_overrides[1].strategy_id,
            "ow-fakedsplit-tcp"
        );
    }

    #[test]
    fn service_results_preservation_and_backward_compat_deserialization() {
        // Backward-compat: legacy strategy JSON without `service_results` deserializes cleanly
        let mut legacy_strat = default_strategies().into_iter().next().unwrap();
        let mut strat_val = serde_json::to_value(&legacy_strat).expect("to_value");
        strat_val.as_object_mut().unwrap().remove("service_results");
        let decoded: StrategyProfile =
            serde_json::from_value(strat_val).expect("deserialize without service_results");
        assert!(decoded.service_results.is_empty());

        // Preservation & sanitization in ensure_builtin_defaults + profile backup roundtrip
        let mut cfg = AppConfig {
            first_run_tuned: true,
            ..Default::default()
        };
        let d2 = cfg
            .strategies
            .iter_mut()
            .find(|s| s.id == "ow-disorder2")
            .unwrap();
        d2.service_results.insert(
            "youtube".to_string(),
            ServiceStrategyCheck {
                reachable: true,
                latency_ms: Some(24),
            },
        );
        d2.service_results.insert(
            "spotify".to_string(),
            ServiceStrategyCheck {
                reachable: false,
                latency_ms: None,
            },
        );
        d2.service_results.insert(
            "invalid-key".to_string(),
            ServiceStrategyCheck {
                reachable: true,
                latency_ms: Some(10),
            },
        );

        legacy_strat.id = "ow-auto-isp".to_string();
        legacy_strat.builtin = false;
        legacy_strat.auto_generated = true;
        legacy_strat.service_results.insert(
            "discord".to_string(),
            ServiceStrategyCheck {
                reachable: true,
                latency_ms: Some(33),
            },
        );
        legacy_strat.service_results.insert(
            "bogus".to_string(),
            ServiceStrategyCheck {
                reachable: true,
                latency_ms: None,
            },
        );
        cfg.strategies.insert(0, legacy_strat);

        ensure_builtin_defaults(&mut cfg);

        let d2_after = cfg
            .strategies
            .iter()
            .find(|s| s.id == "ow-disorder2")
            .unwrap();
        assert_eq!(d2_after.service_results.len(), 2);
        assert_eq!(
            d2_after.service_results.get("youtube"),
            Some(&ServiceStrategyCheck {
                reachable: true,
                latency_ms: Some(24),
            })
        );
        assert_eq!(
            d2_after.service_results.get("spotify"),
            Some(&ServiceStrategyCheck {
                reachable: false,
                latency_ms: None,
            })
        );
        assert!(!d2_after.service_results.contains_key("invalid-key"));

        let auto_after = cfg
            .strategies
            .iter()
            .find(|s| s.id == "ow-auto-isp")
            .unwrap();
        assert_eq!(auto_after.service_results.len(), 1);
        assert!(auto_after.service_results.contains_key("discord"));

        let backup = build_profile_backup(&cfg);
        let json = serde_json::to_string(&backup).expect("serialize backup");
        let parsed = parse_profile_backup_json(&json).expect("parse backup");
        let d2_restored = parsed
            .config
            .strategies
            .iter()
            .find(|s| s.id == "ow-disorder2")
            .unwrap();
        assert_eq!(d2_restored.service_results.len(), 2);
        assert_eq!(
            d2_restored.service_results.get("youtube").and_then(|c| c.latency_ms),
            Some(24)
        );
    }

    #[test]
    fn sanitize_user_settings_clamps_and_normalizes_invalid_inputs() {
        let mut cfg = AppConfig {
            tg_proxy_port: 80,
            game_filter_ports: "invalid-ports!!".to_string(),
            doh_provider: "bogus-doh".to_string(),
            auto_sync_sources: "hourly".to_string(),
            close_action: CloseAction::Quit,
            start_minimized: true,
            start_in_tray_mode: None,
            ..Default::default()
        };

        sanitize_user_settings(&mut cfg);

        assert_eq!(cfg.tg_proxy_port, 1080);
        assert_eq!(cfg.game_filter_ports, "1024-65535");
        assert_eq!(cfg.doh_provider, "auto");
        assert_eq!(cfg.auto_sync_sources, "manual");
        assert_eq!(cfg.start_in_tray_mode, Some(StartInTrayMode::Always));
        assert!(!cfg.start_minimized);

        // Valid custom port range, high port, and explicit tray mode are preserved
        cfg.tg_proxy_port = 10808;
        cfg.game_filter_ports = " 3074, 27000-27050 ".to_string();
        cfg.doh_provider = "cloudflare".to_string();
        cfg.close_action = CloseAction::MinimizeToTray;
        cfg.start_in_tray_mode = Some(StartInTrayMode::Always);

        sanitize_user_settings(&mut cfg);

        assert_eq!(cfg.tg_proxy_port, 10808);
        assert_eq!(cfg.game_filter_ports, "3074, 27000-27050");
        assert_eq!(cfg.doh_provider, "cloudflare");
        assert_eq!(cfg.start_in_tray_mode, Some(StartInTrayMode::Always));
        assert!(cfg.start_minimized);
    }

    #[test]
    fn legacy_start_minimized_migrates_to_start_in_tray_mode() {
        let mut legacy_true: AppConfig =
            serde_json::from_str(r#"{"start_minimized": true}"#).unwrap();
        assert_eq!(legacy_true.start_in_tray_mode, None);
        sanitize_user_settings(&mut legacy_true);
        assert_eq!(legacy_true.resolved_start_in_tray_mode(), StartInTrayMode::Always);
        assert!(legacy_true.start_minimized);

        let mut legacy_false: AppConfig =
            serde_json::from_str(r#"{"start_minimized": false}"#).unwrap();
        assert_eq!(legacy_false.start_in_tray_mode, None);
        sanitize_user_settings(&mut legacy_false);
        assert_eq!(legacy_false.resolved_start_in_tray_mode(), StartInTrayMode::Autostart);
        assert!(!legacy_false.start_minimized);

        let mut explicit_never: AppConfig =
            serde_json::from_str(r#"{"start_minimized": true, "start_in_tray_mode": "never"}"#)
                .unwrap();
        sanitize_user_settings(&mut explicit_never);
        assert_eq!(explicit_never.resolved_start_in_tray_mode(), StartInTrayMode::Never);
        assert!(!explicit_never.start_minimized);
    }
}
