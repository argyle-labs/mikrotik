use plugin_toolkit::contract::security::Severity;
use plugin_toolkit::prelude::*;

#[orca_struct]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[orca(rename_all = "lowercase")]
pub enum Os {
    Routeros,
    Swos,
}

impl std::str::FromStr for Os {
    type Err = plugin_toolkit::anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "routeros" => Ok(Self::Routeros),
            "swos" => Ok(Self::Swos),
            other => bail!("unknown mikrotik os `{other}`; expected `routeros` or `swos`"),
        }
    }
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[orca(rename_all = "camelCase", description = "One switch port.")]
pub struct Port {
    pub name: String,
    #[orca(description = "Interface type: `ether`, `sfp`, `bridge`, `vxlan`, ...")]
    pub kind: String,
    #[orca(description = "Link is up.")]
    pub link: bool,
    #[orca(
        default,
        skip_if_none,
        description = "Negotiated speed, when the device reports it on a read."
    )]
    pub speed: Option<String>,
    pub enabled: bool,
    #[orca(default, skip_if_none)]
    pub comment: Option<String>,
    #[orca(
        default,
        skip_if_none,
        description = "Port VLAN id for untagged ingress."
    )]
    pub pvid: Option<u16>,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[orca(rename_all = "camelCase", description = "One VLAN table entry.")]
pub struct Vlan {
    pub id: u16,
    pub tagged: Vec<String>,
    pub untagged: Vec<String>,
    #[orca(description = "Every member port, tagged or not.")]
    pub members: Vec<String>,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[orca(
    rename_all = "camelCase",
    description = "Ingress VLAN handling for one port."
)]
pub struct PortVlan {
    pub port: String,
    #[orca(
        default,
        skip_if_none,
        description = "SwOS VLAN mode: `disabled`, `optional` or `strict`."
    )]
    pub mode: Option<String>,
    #[orca(
        default,
        skip_if_none,
        description = "Accepted frames: `any`, `only tagged`, `only untagged`, or the RouterOS frame-types."
    )]
    pub receive: Option<String>,
    pub default_vlan_id: u16,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[orca(
    rename_all = "camelCase",
    description = "VLAN configuration of one device."
)]
pub struct VlanReport {
    #[orca(description = "Bridge VLAN filtering (RouterOS) or any port enforcing VLANs (SwOS).")]
    pub filtering: bool,
    pub vlans: Vec<Vlan>,
    pub ports: Vec<PortVlan>,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[orca(
    rename_all = "camelCase",
    description = "Identity and software of one device."
)]
pub struct SystemDetail {
    pub os: Os,
    pub identity: String,
    pub model: String,
    pub os_version: String,
    #[orca(
        default,
        skip_if_none,
        description = "RouterBOOT firmware currently running (RouterOS)."
    )]
    pub firmware: Option<String>,
    #[orca(
        default,
        skip_if_none,
        description = "RouterBOOT firmware the installed RouterOS ships (RouterOS)."
    )]
    pub upgrade_firmware: Option<String>,
    #[orca(default, skip_if_none)]
    pub serial: Option<String>,
    pub uptime: String,
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[orca(
    rename_all = "camelCase",
    description = "One management service and who may reach it."
)]
pub struct Service {
    pub name: String,
    pub enabled: bool,
    #[orca(default, skip_if_none)]
    pub port: Option<u16>,
    #[orca(description = "Allowed source networks; empty means reachable from anywhere.")]
    pub allowed_addresses: Vec<String>,
    #[orca(
        default,
        skip_if_none,
        description = "TLS certificate the service presents."
    )]
    pub certificate: Option<String>,
}

#[orca_struct]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[orca(rename_all = "snake_case")]
pub enum FindingId {
    VlanFilteringOff,
    DefaultPvidNoVlanTable,
    InsecureService,
    ServiceUnrestricted,
    HttpsNoCertificate,
    DefaultAdminPresent,
    NoReadOnlyOrcaUser,
    SharedPassword,
    FirmwareMismatch,
    OsOutdated,
    MacServerAllInterfaces,
    MacWinboxAllInterfaces,
    DiscoveryAllInterfaces,
    BandwidthServerEnabled,
    ProxyEnabled,
    SocksEnabled,
    UpnpEnabled,
    DnsRemoteRequests,
    CloudEnabled,
    SnmpPublic,
    StpDisabled,
    NtpOff,
    LoggingNotRemote,
    ManagementUnrestricted,
    VlanModeNotStrict,
    DefaultIpOrIdentity,
}

impl FindingId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VlanFilteringOff => "vlan_filtering_off",
            Self::DefaultPvidNoVlanTable => "default_pvid_no_vlan_table",
            Self::InsecureService => "insecure_service",
            Self::ServiceUnrestricted => "service_unrestricted",
            Self::HttpsNoCertificate => "https_no_certificate",
            Self::DefaultAdminPresent => "default_admin_present",
            Self::NoReadOnlyOrcaUser => "no_read_only_orca_user",
            Self::SharedPassword => "shared_password",
            Self::FirmwareMismatch => "firmware_mismatch",
            Self::OsOutdated => "os_outdated",
            Self::MacServerAllInterfaces => "mac_server_all_interfaces",
            Self::MacWinboxAllInterfaces => "mac_winbox_all_interfaces",
            Self::DiscoveryAllInterfaces => "discovery_all_interfaces",
            Self::BandwidthServerEnabled => "bandwidth_server_enabled",
            Self::ProxyEnabled => "proxy_enabled",
            Self::SocksEnabled => "socks_enabled",
            Self::UpnpEnabled => "upnp_enabled",
            Self::DnsRemoteRequests => "dns_remote_requests",
            Self::CloudEnabled => "cloud_enabled",
            Self::SnmpPublic => "snmp_public",
            Self::StpDisabled => "stp_disabled",
            Self::NtpOff => "ntp_off",
            Self::LoggingNotRemote => "logging_not_remote",
            Self::ManagementUnrestricted => "management_unrestricted",
            Self::VlanModeNotStrict => "vlan_mode_not_strict",
            Self::DefaultIpOrIdentity => "default_ip_or_identity",
        }
    }
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
#[orca(
    rename_all = "camelCase",
    description = "One security audit finding on one device."
)]
pub struct AuditFinding {
    pub id: FindingId,
    pub severity: Severity,
    pub device: String,
    #[orca(description = "What was observed on the device.")]
    pub evidence: String,
    pub recommendation: String,
    #[orca(description = "Ordered steps that clear the finding.")]
    pub remediation: Vec<String>,
}
