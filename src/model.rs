use plugin_toolkit::contract::security::Severity;
use plugin_toolkit::prelude::*;

#[orca::object(eq, copy, rename_all = "lowercase")]
pub enum Os {
    Routeros,
    Swos,
}

#[orca::object(eq, rename_all = "camelCase", description = "One switch port.")]
pub struct Port {
    pub name: String,
    #[orca(description = "Interface type: `ether`, `sfp`, `bridge`, `vxlan`, ...")]
    pub kind: String,
    #[orca(description = "Link is up.")]
    pub link: bool,
    #[orca(
        optional,
        description = "Negotiated speed, when the device reports it on a read."
    )]
    pub speed: Option<String>,
    pub enabled: bool,
    #[orca(optional)]
    pub comment: Option<String>,
    #[orca(optional, description = "Port VLAN id for untagged ingress.")]
    pub pvid: Option<u16>,
}

#[orca::object(eq, rename_all = "camelCase", description = "One VLAN table entry.")]
pub struct Vlan {
    pub id: u16,
    pub tagged: Vec<String>,
    pub untagged: Vec<String>,
    #[orca(description = "Every member port, tagged or not.")]
    pub members: Vec<String>,
}

#[orca::object(
    eq,
    rename_all = "camelCase",
    description = "Ingress VLAN handling for one port."
)]
pub struct PortVlan {
    pub port: String,
    #[orca(
        optional,
        description = "SwOS VLAN mode: `disabled`, `optional` or `strict`."
    )]
    pub mode: Option<String>,
    #[orca(
        optional,
        description = "Accepted frames: `any`, `only tagged`, `only untagged`, or the RouterOS frame-types."
    )]
    pub receive: Option<String>,
    pub default_vlan_id: u16,
}

#[orca::object(
    eq,
    rename_all = "camelCase",
    description = "VLAN configuration of one device."
)]
pub struct VlanReport {
    #[orca(description = "Bridge VLAN filtering (RouterOS) or any port enforcing VLANs (SwOS).")]
    pub filtering: bool,
    pub vlans: Vec<Vlan>,
    pub ports: Vec<PortVlan>,
}

#[orca::object(
    eq,
    rename_all = "camelCase",
    description = "Identity and software of one device."
)]
pub struct SystemDetail {
    pub os: Os,
    pub identity: String,
    pub model: String,
    pub os_version: String,
    #[orca(
        optional,
        description = "RouterBOOT firmware currently running (RouterOS)."
    )]
    pub firmware: Option<String>,
    #[orca(
        optional,
        description = "RouterBOOT firmware the installed RouterOS ships (RouterOS)."
    )]
    pub upgrade_firmware: Option<String>,
    #[orca(optional)]
    pub serial: Option<String>,
    pub uptime: String,
}

#[orca::object(
    eq,
    rename_all = "camelCase",
    description = "One management service and who may reach it."
)]
pub struct Service {
    pub name: String,
    pub enabled: bool,
    #[orca(optional)]
    pub port: Option<u16>,
    #[orca(description = "Allowed source networks; empty means reachable from anywhere.")]
    pub allowed_addresses: Vec<String>,
    #[orca(optional, description = "TLS certificate the service presents.")]
    pub certificate: Option<String>,
}

#[orca::object(eq, hash, copy, rename_all = "snake_case")]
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

#[orca::object(
    eq,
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
