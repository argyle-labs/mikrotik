use plugin_toolkit::contract::security::Severity;

use crate::model::{AuditFinding, FindingId};
use crate::routeros::{self, is_true};
use crate::swos;

const INSECURE_SERVICES: [&str; 4] = ["telnet", "ftp", "www", "api"];
const WHOLE_DEVICE_LISTS: [&str; 4] = ["all", "static", "dynamic", "discover"];

struct Check<'a> {
    device: &'a str,
    out: Vec<AuditFinding>,
}

impl Check<'_> {
    fn flag(
        &mut self,
        id: FindingId,
        severity: Severity,
        evidence: String,
        recommendation: &str,
        remediation: &[&str],
    ) {
        self.out.push(AuditFinding {
            id,
            severity,
            device: self.device.to_owned(),
            evidence,
            recommendation: recommendation.to_owned(),
            remediation: remediation.iter().map(|s| (*s).to_owned()).collect(),
        });
    }

    fn shared_password(&mut self, shared_with: &[String]) {
        if !shared_with.is_empty() {
            self.flag(
                FindingId::SharedPassword,
                Severity::High,
                format!("password is identical to: {}", shared_with.join(", ")),
                "Give every device its own password so one leak does not open the others.",
                &[
                    "Generate a unique password in the orca vault for this device.",
                    "Change the device password to it and update the endpoint's secret ref.",
                ],
            );
        }
    }

    fn snmp_public(&mut self, enabled: bool, communities: &[&str]) {
        if enabled && communities.contains(&"public") {
            self.flag(
                FindingId::SnmpPublic,
                Severity::High,
                "SNMP is enabled with the `public` community".into(),
                "Disable SNMP or replace the `public` community with a secret one limited to the monitoring host.",
                &[
                    "Disable SNMP if nothing polls it.",
                    "Otherwise create a community with a random name and an address restriction, then remove `public`.",
                ],
            );
        }
    }
}

fn group_can_write(snap: &routeros::Snapshot, group: &str) -> bool {
    snap.groups
        .iter()
        .find(|g| g.name == group)
        .is_none_or(|g| g.policy.split(',').any(|p| p == "write"))
}

pub fn routeros(
    device: &str,
    snap: &routeros::Snapshot,
    shared_with: &[String],
) -> Vec<AuditFinding> {
    let mut c = Check {
        device,
        out: Vec::new(),
    };

    for b in snap.bridges.iter().filter(|b| !is_true(&b.vlan_filtering)) {
        c.flag(
            FindingId::VlanFilteringOff,
            Severity::Medium,
            format!("bridge `{}` has vlan-filtering=no", b.name),
            "Enable bridge VLAN filtering so port PVIDs and the VLAN table are enforced.",
            &[
                "Add /interface/bridge/vlan entries for every VLAN, including the management VLAN on the bridge itself.",
                "Set pvid and frame-types on each /interface/bridge/port.",
                "Set vlan-filtering=yes on the bridge from a session that stays reachable on the management VLAN.",
            ],
        );
    }

    if snap.bridge_vlans.is_empty()
        && !snap.bridge_ports.is_empty()
        && snap.bridge_ports.iter().all(|p| p.pvid == "1")
    {
        c.flag(
            FindingId::DefaultPvidNoVlanTable,
            Severity::Medium,
            format!(
                "all {} bridge ports are on PVID 1 and the bridge VLAN table is empty",
                snap.bridge_ports.len()
            ),
            "Segment the switch: define VLANs and move ports off the default VLAN.",
            &[
                "Create /interface/bridge/vlan entries for each network.",
                "Assign each access port a pvid for its network and tag trunk ports.",
            ],
        );
    }

    for s in routeros::configured_services(snap).filter(|s| !is_true(&s.disabled)) {
        if INSECURE_SERVICES.contains(&s.name.as_str()) {
            c.flag(
                FindingId::InsecureService,
                Severity::High,
                format!(
                    "service `{}` (port {}) is enabled and unencrypted",
                    s.name, s.port
                ),
                "Disable plaintext management services; use ssh, www-ssl and api-ssl.",
                &[
                    "Run /ip/service/disable for telnet, ftp, www and api.",
                    "Use www-ssl or api-ssl with a certificate for HTTP/API access.",
                ],
            );
        }
        if routeros::open_to_any(s.address.as_deref()) {
            c.flag(
                FindingId::ServiceUnrestricted,
                Severity::Medium,
                format!("service `{}` accepts connections from any address", s.name),
                "Limit every management service to the management networks.",
                &["Set address= on the service to the management subnets (for example the LAN and tailnet ranges)."],
            );
        }
    }

    let https_cert = routeros::configured_services(snap)
        .find(|s| s.name == "www-ssl" && !is_true(&s.disabled))
        .and_then(|s| s.certificate.as_deref())
        .filter(|c| !c.is_empty() && *c != "none");
    if https_cert.is_none() {
        c.flag(
            FindingId::HttpsNoCertificate,
            Severity::Medium,
            format!(
                "www-ssl is disabled or has no certificate ({} certificates installed)",
                snap.certificates.len()
            ),
            "Serve the REST API and WebFig over HTTPS only.",
            &[
                "Create a local CA and a server certificate under /certificate and sign them.",
                "Set certificate= on www-ssl and enable it, then disable www.",
            ],
        );
    }

    if snap
        .users
        .iter()
        .any(|u| u.name == "admin" && !is_true(&u.disabled))
    {
        c.flag(
            FindingId::DefaultAdminPresent,
            Severity::High,
            "the factory `admin` user is enabled".into(),
            "Use named administrator accounts and disable `admin`.",
            &[
                "Create a named full-access user.",
                "Log in as it and disable or remove `admin`.",
            ],
        );
    }

    let read_only_orca = snap
        .users
        .iter()
        .any(|u| u.name == "orca" && !is_true(&u.disabled) && !group_can_write(snap, &u.group));
    if !read_only_orca {
        c.flag(
            FindingId::NoReadOnlyOrcaUser,
            Severity::Low,
            "no enabled `orca` user in a group without the write policy".into(),
            "Give orca its own read-only account for reads and audits.",
            &[
                "Create a group with policy read,api,rest-api only.",
                "Create user `orca` in that group and point the endpoint's credentials at it.",
            ],
        );
    }

    c.shared_password(shared_with);

    let rb = &snap.routerboard;
    if !rb.upgrade_firmware.is_empty() && rb.current_firmware != rb.upgrade_firmware {
        c.flag(
            FindingId::FirmwareMismatch,
            Severity::Medium,
            format!(
                "RouterBOOT {} is running; RouterOS ships {}",
                rb.current_firmware, rb.upgrade_firmware
            ),
            "Upgrade RouterBOOT to match the installed RouterOS.",
            &[
                "Run /system/routerboard/upgrade.",
                "Reboot during a maintenance window.",
            ],
        );
    }

    let installed = &snap.update.installed_version;
    match snap
        .update
        .latest_version
        .as_deref()
        .filter(|l| !l.is_empty())
    {
        Some(latest) if version_key(latest) > version_key(installed) => c.flag(
            FindingId::OsOutdated,
            Severity::Medium,
            format!(
                "RouterOS {installed} installed; {latest} is current on the {} channel",
                snap.update.channel
            ),
            "Install the current RouterOS release for the channel.",
            &["Run /system/package/update/install during a maintenance window."],
        ),
        Some(_) => {}
        None => c.flag(
            FindingId::OsOutdated,
            Severity::Unknown,
            format!(
                "RouterOS {installed} installed; the device has not checked the {} channel, so the latest release is unknown",
                snap.update.channel
            ),
            "Let the device learn the latest release so this check can compare versions.",
            &["Run /system/package/update/check-for-updates, then audit again."],
        ),
    }

    let whole_device = |list: &str| WHOLE_DEVICE_LISTS.contains(&list);
    if snap.mac_server.allowed_interface_list != "none" {
        c.flag(
            FindingId::MacServerAllInterfaces,
            Severity::Medium,
            format!(
                "MAC telnet is allowed on interface list `{}`",
                snap.mac_server.allowed_interface_list
            ),
            "Disable MAC telnet.",
            &["Set /tool/mac-server allowed-interface-list=none."],
        );
    }
    if whole_device(&snap.mac_winbox.allowed_interface_list) {
        c.flag(
            FindingId::MacWinboxAllInterfaces,
            Severity::Medium,
            format!("MAC Winbox is allowed on interface list `{}`", snap.mac_winbox.allowed_interface_list),
            "Allow MAC Winbox only on a management interface list, or nowhere.",
            &["Set /tool/mac-server/mac-winbox allowed-interface-list=none or to a management-only list."],
        );
    }
    if whole_device(&snap.discovery.discover_interface_list) {
        c.flag(
            FindingId::DiscoveryAllInterfaces,
            Severity::Low,
            format!("neighbor discovery runs on interface list `{}`", snap.discovery.discover_interface_list),
            "Run neighbor discovery only on trusted interfaces.",
            &["Create a management interface list and set /ip/neighbor/discovery-settings discover-interface-list to it."],
        );
    }

    let toggles = [
        (
            &snap.bandwidth_server,
            FindingId::BandwidthServerEnabled,
            "bandwidth-test server",
            "/tool/bandwidth-server set enabled=no",
        ),
        (
            &snap.proxy,
            FindingId::ProxyEnabled,
            "web proxy",
            "/ip/proxy set enabled=no",
        ),
        (
            &snap.socks,
            FindingId::SocksEnabled,
            "SOCKS proxy",
            "/ip/socks set enabled=no",
        ),
        (
            &snap.upnp,
            FindingId::UpnpEnabled,
            "UPnP",
            "/ip/upnp set enabled=no",
        ),
    ];
    for (toggle, id, what, fix) in toggles {
        if is_true(&toggle.enabled) {
            c.flag(
                id,
                Severity::Medium,
                format!("{what} is enabled"),
                "Disable services a switch does not need.",
                &[fix],
            );
        }
    }

    if is_true(&snap.dns.allow_remote_requests) {
        c.flag(
            FindingId::DnsRemoteRequests,
            Severity::Medium,
            "the DNS resolver answers remote requests".into(),
            "Stop serving DNS to the network from the switch.",
            &["Set /ip/dns allow-remote-requests=no."],
        );
    }

    if snap.cloud.ddns_enabled == "yes" || snap.cloud.back_to_home_vpn == "enabled" {
        c.flag(
            FindingId::CloudEnabled,
            Severity::Low,
            format!(
                "IP cloud ddns={} back-to-home={}",
                snap.cloud.ddns_enabled, snap.cloud.back_to_home_vpn
            ),
            "Disable MikroTik cloud services on infrastructure that must not phone home.",
            &["Set /ip/cloud ddns-enabled=no and back-to-home-vpn=revoked-and-disabled."],
        );
    }

    let communities: Vec<&str> = snap
        .snmp_communities
        .iter()
        .filter(|c| !is_true(&c.disabled))
        .map(|c| c.name.as_str())
        .collect();
    c.snmp_public(is_true(&snap.snmp.enabled), &communities);

    for b in snap.bridges.iter().filter(|b| b.protocol_mode == "none") {
        c.flag(
            FindingId::StpDisabled,
            Severity::Medium,
            format!("bridge `{}` runs without spanning tree", b.name),
            "Run RSTP so a cabling loop cannot take the network down.",
            &["Set protocol-mode=rstp on the bridge."],
        );
    }

    if !is_true(&snap.ntp_client.enabled) {
        c.flag(
            FindingId::NtpOff,
            Severity::Low,
            "the NTP client is disabled".into(),
            "Keep the clock synchronized so logs and certificates are trustworthy.",
            &["Set /system/ntp/client enabled=yes servers=<gateway or pool>."],
        );
    }

    let remote_actions: Vec<&str> = snap
        .logging_actions
        .iter()
        .filter(|a| {
            a.target == "remote"
                && a.remote
                    .as_deref()
                    .is_some_and(|r| !r.is_empty() && r != "0.0.0.0")
        })
        .map(|a| a.name.as_str())
        .collect();
    let logs_remotely = snap
        .logging_rules
        .iter()
        .any(|r| !is_true(&r.disabled) && remote_actions.contains(&r.action.as_str()));
    if !logs_remotely {
        c.flag(
            FindingId::LoggingNotRemote,
            Severity::Low,
            "no enabled logging rule sends to a remote syslog server".into(),
            "Ship logs off the device so they survive a reboot or compromise.",
            &[
                "Set remote= on the `remote` logging action to the syslog collector.",
                "Add /system/logging rules for info, warning, error and critical with action=remote.",
            ],
        );
    }

    c.out
}

fn version_key(v: &str) -> Vec<u64> {
    v.split_whitespace()
        .next()
        .unwrap_or_default()
        .split('.')
        .map_while(|part| {
            let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect()
}

pub fn swos(device: &str, snap: &swos::Snapshot, shared_with: &[String]) -> Vec<AuditFinding> {
    let mut c = Check {
        device,
        out: Vec::new(),
    };
    let all = snap.link.all_ports();

    if snap.sys.allow_from_bits == 0 {
        c.flag(
            FindingId::ManagementUnrestricted,
            Severity::High,
            format!("Allow From is unset; management is open from any address on ports mask {:#05x}", snap.sys.allow_from_ports),
            "Restrict management to the management subnet.",
            &["In System, set Allow From to the management subnet (for example 10.10.10.0/24) and Allow From Ports to the uplink."],
        );
    }

    let installed = snap.sys.full_version();
    match &snap.latest_version {
        Some(latest) if version_key(latest) > version_key(&installed) => c.flag(
            FindingId::OsOutdated,
            Severity::Medium,
            format!("SwOS {installed} installed; {latest} is available"),
            "Upgrade SwOS to the current release.",
            &["Open Upgrade in the SwOS web UI and download the latest release."],
        ),
        Some(_) => {}
        None => c.flag(
            FindingId::OsOutdated,
            Severity::Unknown,
            format!("SwOS {installed} installed; the latest release could not be fetched"),
            "Check the latest SwOS release so this check can compare versions.",
            &["Confirm orca can reach upgrade.mikrotik.com, then audit again."],
        ),
    }

    if snap.sys.discovery_ports == all {
        c.flag(
            FindingId::DiscoveryAllInterfaces,
            Severity::Low,
            "MikroTik Discovery Protocol is enabled on every port".into(),
            "Run discovery only on the uplink.",
            &["In System, clear Mikrotik Discovery Protocol on every access port."],
        );
    }

    let loose: Vec<String> = snap
        .fwd
        .vlan_mode
        .iter()
        .enumerate()
        .filter(|(_, m)| **m != 2)
        .map(|(i, _)| format!("port{}", i + 1))
        .collect();
    if !loose.is_empty() {
        c.flag(
            FindingId::VlanModeNotStrict,
            Severity::Medium,
            format!("VLAN mode is disabled or optional on {}", loose.join(", ")),
            "Enforce VLAN membership on every port.",
            &[
                "Create the VLANs in VLANs with their member ports.",
                "In VLAN, set VLAN Mode to strict and the Default VLAN ID per port.",
            ],
        );
    }

    if snap.sys.ip == swos::DEFAULT_IP
        || snap.sys.static_ip == swos::DEFAULT_IP
        || snap.sys.identity.eq_ignore_ascii_case("mikrotik")
    {
        c.flag(
            FindingId::DefaultIpOrIdentity,
            Severity::Low,
            format!(
                "ip={} static-ip={} identity={}",
                snap.sys.ip, snap.sys.static_ip, snap.sys.identity
            ),
            "Give the switch its own identity and a management address off the factory default.",
            &["In System, set Identity and a static or reserved management IP."],
        );
    }

    if snap.rstp_ports != all {
        c.flag(
            FindingId::StpDisabled,
            Severity::Medium,
            format!("RSTP is off on ports mask {:#05x}", all & !snap.rstp_ports),
            "Run RSTP on every port so a loop cannot take the network down.",
            &["In RSTP, enable RSTP on every port."],
        );
    }

    c.snmp_public(snap.snmp.enabled, &[snap.snmp.community.as_str()]);
    c.shared_password(shared_with);
    c.out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(findings: &[AuditFinding]) -> Vec<&'static str> {
        findings.iter().map(|f| f.id.as_str()).collect()
    }

    #[test]
    fn hardened_routeros_keeps_only_the_remaining_gaps() {
        let f = routeros("speedy", &routeros::tests::hardened(), &[]);
        assert_eq!(
            ids(&f),
            vec![
                "vlan_filtering_off",
                "default_pvid_no_vlan_table",
                "firmware_mismatch",
                "mac_winbox_all_interfaces",
                "discovery_all_interfaces",
                "logging_not_remote",
            ]
        );
        assert!(f
            .iter()
            .all(|f| f.device == "speedy" && !f.remediation.is_empty()));
    }

    #[test]
    fn routeros_flags_open_services_admin_and_shared_password() {
        let mut snap = routeros::tests::hardened();
        snap.services = routeros::tests::parse(
            r#"[{"name":"telnet","port":"23","address":"","disabled":"false","dynamic":"false"}]"#,
        );
        snap.users =
            routeros::tests::parse(r#"[{"name":"admin","group":"full","disabled":"false"}]"#);
        snap.bandwidth_server.enabled = "true".into();
        snap.ntp_client.enabled = "false".into();
        snap.dns.allow_remote_requests = "true".into();
        snap.mac_server.allowed_interface_list = "all".into();
        snap.snmp.enabled = "true".into();
        let f = ids(&routeros("speedy", &snap, &["pedro".into()]));
        for id in [
            "insecure_service",
            "service_unrestricted",
            "https_no_certificate",
            "default_admin_present",
            "no_read_only_orca_user",
            "shared_password",
            "mac_server_all_interfaces",
            "bandwidth_server_enabled",
            "dns_remote_requests",
            "snmp_public",
            "ntp_off",
        ] {
            assert!(f.contains(&id), "{id} missing from {f:?}");
        }
    }

    fn os_outdated(f: &[AuditFinding]) -> Option<Severity> {
        f.iter()
            .find(|f| f.id == FindingId::OsOutdated)
            .map(|f| f.severity)
    }

    #[test]
    fn routeros_os_outdated_compares_versions_or_reports_unknown() {
        let mut snap = routeros::tests::hardened();
        snap.update.latest_version = Some("7.21".into());
        assert_eq!(
            os_outdated(&routeros("speedy", &snap, &[])),
            Some(Severity::Medium)
        );
        snap.update.latest_version = Some("7.20.5".into());
        assert_eq!(os_outdated(&routeros("speedy", &snap, &[])), None);
        snap.update.latest_version = None;
        assert_eq!(
            os_outdated(&routeros("speedy", &snap, &[])),
            Some(Severity::Unknown)
        );
    }

    #[test]
    fn swos_os_outdated_is_unknown_without_a_latest_release() {
        let mut snap = swos::tests::pedro();
        snap.latest_version = None;
        assert_eq!(
            os_outdated(&swos("pedro", &snap, &[])),
            Some(Severity::Unknown)
        );
    }

    #[test]
    fn version_key_ignores_suffixes() {
        assert!(version_key("7.21beta2") > version_key("7.20.6 (stable)"));
        assert_eq!(version_key("7.20.6 (stable)"), vec![7, 20, 6]);
    }

    #[test]
    fn pedro_live_sample_findings() {
        let f = swos("pedro", &swos::tests::pedro(), &[]);
        assert_eq!(
            ids(&f),
            vec![
                "management_unrestricted",
                "os_outdated",
                "discovery_all_interfaces",
                "vlan_mode_not_strict",
                "snmp_public",
            ]
        );
    }

    #[test]
    fn swos_flags_rstp_off_default_ip_and_shared_password() {
        let mut snap = swos::tests::pedro();
        snap.rstp_ports = 0x01ff;
        snap.sys.ip = swos::DEFAULT_IP;
        let f = ids(&swos("pedro", &snap, &["speedy".into()]));
        assert!(
            f.contains(&"stp_disabled")
                && f.contains(&"default_ip_or_identity")
                && f.contains(&"shared_password")
        );
    }
}
