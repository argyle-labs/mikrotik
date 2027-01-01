use plugin_toolkit::api_client::ApiClientBuilder;
use plugin_toolkit::prelude::*;
use plugin_toolkit::reqwest::{Client, RequestBuilder};
use plugin_toolkit::secrets::Secret;
use plugin_toolkit::serde::de::{DeserializeOwned, IgnoredAny};

use crate::model::{Os, Port, PortVlan, Service, SystemDetail, Vlan, VlanReport};

pub fn is_true(flag: &str) -> bool {
    matches!(flag, "true" | "yes")
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Resource {
    pub board_name: String,
    pub version: String,
    pub uptime: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Routerboard {
    pub current_firmware: String,
    pub upgrade_firmware: String,
    pub serial_number: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Identity {
    pub name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct PackageUpdate {
    pub channel: String,
    pub installed_version: String,
    pub latest_version: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Interface {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub running: String,
    pub disabled: String,
    pub comment: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Bridge {
    pub name: String,
    pub vlan_filtering: String,
    pub protocol_mode: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct BridgePort {
    pub interface: String,
    pub pvid: String,
    pub frame_types: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct BridgeVlan {
    pub vlan_ids: String,
    pub tagged: String,
    pub untagged: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct IpService {
    pub name: String,
    pub port: String,
    pub address: Option<String>,
    pub disabled: String,
    pub dynamic: String,
    pub certificate: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct User {
    pub name: String,
    pub group: String,
    pub disabled: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct UserGroup {
    pub name: String,
    pub policy: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Certificate {
    pub name: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct InterfaceListScope {
    pub allowed_interface_list: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Discovery {
    pub discover_interface_list: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Toggle {
    pub enabled: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Dns {
    pub allow_remote_requests: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct Cloud {
    pub ddns_enabled: String,
    pub back_to_home_vpn: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct SnmpCommunity {
    pub name: String,
    pub disabled: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct LoggingRule {
    pub action: String,
    pub disabled: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct LoggingAction {
    pub name: String,
    pub target: String,
    pub remote: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case", default)]
pub struct ScriptOutput {
    pub ret: String,
}

#[derive(Serialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case")]
struct ExecuteScript<'a> {
    script: &'a str,
    as_string: &'a str,
}

#[derive(Serialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case")]
struct FileUpload<'a> {
    name: &'a str,
    contents: &'a str,
}

#[derive(Serialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case")]
struct DryRunImport<'a> {
    file_name: &'a str,
    dry_run: &'a str,
}

#[derive(Serialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case")]
struct RemoveFile<'a> {
    numbers: &'a str,
}

#[derive(Serialize)]
#[serde(crate = "plugin_toolkit::serde", rename_all = "kebab-case")]
struct ResetConfiguration<'a> {
    no_defaults: &'a str,
    keep_users: &'a str,
    skip_backup: &'a str,
    run_after_reset: &'a str,
}

pub struct Snapshot {
    pub resource: Resource,
    pub routerboard: Routerboard,
    pub identity: Identity,
    pub update: PackageUpdate,
    pub interfaces: Vec<Interface>,
    pub bridges: Vec<Bridge>,
    pub bridge_ports: Vec<BridgePort>,
    pub bridge_vlans: Vec<BridgeVlan>,
    pub services: Vec<IpService>,
    pub users: Vec<User>,
    pub groups: Vec<UserGroup>,
    pub certificates: Vec<Certificate>,
    pub mac_server: InterfaceListScope,
    pub mac_winbox: InterfaceListScope,
    pub discovery: Discovery,
    pub bandwidth_server: Toggle,
    pub proxy: Toggle,
    pub socks: Toggle,
    pub upnp: Toggle,
    pub dns: Dns,
    pub cloud: Cloud,
    pub snmp: Toggle,
    pub snmp_communities: Vec<SnmpCommunity>,
    pub ntp_client: Toggle,
    pub logging_rules: Vec<LoggingRule>,
    pub logging_actions: Vec<LoggingAction>,
}

pub struct RouterOs {
    http: Client,
    base_url: String,
}

pub const EXPORT_FILE: &str = "orca-restore.rsc";

impl RouterOs {
    pub fn new(
        base_url: &str,
        user: &Secret<String>,
        password: &Secret<String>,
        insecure: bool,
    ) -> Result<Self> {
        let http = ApiClientBuilder::new()
            .basic_auth(user, password)?
            .insecure(insecure)
            .build()?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
        })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/rest/{path}", self.base_url)
    }

    async fn send<T: DeserializeOwned>(&self, label: &str, req: RequestBuilder) -> Result<T> {
        let resp = req.send().await.map_err(|e| anyhow!("{label}: {e}"))?;
        let status = resp.status();
        let body = resp.text().await.map_err(|e| anyhow!("{label}: {e}"))?;
        if !status.is_success() {
            bail!(
                "{label}: HTTP {} {}",
                status.as_u16(),
                body.chars().take(200).collect::<String>()
            );
        }
        plugin_toolkit::serde_json::from_str(&body)
            .with_context(|| format!("{label}: decode response"))
    }

    pub async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        self.send(&format!("GET /rest/{path}"), self.http.get(self.url(path)))
            .await
    }

    pub async fn snapshot(&self) -> Result<Snapshot> {
        Ok(Snapshot {
            resource: self.get("system/resource").await?,
            routerboard: self.get("system/routerboard").await?,
            identity: self.get("system/identity").await?,
            update: self.get("system/package/update").await?,
            interfaces: self.get("interface").await?,
            bridges: self.get("interface/bridge").await?,
            bridge_ports: self.get("interface/bridge/port").await?,
            bridge_vlans: self.get("interface/bridge/vlan").await?,
            services: self.get("ip/service").await?,
            users: self.get("user").await?,
            groups: self.get("user/group").await?,
            certificates: self.get("certificate").await?,
            mac_server: self.get("tool/mac-server").await?,
            mac_winbox: self.get("tool/mac-server/mac-winbox").await?,
            discovery: self.get("ip/neighbor/discovery-settings").await?,
            bandwidth_server: self.get("tool/bandwidth-server").await?,
            proxy: self.get("ip/proxy").await?,
            socks: self.get("ip/socks").await?,
            upnp: self.get("ip/upnp").await?,
            dns: self.get("ip/dns").await?,
            cloud: self.get("ip/cloud").await?,
            snmp: self.get("snmp").await?,
            snmp_communities: self.get("snmp/community").await?,
            ntp_client: self.get("system/ntp/client").await?,
            logging_rules: self.get("system/logging").await?,
            logging_actions: self.get("system/logging/action").await?,
        })
    }

    pub async fn export(&self) -> Result<String> {
        let body = ExecuteScript {
            script: "/export show-sensitive",
            as_string: "",
        };
        let out: ScriptOutput = self
            .send(
                "POST /rest/execute",
                self.http.post(self.url("execute")).json(&body),
            )
            .await?;
        Ok(out.ret)
    }

    async fn post<B: plugin_toolkit::serde::Serialize>(&self, path: &str, body: &B) -> Result<()> {
        self.send::<IgnoredAny>(
            &format!("POST /rest/{path}"),
            self.http.post(self.url(path)).json(body),
        )
        .await?;
        Ok(())
    }

    pub async fn restore(&self, export: &str) -> Result<()> {
        let script = restore_script(export);
        let upload = FileUpload {
            name: EXPORT_FILE,
            contents: &script,
        };
        self.send::<IgnoredAny>(
            "PUT /rest/file",
            self.http.put(self.url("file")).json(&upload),
        )
        .await?;
        let dry_run = DryRunImport {
            file_name: EXPORT_FILE,
            dry_run: "",
        };
        if let Err(e) = self.post("import", &dry_run).await {
            let cleanup = self
                .post(
                    "file/remove",
                    &RemoveFile {
                        numbers: EXPORT_FILE,
                    },
                )
                .await;
            return Err(match cleanup {
                Ok(()) => e,
                Err(c) => anyhow!("{e:#}; also failed to remove {EXPORT_FILE}: {c:#}"),
            });
        }
        let reset = ResetConfiguration {
            no_defaults: "yes",
            keep_users: "yes",
            skip_backup: "no",
            run_after_reset: EXPORT_FILE,
        };
        self.post("system/reset-configuration", &reset).await
    }
}

pub fn restore_script(export: &str) -> String {
    format!(
        "{}\n/file remove [find name=\"{EXPORT_FILE}\"]\n",
        export.trim_end()
    )
}

fn csv(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub fn open_to_any(address: Option<&str>) -> bool {
    let allowed = address.map(csv).unwrap_or_default();
    allowed.is_empty() || allowed.iter().any(|a| a == "0.0.0.0/0" || a == "::/0")
}

fn vlan_ids(spec: &str) -> Vec<u16> {
    csv(spec)
        .iter()
        .flat_map(|part| match part.split_once('-') {
            Some((lo, hi)) => match (lo.parse::<u16>(), hi.parse::<u16>()) {
                (Ok(lo), Ok(hi)) => (lo..=hi).collect(),
                _ => Vec::new(),
            },
            None => part.parse::<u16>().into_iter().collect(),
        })
        .collect()
}

pub fn ports(snap: &Snapshot) -> Vec<Port> {
    snap.interfaces
        .iter()
        .map(|i| Port {
            name: i.name.clone(),
            kind: i.kind.clone(),
            link: is_true(&i.running),
            speed: None,
            enabled: !is_true(&i.disabled),
            comment: i.comment.clone().filter(|c| !c.is_empty()),
            pvid: snap
                .bridge_ports
                .iter()
                .find(|p| p.interface == i.name)
                .and_then(|p| p.pvid.parse().ok()),
        })
        .collect()
}

pub fn vlans(snap: &Snapshot) -> VlanReport {
    let vlans = snap
        .bridge_vlans
        .iter()
        .flat_map(|v| {
            let tagged = csv(&v.tagged);
            let untagged = csv(&v.untagged);
            let members: Vec<String> = tagged.iter().chain(&untagged).cloned().collect();
            vlan_ids(&v.vlan_ids).into_iter().map(move |id| Vlan {
                id,
                tagged: tagged.clone(),
                untagged: untagged.clone(),
                members: members.clone(),
            })
        })
        .collect();
    VlanReport {
        filtering: !snap.bridges.is_empty()
            && snap.bridges.iter().all(|b| is_true(&b.vlan_filtering)),
        vlans,
        ports: snap
            .bridge_ports
            .iter()
            .map(|p| PortVlan {
                port: p.interface.clone(),
                mode: None,
                receive: Some(p.frame_types.clone()),
                default_vlan_id: p.pvid.parse().unwrap_or(1),
            })
            .collect(),
    }
}

pub fn system(snap: &Snapshot) -> SystemDetail {
    SystemDetail {
        os: Os::Routeros,
        identity: snap.identity.name.clone(),
        model: snap.resource.board_name.clone(),
        os_version: snap.resource.version.clone(),
        firmware: Some(snap.routerboard.current_firmware.clone()),
        upgrade_firmware: Some(snap.routerboard.upgrade_firmware.clone()),
        serial: Some(snap.routerboard.serial_number.clone()),
        uptime: snap.resource.uptime.clone(),
    }
}

pub fn configured_services(snap: &Snapshot) -> impl Iterator<Item = &IpService> {
    snap.services.iter().filter(|s| !is_true(&s.dynamic))
}

pub fn services(snap: &Snapshot) -> Vec<Service> {
    configured_services(snap)
        .map(|s| Service {
            name: s.name.clone(),
            enabled: !is_true(&s.disabled),
            port: s.port.parse().ok(),
            allowed_addresses: s.address.as_deref().map(csv).unwrap_or_default(),
            certificate: s
                .certificate
                .clone()
                .filter(|c| !c.is_empty() && c != "none"),
        })
        .collect()
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn parse<T: DeserializeOwned>(json: &str) -> T {
        plugin_toolkit::serde_json::from_str(json).unwrap()
    }

    pub fn hardened() -> Snapshot {
        Snapshot {
            resource: parse(
                r#"{"board-name":"CRS309-1G-8S+","version":"7.20.6 (stable)","uptime":"12w1d12h49m22s"}"#,
            ),
            routerboard: parse(
                r#"{"current-firmware":"7.11","upgrade-firmware":"7.20.6","serial-number":"HFG0959X5H2"}"#,
            ),
            identity: parse(r#"{"name":"speedy"}"#),
            update: parse(
                r#"{"channel":"stable","installed-version":"7.20.6","latest-version":"7.20.6"}"#,
            ),
            interfaces: parse(
                r#"[{"name":"gigabit_uplink_office","type":"ether","running":"true","disabled":"false","comment":"office: U6-Lite AP"},{"name":"sfp-sfpplus1","type":"ether","running":"false","disabled":"false","comment":"free"},{"name":"bridgeLocal","type":"bridge","running":"true","disabled":"false","comment":"defconf"}]"#,
            ),
            bridges: parse(
                r#"[{"name":"bridgeLocal","vlan-filtering":"false","protocol-mode":"rstp"}]"#,
            ),
            bridge_ports: parse(
                r#"[{"interface":"gigabit_uplink_office","pvid":"1","frame-types":"admit-all"},{"interface":"sfp-sfpplus1","pvid":"1","frame-types":"admit-all"}]"#,
            ),
            bridge_vlans: parse("[]"),
            services: parse(
                r#"[{"name":"ftp","port":"21","address":"","disabled":"true","dynamic":"false"},{"name":"ssh","port":"22","address":"10.10.10.0/24,100.64.0.0/10","disabled":"false","dynamic":"false"},{"name":"telnet","port":"23","address":"","disabled":"true","dynamic":"false"},{"name":"dhcpclient","port":"68","disabled":"false","dynamic":"true"},{"name":"www","port":"80","address":"","disabled":"true","dynamic":"false"},{"name":"www-ssl","port":"443","address":"10.10.10.0/24,100.64.0.0/10","disabled":"false","dynamic":"false","certificate":"speedy-https"},{"name":"winbox","port":"8291","address":"10.10.10.0/24,100.64.0.0/10","disabled":"false","dynamic":"false"},{"name":"api","port":"8728","address":"","disabled":"true","dynamic":"false"},{"name":"api-ssl","port":"8729","address":"","disabled":"true","dynamic":"false","certificate":"none"}]"#,
            ),
            users: parse(
                r#"[{"name":"admin","group":"full","disabled":"true"},{"name":"netadmin","group":"full","disabled":"false"},{"name":"orca","group":"orca-read","disabled":"false"}]"#,
            ),
            groups: parse(
                r#"[{"name":"full","policy":"local,telnet,ssh,ftp,reboot,read,write,policy,test,winbox,password,web,sniff,sensitive,api,romon,rest-api"},{"name":"orca-read","policy":"read,api,rest-api,!local,!telnet,!ssh,!ftp,!reboot,!write,!policy,!test,!winbox,!password,!web,!sniff,!sensitive,!romon"}]"#,
            ),
            certificates: parse(r#"[{"name":"speedy-https"},{"name":"speedy-ca"}]"#),
            mac_server: parse(r#"{"allowed-interface-list":"none"}"#),
            mac_winbox: parse(r#"{"allowed-interface-list":"all"}"#),
            discovery: parse(r#"{"discover-interface-list":"static"}"#),
            bandwidth_server: parse(r#"{"enabled":"false"}"#),
            proxy: parse(r#"{"enabled":"false"}"#),
            socks: parse(r#"{"enabled":"false"}"#),
            upnp: parse(r#"{"enabled":"false"}"#),
            dns: parse(r#"{"allow-remote-requests":"false"}"#),
            cloud: parse(r#"{"ddns-enabled":"auto","back-to-home-vpn":"revoked-and-disabled"}"#),
            snmp: parse(r#"{"enabled":"false"}"#),
            snmp_communities: parse(r#"[{"name":"public","disabled":"false"}]"#),
            ntp_client: parse(r#"{"enabled":"true"}"#),
            logging_rules: parse(
                r#"[{"action":"memory","disabled":"false"},{"action":"echo","disabled":"false"}]"#,
            ),
            logging_actions: parse(
                r#"[{"name":"memory","target":"memory"},{"name":"remote","target":"remote","remote":"0.0.0.0"}]"#,
            ),
        }
    }

    #[test]
    fn restore_script_removes_its_own_file() {
        let script = restore_script("/system identity\nset name=speedy\n");
        assert_eq!(
            script,
            "/system identity\nset name=speedy\n/file remove [find name=\"orca-restore.rsc\"]\n"
        );
    }

    #[test]
    fn open_to_any_treats_default_routes_as_unrestricted() {
        assert!(open_to_any(None));
        assert!(open_to_any(Some("")));
        assert!(open_to_any(Some("10.10.10.0/24,0.0.0.0/0")));
        assert!(!open_to_any(Some("10.10.10.0/24")));
    }

    #[test]
    fn ports_join_bridge_pvid_and_skip_empty_comments() {
        let p = ports(&hardened());
        assert_eq!(p.len(), 3);
        assert_eq!(p[0].pvid, Some(1));
        assert!(p[0].link && !p[1].link);
        assert_eq!(p[2].pvid, None);
    }

    #[test]
    fn vlan_ranges_expand_per_id() {
        let mut snap = hardened();
        snap.bridge_vlans = parse(
            r#"[{"vlan-ids":"10,20-21","tagged":"bridgeLocal,sfp-sfpplus1","untagged":"gigabit_uplink_office"}]"#,
        );
        let report = vlans(&snap);
        assert!(!report.filtering);
        assert_eq!(
            report.vlans.iter().map(|v| v.id).collect::<Vec<_>>(),
            vec![10, 20, 21]
        );
        assert_eq!(report.vlans[0].members.len(), 3);
    }

    #[test]
    fn services_drop_dynamic_entries_and_none_certificates() {
        let s = services(&hardened());
        assert!(s.iter().all(|s| s.name != "dhcpclient"));
        let ssl = s.iter().find(|s| s.name == "www-ssl").unwrap();
        assert_eq!(ssl.certificate.as_deref(), Some("speedy-https"));
        assert_eq!(ssl.allowed_addresses.len(), 2);
        assert_eq!(
            s.iter().find(|s| s.name == "api-ssl").unwrap().certificate,
            None
        );
    }
}
