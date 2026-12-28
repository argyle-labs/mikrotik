pub mod digest;
pub mod wire;

use std::net::Ipv4Addr;

use plugin_toolkit::prelude::*;
use plugin_toolkit::reqwest::header::HeaderValue;
use plugin_toolkit::reqwest::{Client, RequestBuilder, Response};
use plugin_toolkit::secrets::Secret;

use crate::model::{Os, Port, PortVlan, Service, SystemDetail, Vlan, VlanReport};
use digest::Challenge;
use wire::{FieldError, SwValue};

pub const DEFAULT_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 88, 1);
pub const BACKUP_PATH: &str = "/backup.swb";
const SPEEDS: [&str; 7] = ["10M", "100M", "1G", "10G", "200M", "2.5G", "5G"];
const VLAN_MODES: [&str; 3] = ["disabled", "optional", "strict"];
const VLAN_RECEIVE: [&str; 3] = ["any", "only tagged", "only untagged"];

fn bit(mask: u64, port: usize) -> bool {
    (mask >> port) & 1 == 1
}

fn ipv4(raw: u64) -> Ipv4Addr {
    Ipv4Addr::from(u32::try_from(raw).unwrap_or_default().to_le_bytes())
}

fn label<const N: usize>(table: [&str; N], code: u64) -> Option<String> {
    usize::try_from(code)
        .ok()
        .and_then(|i| table.get(i))
        .map(|s| (*s).to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub names: Vec<String>,
    pub enabled: u64,
    pub up: u64,
    pub speeds: Vec<u64>,
}

impl Link {
    pub fn from_wire(v: &SwValue) -> Result<Self, FieldError> {
        Ok(Self {
            names: v.texts("i0a")?,
            enabled: v.num("i01")?,
            up: v.num("i06")?,
            speeds: v.nums("i08")?,
        })
    }

    pub fn all_ports(&self) -> u64 {
        u32::try_from(self.names.len())
            .ok()
            .and_then(|n| 1u64.checked_shl(n))
            .map_or(u64::MAX, |bit| bit - 1)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fwd {
    pub vlan_mode: Vec<u64>,
    pub vlan_receive: Vec<u64>,
    pub default_vlan_id: Vec<u64>,
}

impl Fwd {
    pub fn from_wire(v: &SwValue) -> Result<Self, FieldError> {
        Ok(Self {
            vlan_mode: v.nums("i15")?,
            vlan_receive: v.nums("i17")?,
            default_vlan_id: v.nums("i18")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlanEntry {
    pub id: u64,
    pub members: u64,
}

impl VlanEntry {
    pub fn table(v: &SwValue) -> Result<Vec<Self>, FieldError> {
        v.items()?
            .iter()
            .map(|e| {
                Ok(Self {
                    id: e.num("i01")?,
                    members: e.num("i02")?,
                })
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sys {
    pub uptime_secs: u64,
    pub ip: Ipv4Addr,
    pub static_ip: Ipv4Addr,
    pub serial: String,
    pub identity: String,
    pub version: String,
    pub build: u64,
    pub model: String,
    pub discovery_ports: u64,
    pub allow_from: Ipv4Addr,
    pub allow_from_bits: u64,
    pub allow_from_ports: u64,
    pub allow_from_vlan: u64,
}

impl Sys {
    pub fn from_wire(v: &SwValue) -> Result<Self, FieldError> {
        Ok(Self {
            uptime_secs: v.num("i01")?,
            ip: ipv4(v.num("i02")?),
            static_ip: ipv4(v.num("i09")?),
            serial: v.text("i04")?,
            identity: v.text("i05")?,
            version: v.text("i06")?,
            build: v.num("i0b")?,
            model: v.text("i07")?,
            discovery_ports: v.num("i08")?,
            allow_from: ipv4(v.num("i19")?),
            allow_from_bits: v.num("i1a")?,
            allow_from_ports: v.num("i12")?,
            allow_from_vlan: v.num("i1b")?,
        })
    }

    pub fn full_version(&self) -> String {
        format!("{}.{}", self.version, self.build)
    }

    pub fn uptime(&self) -> String {
        let s = self.uptime_secs;
        format!(
            "{}d{:02}h{:02}m{:02}s",
            s / 86_400,
            s / 3_600 % 24,
            s / 60 % 60,
            s % 60
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snmp {
    pub enabled: bool,
    pub community: String,
}

impl Snmp {
    pub fn from_wire(v: &SwValue) -> Result<Self, FieldError> {
        Ok(Self {
            enabled: v.num("i01")? == 1,
            community: v.text("i02")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub link: Link,
    pub fwd: Fwd,
    pub vlans: Vec<VlanEntry>,
    pub sys: Sys,
    pub rstp_ports: u64,
    pub snmp: Snmp,
    pub latest_version: Option<String>,
}

pub struct SwOs {
    http: Client,
    base_url: String,
    user: String,
    password: Secret<String>,
}

impl SwOs {
    pub fn new(
        base_url: &str,
        user: &str,
        password: Secret<String>,
        insecure: bool,
    ) -> Result<Self> {
        let http = plugin_toolkit::api_client::ApiClientBuilder::new()
            .insecure(insecure)
            .build()?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            user: user.to_owned(),
            password,
        })
    }

    async fn authorized(
        &self,
        method: &str,
        path: &str,
        build: impl Fn(&Client, String) -> RequestBuilder,
    ) -> Result<Response> {
        let url = format!("{}{path}", self.base_url);
        let label = format!("{method} {path}");
        let first = build(&self.http, url.clone())
            .send()
            .await
            .map_err(|e| anyhow!("{label}: {e}"))?;
        if first.status().as_u16() != 401 {
            return Ok(first);
        }
        let challenge = first
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok())
            .and_then(Challenge::parse)
            .ok_or_else(|| anyhow!("{label}: 401 without a digest challenge"))?;
        let cnonce = sha256_hex(format!("{}{}", challenge.nonce, std::process::id()).as_bytes());
        let header = challenge.authorization(
            &self.user,
            self.password.expose_secret(),
            method,
            path,
            &cnonce[..16],
        );
        let value: HeaderValue = header
            .parse()
            .map_err(|_| anyhow!("{label}: invalid digest header"))?;
        build(&self.http, url)
            .header("authorization", value)
            .send()
            .await
            .map_err(|e| anyhow!("{label}: {e}"))
    }

    pub async fn get_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let resp = self.authorized("GET", path, |c, url| c.get(url)).await?;
        let status = resp.status();
        let body = resp.bytes().await.map_err(|e| anyhow!("GET {path}: {e}"))?;
        if !status.is_success() {
            bail!("GET {path}: HTTP {}", status.as_u16());
        }
        Ok(body)
    }

    pub async fn get(&self, path: &str) -> Result<SwValue> {
        let body = self.get_bytes(path).await?;
        Ok(wire::parse(&String::from_utf8_lossy(&body))?)
    }

    pub async fn snapshot(&self) -> Result<Snapshot> {
        Ok(Snapshot {
            link: Link::from_wire(&self.get("/link.b").await?)?,
            fwd: Fwd::from_wire(&self.get("/fwd.b").await?)?,
            vlans: VlanEntry::table(&self.get("/vlan.b").await?)?,
            sys: Sys::from_wire(&self.get("/sys.b").await?)?,
            rstp_ports: self.get("/rstp.b").await?.num("i01")?,
            snmp: Snmp::from_wire(&self.get("/snmp.b").await?)?,
            latest_version: None,
        })
    }

    pub async fn restore(&self, backup: &[u8]) -> Result<()> {
        let boundary = format!("orca{}", &sha256_hex(backup)[..24]);
        let mut body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"backup.swb\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(backup);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let content_type: HeaderValue = format!("multipart/form-data; boundary={boundary}")
            .parse()
            .map_err(|_| anyhow!("POST {BACKUP_PATH}: invalid content type"))?;
        let resp = self
            .authorized("POST", BACKUP_PATH, |c, url| {
                c.post(url)
                    .header("content-type", content_type.clone())
                    .body(body.clone())
            })
            .await?;
        if !resp.status().is_success() {
            bail!("POST {BACKUP_PATH}: HTTP {}", resp.status().as_u16());
        }
        Ok(())
    }
}

pub fn latest_version_url(model: &str) -> Option<String> {
    let family = model.split('-').next()?.to_ascii_lowercase();
    Some(format!(
        "https://upgrade.mikrotik.com/swoslite/{family}g/LATEST"
    ))
}

pub fn ports(snap: &Snapshot) -> Vec<Port> {
    snap.link
        .names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let up = bit(snap.link.up, i);
            Port {
                name: format!("port{}", i + 1),
                kind: port_kind(&snap.sys.model, i),
                link: up,
                speed: snap
                    .link
                    .speeds
                    .get(i)
                    .filter(|_| up)
                    .and_then(|c| label(SPEEDS, *c)),
                enabled: bit(snap.link.enabled, i),
                comment: Some(name.clone()).filter(|n| !n.is_empty()),
                pvid: snap
                    .fwd
                    .default_vlan_id
                    .get(i)
                    .and_then(|v| u16::try_from(*v).ok()),
            }
        })
        .collect()
}

fn port_kind(model: &str, port: usize) -> String {
    model
        .split('-')
        .skip(1)
        .flat_map(|group| {
            let count: usize = group
                .chars()
                .take_while(char::is_ascii_digit)
                .collect::<String>()
                .parse()
                .unwrap_or_default();
            let kind = if group.contains('S') { "sfp" } else { "ether" };
            std::iter::repeat_n(kind, count)
        })
        .nth(port)
        .unwrap_or("ether")
        .to_owned()
}

fn port_names(mask: u64, count: usize) -> Vec<String> {
    (0..count)
        .filter(|i| bit(mask, *i))
        .map(|i| format!("port{}", i + 1))
        .collect()
}

pub fn vlans(snap: &Snapshot) -> VlanReport {
    let count = snap.link.names.len();
    VlanReport {
        filtering: snap.fwd.vlan_mode.iter().any(|m| *m != 0),
        vlans: snap
            .vlans
            .iter()
            .map(|v| Vlan {
                id: u16::try_from(v.id).unwrap_or_default(),
                tagged: Vec::new(),
                untagged: Vec::new(),
                members: port_names(v.members, count),
            })
            .collect(),
        ports: (0..count)
            .map(|i| PortVlan {
                port: format!("port{}", i + 1),
                mode: snap
                    .fwd
                    .vlan_mode
                    .get(i)
                    .and_then(|m| label(VLAN_MODES, *m)),
                receive: snap
                    .fwd
                    .vlan_receive
                    .get(i)
                    .and_then(|r| label(VLAN_RECEIVE, *r)),
                default_vlan_id: snap
                    .fwd
                    .default_vlan_id
                    .get(i)
                    .and_then(|v| u16::try_from(*v).ok())
                    .unwrap_or(1),
            })
            .collect(),
    }
}

pub fn system(snap: &Snapshot) -> SystemDetail {
    SystemDetail {
        os: Os::Swos,
        identity: snap.sys.identity.clone(),
        model: snap.sys.model.clone(),
        os_version: snap.sys.full_version(),
        firmware: None,
        upgrade_firmware: None,
        serial: Some(snap.sys.serial.clone()),
        uptime: snap.sys.uptime(),
    }
}

pub fn allowed_from(sys: &Sys) -> Vec<String> {
    if sys.allow_from_bits == 0 {
        Vec::new()
    } else {
        vec![format!("{}/{}", sys.allow_from, sys.allow_from_bits)]
    }
}

pub fn services(snap: &Snapshot) -> Vec<Service> {
    vec![
        Service {
            name: "http".into(),
            enabled: true,
            port: Some(80),
            allowed_addresses: allowed_from(&snap.sys),
            certificate: None,
        },
        Service {
            name: "snmp".into(),
            enabled: snap.snmp.enabled,
            port: Some(161),
            allowed_addresses: allowed_from(&snap.sys),
            certificate: None,
        },
        Service {
            name: "mikrotik-discovery".into(),
            enabled: snap.sys.discovery_ports != 0,
            port: Some(5678),
            allowed_addresses: Vec::new(),
            certificate: None,
        },
    ]
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub const LINK: &str = "{i01:0x03ff,i0c:0x0000,i02:0x03ff,i03:0x03ff,i16:0x0000,i12:0x0000,i05:[0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],i06:0x0351,i07:0x0351,i13:0x0000,i14:0x0000,i15:0x0000,i0b:0x0000,i08:[0x02,0x07,0x07,0x07,0x02,0x07,0x02,0x07,0x03,0x03],i09:[0x00009c27,0x00000000,0x0000301b,0x00000000,0x00009a47,0x00000000,0x0000381f,0x00000000,0x0000180b,0x0000aef1],i0a:['6e696e74656e646f20737769746368','66726565','66726565','66726565','70657465206170706c657476','66726565','6272616769','66726565','753770726f786720706f652d696e6a','7370656564792075706c696e6b'],i0d:[0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],i0e:[0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],i0f:[0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],i10:[0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],i11:[0xffff,0xffff,0xffff,0xffff,0xffff,0xffff,0xffff,0xffff,0xffff,0xffff]}";
    pub const FWD: &str = "{i01:0x03fe,i02:0x03fd,i03:0x03fb,i04:0x03f7,i05:0x03ef,i06:0x03df,i07:0x03bf,i08:0x037f,i09:0x02ff,i0a:0x01ff,i10:0x0000,i11:0x0000,i12:0x0000,i13:0x0000,i14:0x0001,i15:[0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01,0x01],i17:[0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00],i18:[0x0001,0x0001,0x0001,0x0001,0x0001,0x0001,0x0001,0x0001,0x0001,0x0001],i19:0x0000,i1a:[0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000],i1b:0x0000,i1c:0x03ff,i1d:[0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000],i1e:[0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000,0x0000]}";
    pub const SYS: &str = "{i01:0x00533822,i02:0x040a0a0a,i03:'f41e5718f0d6',i04:'4847563041313352414343',i05:'706564726f',i06:'322e3230',i0b:0x6864f8f7,i07:'4353533631302d38472d32532b',i12:0x03ff,i08:0x03ff,i21:0x00,i09:0xb20a0a0a,i0a:0x00,i0c:0x00,i0d:0x01,i0e:0x8000,i0f:0x00,i2a:0x00,i10:0x8000,i11:'789a18dac2c6',i13:0x03ff,i14:0x01,i15:0x0000,i1e:0x0000,i16:0x0000,i1f:0x0000,i1c:0x00,i1d:0x00,i17:0x01,i29:0x01,i27:0x0000,i28:0x01,i19:0x00000000,i1a:0x00,i1b:0x0000,i20:0x00,i22:0x002f,i23:0x00,i24:0x0000,i25:0x0000,i26:0x0000,i2b:''}";
    pub const RSTP: &str = "{i01:0x03ff,i02:[0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x03,0x02],i03:[0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x00000000,0x00000002],i04:[0x00000004,0x00000000,0x00000000,0x00000000,0x00000004,0x00000000,0x00000004,0x00000000,0x00000002,0x00000002],i05:0x03ff,i06:0x03ff,i07:0x0151,i08:0x0351,i09:0x0351}";
    pub const SNMP: &str = "{i01:0x01,i02:'7075626c6963',i03:'',i04:''}";

    pub fn pedro() -> Snapshot {
        let p = |s: &str| wire::parse(s).unwrap();
        Snapshot {
            link: Link::from_wire(&p(LINK)).unwrap(),
            fwd: Fwd::from_wire(&p(FWD)).unwrap(),
            vlans: VlanEntry::table(&p("[]")).unwrap(),
            sys: Sys::from_wire(&p(SYS)).unwrap(),
            rstp_ports: p(RSTP).num("i01").unwrap(),
            snmp: Snmp::from_wire(&p(SNMP)).unwrap(),
            latest_version: Some("2.21.1766066090".into()),
        }
    }

    #[test]
    fn decodes_sys_from_a_live_sample() {
        let s = pedro().sys;
        assert_eq!(s.identity, "pedro");
        assert_eq!(s.model, "CSS610-8G-2S+");
        assert_eq!(s.ip, Ipv4Addr::new(10, 10, 10, 4));
        assert_eq!(s.full_version(), "2.20.1751447799");
        assert_eq!(s.allow_from_bits, 0);
        assert_eq!(s.uptime(), "63d02h57m38s");
    }

    #[test]
    fn decodes_ports_with_names_link_and_speed() {
        let p = ports(&pedro());
        assert_eq!(p.len(), 10);
        assert_eq!(p[0].comment.as_deref(), Some("nintendo switch"));
        assert!(p[0].link && !p[1].link);
        assert_eq!(p[0].speed.as_deref(), Some("1G"));
        assert_eq!(p[1].speed, None);
        assert_eq!(p[9].speed.as_deref(), Some("10G"));
        assert_eq!(p[9].pvid, Some(1));
        assert_eq!((p[7].kind.as_str(), p[8].kind.as_str()), ("ether", "sfp"));
    }

    #[test]
    fn decodes_per_port_vlan_mode() {
        let v = vlans(&pedro());
        assert!(v.filtering && v.vlans.is_empty());
        assert_eq!(v.ports[0].mode.as_deref(), Some("optional"));
        assert_eq!(v.ports[0].receive.as_deref(), Some("any"));
    }

    #[test]
    fn vlan_table_members_are_port_names() {
        let table =
            VlanEntry::table(&wire::parse("[{i01:0x000a,i02:0x0201,i03:0x00}]").unwrap()).unwrap();
        assert_eq!(
            table,
            vec![VlanEntry {
                id: 10,
                members: 0x0201
            }]
        );
        assert_eq!(port_names(0x0201, 10), vec!["port1", "port10"]);
    }

    #[test]
    fn upgrade_url_follows_the_model_family() {
        assert_eq!(
            latest_version_url("CSS610-8G-2S+").as_deref(),
            Some("https://upgrade.mikrotik.com/swoslite/css610g/LATEST")
        );
    }
}
