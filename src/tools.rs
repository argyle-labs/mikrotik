use plugin_toolkit::prelude::*;
use plugin_toolkit::secrets::Secret;

use crate::audit;
use crate::model::{AuditFinding, Os, Port, Service, SystemDetail, VlanReport};
use crate::routeros::{self, RouterOs};
use crate::swos::{self, SwOs};

pub const PLUGIN: &str = "mikrotik";

#[endpoint_resource(plugin = "mikrotik")]
pub struct MikrotikEndpoint {
    pub name: String,
    pub os: String,
    #[secret]
    pub username: String,
    #[secret]
    pub password: String,
    #[secret]
    pub admin_username: String,
    #[secret]
    pub admin_password: String,
    pub insecure: bool,
    pub enabled: bool,
}

pub enum Device {
    RouterOs(RouterOs),
    SwOs(SwOs),
}

pub enum Snapshot {
    RouterOs(Box<routeros::Snapshot>),
    SwOs(Box<swos::Snapshot>),
}

#[derive(Clone, Copy)]
pub enum Access {
    Read,
    Admin,
}

impl Access {
    const fn fields(self) -> (&'static str, &'static str) {
        match self {
            Self::Read => ("username", "password"),
            Self::Admin => ("admin_username", "admin_password"),
        }
    }
}

fn secret(name: &str, field: &str) -> Result<Secret<String>> {
    plugin_toolkit::secrets::resolve_scoped(PLUGIN, name, field)
}

pub async fn connect(name: &str, access: Access) -> Result<Device> {
    let row = endpoint_db::require(name)?;
    let os: Os = row.os.parse()?;
    let (user_field, password_field) = access.fields();
    let user = secret(name, user_field)?;
    let password = secret(name, password_field)?;
    let base_url = route::resolve_reachable(name, &row.routes, row.insecure).await?;
    Ok(match os {
        Os::Routeros => Device::RouterOs(RouterOs::new(
            &base_url,
            user.expose_secret(),
            &password,
            row.insecure,
        )?),
        Os::Swos => Device::SwOs(SwOs::new(
            &base_url,
            user.expose_secret(),
            password,
            row.insecure,
        )?),
    })
}

async fn swos_latest(model: &str) -> Option<String> {
    let url = swos::latest_version_url(model)?;
    let client = plugin_toolkit::api_client::ApiClientBuilder::new()
        .build()
        .ok()?;
    let resp = client.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.text()
        .await
        .ok()
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
}

impl Device {
    pub async fn snapshot(&self) -> Result<Snapshot> {
        match self {
            Self::RouterOs(d) => Ok(Snapshot::RouterOs(Box::new(d.snapshot().await?))),
            Self::SwOs(d) => {
                let mut snap = d.snapshot().await?;
                snap.latest_version = swos_latest(&snap.sys.model).await;
                Ok(Snapshot::SwOs(Box::new(snap)))
            }
        }
    }
}

impl Snapshot {
    pub fn ports(&self) -> Vec<Port> {
        match self {
            Self::RouterOs(s) => routeros::ports(s),
            Self::SwOs(s) => swos::ports(s),
        }
    }

    pub fn vlans(&self) -> VlanReport {
        match self {
            Self::RouterOs(s) => routeros::vlans(s),
            Self::SwOs(s) => swos::vlans(s),
        }
    }

    pub fn system(&self) -> SystemDetail {
        match self {
            Self::RouterOs(s) => routeros::system(s),
            Self::SwOs(s) => swos::system(s),
        }
    }

    pub fn services(&self) -> Vec<Service> {
        match self {
            Self::RouterOs(s) => routeros::services(s),
            Self::SwOs(s) => swos::services(s),
        }
    }

    pub fn audit(&self, device: &str, shared_with: &[String]) -> Vec<AuditFinding> {
        match self {
            Self::RouterOs(s) => audit::routeros(device, s, shared_with),
            Self::SwOs(s) => audit::swos(device, s, shared_with),
        }
    }
}

async fn snapshot(name: &str) -> Result<Snapshot> {
    connect(name, Access::Read).await?.snapshot().await
}

fn password_fingerprints(name: &str) -> Vec<String> {
    [Access::Read, Access::Admin]
        .into_iter()
        .filter_map(|access| secret(name, access.fields().1).ok())
        .map(|password| sha256_hex(password.expose_secret().as_bytes()))
        .collect()
}

pub fn shared_password_with(name: &str) -> Result<Vec<String>> {
    let mine = password_fingerprints(name);
    Ok(endpoint_db::list()?
        .into_iter()
        .filter(|r| r.enabled && r.name != name)
        .filter(|r| {
            password_fingerprints(&r.name)
                .iter()
                .any(|theirs| mine.contains(theirs))
        })
        .map(|r| r.name)
        .collect())
}

pub async fn audit_endpoint(name: &str) -> Result<Vec<AuditFinding>> {
    let snap = snapshot(name).await?;
    Ok(snap.audit(name, &shared_password_with(name)?))
}

#[orca_struct(args)]
pub struct EndpointArgs {
    #[orca(description = "Registered mikrotik endpoint name.")]
    #[arg(long)]
    pub name: String,
}

#[orca_tool(
    id = "01a2bb1b-16ac-7cde-9565-745ddcd68525",
    domain = "mikrotik",
    verb = "interface.list",
    role = "read",
    description = "List switch ports: name, type, link, speed, enabled, comment and PVID."
)]
async fn mikrotik_interface_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<Port>> {
    Ok(snapshot(&args.name).await?.ports())
}

#[orca_tool(
    id = "01a2bb1b-16ae-733b-811d-cca1837cf359",
    domain = "mikrotik",
    verb = "vlan.list",
    role = "read",
    description = "Show VLAN filtering state, the VLAN table with member ports, and per-port ingress VLAN handling."
)]
async fn mikrotik_vlan_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<VlanReport> {
    Ok(snapshot(&args.name).await?.vlans())
}

#[orca_tool(
    id = "01a2bb1b-16b1-72b4-bf08-12d1c389063c",
    domain = "mikrotik",
    verb = "system.detail",
    role = "read",
    description = "Show model, OS version, RouterBOOT firmware, serial, uptime and identity."
)]
async fn mikrotik_system_detail(args: EndpointArgs, _ctx: &ToolCtx) -> Result<SystemDetail> {
    Ok(snapshot(&args.name).await?.system())
}

#[orca_tool(
    id = "01a2bb1b-16b3-7e67-bf38-e16cb9ca2a64",
    domain = "mikrotik",
    verb = "service.list",
    role = "read",
    description = "List management services with their allowed source addresses and TLS certificate."
)]
async fn mikrotik_service_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<Service>> {
    Ok(snapshot(&args.name).await?.services())
}

#[orca_tool(
    id = "01a2bb1b-16b6-795b-ad70-f3b2c643071b",
    domain = "mikrotik",
    verb = "security.audit",
    role = "read",
    description = "Audit one device read-only and return typed findings with evidence and remediation steps."
)]
async fn mikrotik_security_audit(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<AuditFinding>> {
    audit_endpoint(&args.name).await
}
