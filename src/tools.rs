use plugin_toolkit::prelude::*;

use crate::audit;
use crate::instance::{self, Instance};
use crate::model::{AuditFinding, Os, Port, Service, SystemDetail, VlanReport};
use crate::routeros::{self, RouterOs};
use crate::swos::{self, SwOs};

pub const PLUGIN: &str = "mikrotik";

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

pub async fn connect(instance: &Instance, access: Access) -> Result<Device> {
    let (user_field, password_field) = access.fields();
    let user = instance::secret(instance, user_field)?;
    let password = instance::secret(instance, password_field)?;
    let cfg = &instance.config;
    Ok(match cfg.os {
        Os::Routeros => Device::RouterOs(RouterOs::new(
            &cfg.base_url,
            &user,
            &password,
            cfg.insecure,
        )?),
        Os::Swos => Device::SwOs(SwOs::new(
            &cfg.base_url,
            user.expose_secret(),
            password,
            cfg.insecure,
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

pub async fn snapshot(instance: &Instance) -> Result<Snapshot> {
    connect(instance, Access::Read).await?.snapshot().await
}

fn password_fingerprints(instance: &Instance) -> Vec<String> {
    [Access::Read, Access::Admin]
        .into_iter()
        .filter_map(|access| instance::secret(instance, access.fields().1).ok())
        .map(|password| sha256_hex(password.expose_secret().as_bytes()))
        .collect()
}

pub fn shared_password_with(instance: &Instance, all: &[Instance]) -> Vec<String> {
    let mine = password_fingerprints(instance);
    all.iter()
        .filter(|other| other.name != instance.name)
        .filter(|other| {
            password_fingerprints(other)
                .iter()
                .any(|theirs| mine.contains(theirs))
        })
        .map(|other| other.name.clone())
        .collect()
}

pub async fn audit_endpoint(name: &str) -> Result<Vec<AuditFinding>> {
    let all = instance::enabled()?;
    let target = all
        .iter()
        .find(|i| i.name == name)
        .ok_or_else(|| anyhow!("no enabled mikrotik instance `{name}`"))?;
    let snap = snapshot(target).await?;
    Ok(snap.audit(name, &shared_password_with(target, &all)))
}

#[orca::object(args)]
pub struct EndpointArgs {
    #[arg(long)]
    pub name: String,
}

#[orca::tool(
    id = "01a2bb1b-16ac-7cde-9565-745ddcd68525",
    domain = "mikrotik",
    verb = "interface.list",
    role = "read",
    description = "List switch ports: name, type, link, speed, enabled, comment and PVID."
)]
async fn mikrotik_interface_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<Port>> {
    Ok(snapshot(&instance::named(&args.name)?).await?.ports())
}

#[orca::tool(
    id = "01a2bb1b-16b3-7e67-bf38-e16cb9ca2a64",
    domain = "mikrotik",
    verb = "service.list",
    role = "read",
    description = "List management services with their allowed source addresses and TLS certificate."
)]
async fn mikrotik_service_list(args: EndpointArgs, _ctx: &ToolCtx) -> Result<Vec<Service>> {
    Ok(snapshot(&instance::named(&args.name)?).await?.services())
}
