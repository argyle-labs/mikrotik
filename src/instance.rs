use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{instances, InstanceConfig, PluginInstance};
use plugin_toolkit::prelude::*;
use plugin_toolkit::secrets::{get_required, Secret};
use plugin_toolkit::tool_manifest::minimal_ctx;

use crate::model::Os;

#[orca::object]
pub struct MikrotikInstance {
    pub base_url: String,
    pub os: Os,
    #[orca(default)]
    pub insecure: bool,
}

impl InstanceConfig for MikrotikInstance {
    const PLUGIN: &'static str = "mikrotik";
}

pub type Instance = PluginInstance<MikrotikInstance>;

pub fn enabled() -> Result<Vec<Instance>> {
    let mut ctx = minimal_ctx(OrcaEnv::default());
    ctx.set_plugin_principal(MikrotikInstance::PLUGIN);
    Ok(instances::<MikrotikInstance>(&ctx)?
        .into_iter()
        .filter(|i| i.enabled)
        .collect())
}

pub fn named(name: &str) -> Result<Instance> {
    enabled()?
        .into_iter()
        .find(|i| i.name == name)
        .ok_or_else(|| anyhow!("no enabled mikrotik instance `{name}`"))
}

pub fn secret(instance: &Instance, field: &str) -> Result<Secret<String>> {
    let decl = instance
        .secrets
        .get(field)
        .ok_or_else(|| anyhow!("instance `{}` has no `{field}` secret", instance.name))?;
    get_required(&decl.path.to_string())
}
