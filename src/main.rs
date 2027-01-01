plugin_toolkit::instrument::bootstrap!();

use mikrotik::{backup, instance, scanner::ConfigAudit, seams, tools, MikrotikBackend};
use plugin_toolkit::plugin::PluginServer;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    PluginServer::named(tools::PLUGIN, plugin_toolkit::plugin_version!())
        .service(MikrotikBackend::new(tools::PLUGIN))
        .tools(["mikrotik."])
        .instance_config::<instance::MikrotikInstance>()
        .security(ConfigAudit)
        .device_provider(seams::MikrotikDevices)
        .network_provider(seams::MikrotikNetworks)
        .backend(backup::backend_def(), Box::new(backup::dispatcher))
        .serve()
}
