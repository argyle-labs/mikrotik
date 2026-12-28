plugin_toolkit::instrument::bootstrap!();

use mikrotik::{backup, scanner::ConfigAudit, tools, MikrotikBackend};
use plugin_toolkit::plugin::Plugin;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    Plugin::named(tools::PLUGIN)
        .service(MikrotikBackend::new(tools::PLUGIN))
        .tools(["mikrotik."])
        .security(ConfigAudit)
        .backend(backup::backend_def(), Box::new(backup::dispatcher))
        .serve()
}
