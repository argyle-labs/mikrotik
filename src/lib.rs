//! mikrotik service backend — MikroTik RouterOS device management.
//!
//! Implements `ServiceBackend` so the generic `service.*` tools
//! (deploy/backup/restore/configure/status/connect/sync) drive mikrotik. No
//! `#[orca_tool]`s — the only orca dep is `plugin-toolkit`. Modeled on the
//! nfs StorageBackend. See orca/docs/PLUGIN-PROGRAM.md.
#![allow(clippy::disallowed_types)]

use plugin_toolkit::service::{Runtime, ServiceBackend, ServiceCapability};

/// mikrotik backend. Holds only the provider name; per-instance endpoint/creds
/// come from the instance id and `Routes` the generic `service.*` tools hand each op.
#[derive(Debug, Clone)]
pub struct MikrotikBackend {
    provider: &'static str,
}

impl MikrotikBackend {
    pub fn new(provider: &'static str) -> Self {
        Self { provider }
    }
}

impl ServiceBackend for MikrotikBackend {
    fn provider(&self) -> &str {
        self.provider
    }

    /// Runtimes mikrotik can be placed on. `service.deploy` hands the
    /// `workload_spec` to a matching deploy target — this backend never
    /// drives pct/docker itself (that mechanic lives in the deploy-target domain).
    fn runtimes(&self) -> Vec<Runtime> {
        vec![]
    }

    fn capabilities(&self) -> Vec<ServiceCapability> {
        vec![
            ServiceCapability::Backup,
            ServiceCapability::Restore,
            ServiceCapability::Configure,
            ServiceCapability::Status,
        ]
    }

    fn default_port(&self) -> u16 {
        8728
    }

    /// In-workload paths holding config/data. This is ALL mikrotik declares for
    /// backup — the generic pluggable backup (tar for containers/LXC, PBS for
    /// Proxmox guests when available) snapshots these. No backup/restore code
    /// here; those are inherited from ServiceBackend's defaults.
    fn data_paths(&self) -> Vec<String> {
        vec!["/config".to_string()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declares_provider() {
        let b = MikrotikBackend::new("mikrotik");
        assert_eq!(b.provider(), "mikrotik");
    }
}
