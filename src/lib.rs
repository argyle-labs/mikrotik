pub mod audit;
pub mod backup;
pub mod instance;
pub mod model;
pub mod routeros;
pub mod scanner;
pub mod seams;
pub mod swos;
pub mod tools;

use plugin_toolkit::service::{Runtime, ServiceBackend, ServiceCapability};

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
        443
    }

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
