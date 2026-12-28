use std::path::Path;

use plugin_toolkit::abi::BackendDef;
use plugin_toolkit::backend_def::backup_kind_backend_def;
use plugin_toolkit::backup::{dispatch_kind_op, BackupKindPlugin};
use plugin_toolkit::contract::backup::BackupOutcome;
use plugin_toolkit::json::JsonRpcValue;
use plugin_toolkit::prelude::*;
use plugin_toolkit::reactor::block_on;

use crate::swos::{wire, BACKUP_PATH};
use crate::tools::{connect, endpoint_db, Access, Device};

pub const KIND: &str = "mikrotik";
const PREFIX: &str = "mikrotik.__backup_kind";
pub const ROUTEROS_EXPORT: &str = "export.rsc";
pub const SWOS_BACKUP: &str = "backup.swb";

pub fn backend_def() -> BackendDef {
    backup_kind_backend_def(KIND, PREFIX)
}

pub fn dispatcher(tool: &str, args: JsonRpcValue) -> Option<Result<JsonRpcValue, JsonRpcValue>> {
    let op = tool
        .strip_prefix(PREFIX)
        .and_then(|s| s.strip_prefix('.'))?;
    Some(dispatch_kind_op(&MikrotikBackup, op, args))
}

pub fn artifact(device: &Device) -> &'static str {
    match device {
        Device::RouterOs(_) => ROUTEROS_EXPORT,
        Device::SwOs(_) => SWOS_BACKUP,
    }
}

fn validate(file: &str, payload: &[u8]) -> Result<()> {
    if payload.iter().all(u8::is_ascii_whitespace) {
        bail!("{file} is empty");
    }
    let text = std::str::from_utf8(payload).with_context(|| format!("{file} is not UTF-8"))?;
    if file == SWOS_BACKUP {
        wire::parse(text)
            .map(drop)
            .with_context(|| format!("{file} is not a SwOS backup"))
    } else if text.trim_start().starts_with('#') {
        Ok(())
    } else {
        bail!("{file} does not start with a RouterOS export header")
    }
}

async fn capture(device: &Device) -> Result<Vec<u8>> {
    let payload = match device {
        Device::RouterOs(d) => d.export().await?.into_bytes(),
        Device::SwOs(d) => d.get_bytes(BACKUP_PATH).await?,
    };
    validate(artifact(device), &payload)?;
    Ok(payload)
}

async fn apply(device: &Device, payload: &[u8]) -> Result<()> {
    validate(artifact(device), payload)?;
    match device {
        Device::RouterOs(d) => d.restore(&String::from_utf8_lossy(payload)).await,
        Device::SwOs(d) => d.restore(payload).await,
    }
}

pub fn outcome(file: &str, payload: &[u8]) -> BackupOutcome {
    BackupOutcome {
        checksum: Some(format!("sha256:{}", sha256_hex(payload))),
        note: Some(format!("{file} ({} bytes)", payload.len())),
        unchanged: false,
    }
}

fn verify(file: &str, payload: &[u8], recorded: Option<&str>) -> Result<()> {
    let actual = format!("sha256:{}", sha256_hex(payload));
    let Some(expected) = recorded.map(str::trim) else {
        bail!("{file}: no recorded checksum; refusing to restore an unverified payload");
    };
    if expected != actual {
        bail!("{file}: checksum {actual} does not match recorded {expected}");
    }
    Ok(())
}

fn checksum_file(file: &str) -> String {
    format!("{file}.sha256")
}

pub struct MikrotikBackup;

impl BackupKindPlugin for MikrotikBackup {
    fn kind(&self) -> &str {
        KIND
    }

    fn title(&self) -> String {
        "MikroTik device configuration".into()
    }

    fn instances(&self) -> Result<Vec<String>, String> {
        endpoint_db::list()
            .map(|rows| {
                rows.into_iter()
                    .filter(|r| r.enabled)
                    .map(|r| r.name)
                    .collect()
            })
            .map_err(|e| format!("{e:#}"))
    }

    fn backup(&self, payload_dir: &Path, instance: &str) -> Result<BackupOutcome, String> {
        block_on(async {
            let device = connect(instance, Access::Admin).await?;
            let payload = capture(&device).await?;
            let file = artifact(&device);
            let out = outcome(file, &payload);
            std::fs::write(payload_dir.join(file), &payload)
                .with_context(|| format!("write {file}"))?;
            if let Some(sum) = &out.checksum {
                std::fs::write(payload_dir.join(checksum_file(file)), sum)
                    .with_context(|| format!("write {file} checksum"))?;
            }
            Ok::<_, plugin_toolkit::anyhow::Error>(out)
        })
        .map_err(|e| format!("{e:#}"))
    }

    fn restore(&self, payload_dir: &Path, instance: &str) -> Result<(), String> {
        block_on(async {
            let device = connect(instance, Access::Admin).await?;
            let file = artifact(&device);
            let payload =
                std::fs::read(payload_dir.join(file)).with_context(|| format!("read {file}"))?;
            let recorded = match std::fs::read_to_string(payload_dir.join(checksum_file(file))) {
                Ok(sum) => Some(sum),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(anyhow!("read {file} checksum: {e}")),
            };
            verify(file, &payload, recorded.as_deref())?;
            apply(&device, &payload).await
        })
        .map_err(|e| format!("{e:#}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_checksums_the_payload() {
        let out = outcome(SWOS_BACKUP, b"abc");
        assert_eq!(
            out.checksum.as_deref(),
            Some("sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert!(!out.unchanged);
    }

    #[test]
    fn restore_refuses_a_payload_that_fails_its_checksum() {
        let good = outcome(ROUTEROS_EXPORT, b"/system identity set name=speedy").checksum;
        assert!(verify(
            ROUTEROS_EXPORT,
            b"/system identity set name=speedy",
            good.as_deref()
        )
        .is_ok());
        assert!(verify(ROUTEROS_EXPORT, b"tampered", good.as_deref()).is_err());
        assert!(verify(ROUTEROS_EXPORT, b"no record", None).is_err());
    }

    #[test]
    fn payloads_must_look_like_their_artifact() {
        assert!(validate(
            ROUTEROS_EXPORT,
            b"# 2026-12-27 by RouterOS 7.20.6\n/system identity"
        )
        .is_ok());
        assert!(validate(ROUTEROS_EXPORT, b"<html>login</html>").is_err());
        assert!(validate(ROUTEROS_EXPORT, b"  \n").is_err());
        assert!(validate(SWOS_BACKUP, b"{sys.b:{F:'706564726f'}}").is_ok());
        assert!(validate(SWOS_BACKUP, b"<html>login</html>").is_err());
    }

    #[test]
    fn dispatcher_claims_only_its_prefix() {
        assert!(dispatcher("other.__backup_kind.title", JsonRpcValue::Null).is_none());
        assert!(dispatcher("mikrotik.__backup_kind.title", JsonRpcValue::Null).is_some());
        assert_eq!(backend_def().domain, "backup_kind");
    }
}
