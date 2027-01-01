use std::collections::BTreeSet;

use plugin_toolkit::contract::device::{DeviceClass, DeviceReport};
use plugin_toolkit::contract::network::{ItemProvider, NetworkSegment};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;

use crate::instance::{self, Instance};
use crate::model::Os;
use crate::tools::{snapshot, Snapshot};

async fn snapshots() -> Result<Vec<(Instance, Snapshot)>> {
    let mut out = Vec::new();
    for instance in instance::enabled()? {
        let snap = snapshot(&instance).await?;
        out.push((instance, snap));
    }
    Ok(out)
}

fn read_only<T>(what: &str) -> Result<T> {
    bail!("mikrotik {what} are read-only")
}

pub fn device_report(instance: &Instance, snap: &Snapshot) -> DeviceReport {
    let sys = snap.system();
    let mut identities = vec![format!("mikrotik:{}", instance.name)];
    identities.extend(sys.serial.iter().map(|s| format!("serial:{s}")));
    DeviceReport {
        identities,
        name: Some(sys.identity),
        kind: Some(match sys.os {
            Os::Routeros => DeviceClass::Network,
            Os::Swos => DeviceClass::Switch,
        }),
        manufacturer: Some("MikroTik".to_owned()),
        model: Some(sys.model),
        mac: None,
        ip: None,
        area: None,
    }
}

pub fn segments(vlans: impl IntoIterator<Item = u16>) -> Vec<NetworkSegment> {
    vlans
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|id| NetworkSegment {
            name: format!("vlan{id}"),
            vlan: Some(id),
            subnet: None,
            wifi: None,
        })
        .collect()
}

pub struct MikrotikDevices;

impl ItemProvider for MikrotikDevices {
    type Item = DeviceReport;
    type Write = DeviceReport;

    fn name(&self) -> &str {
        crate::tools::PLUGIN
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<DeviceReport>>> {
        Box::pin(async {
            Ok(snapshots()
                .await?
                .iter()
                .map(|(i, s)| device_report(i, s))
                .collect())
        })
    }

    fn upsert<'a>(&'a self, _write: &'a DeviceReport) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { read_only("devices") })
    }

    fn remove<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { read_only("devices") })
    }
}

pub struct MikrotikNetworks;

impl ItemProvider for MikrotikNetworks {
    type Item = NetworkSegment;
    type Write = NetworkSegment;

    fn name(&self) -> &str {
        crate::tools::PLUGIN
    }

    fn list(&self) -> BoxFuture<'_, Result<Vec<NetworkSegment>>> {
        Box::pin(async {
            Ok(segments(snapshots().await?.iter().flat_map(|(_, s)| {
                s.vlans().vlans.into_iter().map(|v| v.id)
            })))
        })
    }

    fn upsert<'a>(&'a self, _write: &'a NetworkSegment) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { read_only("networks") })
    }

    fn remove<'a>(&'a self, _name: &'a str) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { read_only("networks") })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vlans_become_one_segment_each() {
        let got = segments([20, 1, 20]);
        assert_eq!(
            got.iter()
                .map(|s| (s.name.as_str(), s.vlan))
                .collect::<Vec<_>>(),
            vec![("vlan1", Some(1)), ("vlan20", Some(20))]
        );
    }

    #[test]
    fn swos_reports_as_a_switch_with_its_serial() {
        let instance = Instance {
            id: "i".into(),
            name: "pedro".into(),
            config: instance::MikrotikInstance {
                base_url: "http://pedro".into(),
                os: Os::Swos,
                insecure: false,
            },
            secrets: Default::default(),
            enabled: true,
        };
        let snap = Snapshot::SwOs(Box::new(crate::swos::tests::pedro()));
        let report = device_report(&instance, &snap);
        assert_eq!(report.kind, Some(DeviceClass::Switch));
        assert_eq!(report.identities[0], "mikrotik:pedro");
    }
}
