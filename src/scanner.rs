use plugin_toolkit::contract::security::{
    ScanReport, ScanRequest, ScannedFinding, SecurityScanner,
};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;

use crate::model::AuditFinding;
use crate::tools::{audit_endpoint, endpoint_db};

#[orca_struct(deserialize_only, no_schema)]
pub struct Claim {
    pub id: String,
    #[orca(default)]
    pub native_id: String,
    #[orca(default)]
    pub provider_instance: String,
    #[orca(default)]
    pub children: Vec<Claim>,
}

#[orca_struct(deserialize_only, no_schema)]
#[serde(tag = "nodeType", rename_all = "snake_case")]
enum Source {
    Claim(Claim),
    #[serde(other)]
    Other,
}

#[orca_struct(deserialize_only, no_schema)]
struct Node {
    source: Source,
    #[orca(default)]
    children: Vec<Node>,
}

#[orca_struct(deserialize_only, no_schema)]
struct Cluster {
    #[orca(default)]
    roots: Vec<Node>,
}

#[orca_struct(deserialize_only, no_schema)]
struct Topology {
    #[orca(default)]
    clusters: Vec<Cluster>,
}

fn find_claim<'a>(claim: &'a Claim, id: &str) -> Option<&'a Claim> {
    if claim.id == id {
        return Some(claim);
    }
    claim.children.iter().find_map(|c| find_claim(c, id))
}

fn find_node<'a>(node: &'a Node, id: &str) -> Option<&'a Claim> {
    let own = match &node.source {
        Source::Claim(c) => find_claim(c, id),
        Source::Other => None,
    };
    own.or_else(|| node.children.iter().find_map(|n| find_node(n, id)))
}

pub fn endpoint_for(claim: &Claim, endpoints: &[String]) -> Option<String> {
    endpoints
        .iter()
        .find(|e| **e == claim.native_id || **e == claim.provider_instance)
        .cloned()
}

fn resolve_endpoint(unit_id: &str) -> Result<String> {
    let topology: Topology = plugin_toolkit::tool_call::call("system.topology", json!({}))?;
    let claim = topology
        .clusters
        .iter()
        .flat_map(|c| &c.roots)
        .find_map(|n| find_node(n, unit_id))
        .ok_or_else(|| anyhow!("no unit {unit_id} in system topology"))?;
    let names: Vec<String> = endpoint_db::list()?
        .into_iter()
        .filter(|r| r.enabled)
        .map(|r| r.name)
        .collect();
    endpoint_for(claim, &names)
        .ok_or_else(|| anyhow!("unit {unit_id} is not a registered mikrotik endpoint"))
}

pub fn scanned(f: &AuditFinding) -> ScannedFinding {
    ScannedFinding {
        id: f.id.as_str().to_owned(),
        severity: f.severity,
        title: Some(format!("{}: {}", f.evidence, f.recommendation)),
        package: Some(f.device.clone()),
        file: None,
        installed_version: None,
        fixed_version: None,
    }
}

pub struct ConfigAudit;

impl SecurityScanner for ConfigAudit {
    fn name(&self) -> &str {
        "config-audit"
    }

    fn scan(&self, request: ScanRequest) -> BoxFuture<'_, Result<ScanReport>> {
        Box::pin(async move {
            let name = resolve_endpoint(request.unit_id.as_str())?;
            let findings = audit_endpoint(&name).await?;
            Ok(ScanReport {
                findings: findings.iter().map(scanned).collect(),
                complete: true,
                coverage: None,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plugin_toolkit::contract::security::Severity;

    #[test]
    fn finds_nested_claims_and_maps_them_to_endpoints() {
        let topology: Topology = plugin_toolkit::serde_json::from_str(
            r#"{"clusters":[{"roots":[{"source":{"nodeType":"member"},"children":[{"source":{"nodeType":"claim","id":"u1","nativeId":"speedy","children":[{"id":"u2","nativeId":"x","providerInstance":"pedro"}]}}]}]}]}"#,
        )
        .unwrap();
        let root = &topology.clusters[0].roots[0];
        let names = vec!["speedy".to_owned(), "pedro".to_owned()];
        assert_eq!(
            endpoint_for(find_node(root, "u1").unwrap(), &names).as_deref(),
            Some("speedy")
        );
        assert_eq!(
            endpoint_for(find_node(root, "u2").unwrap(), &names).as_deref(),
            Some("pedro")
        );
        assert!(find_node(root, "u3").is_none());
    }

    #[test]
    fn scanned_findings_carry_id_severity_and_device() {
        let f = AuditFinding {
            id: crate::model::FindingId::SnmpPublic,
            severity: Severity::High,
            device: "pedro".into(),
            evidence: "e".into(),
            recommendation: "r".into(),
            remediation: vec![],
        };
        let s = scanned(&f);
        assert_eq!(
            (s.id.as_str(), s.severity, s.package.as_deref()),
            ("snmp_public", Severity::High, Some("pedro"))
        );
    }
}
