<p align="center">
  <img src="assets/icon-256.png" width="120" alt="mikrotik" />
</p>

# mikrotik

MikroTik switches and routers for [orca](https://github.com/argyle-labs/orca):
RouterOS 7 over its REST API and SwOS / SwOS Lite over its web endpoints.

The plugin reads ports, VLANs, system details and management services, audits
the device's security configuration, and backs up and restores its
configuration through orca's generic backup seam. It never changes a device
outside an explicit restore.

## Verbs

- `mikrotik.interface.list` — ports with link, speed, comment and PVID
- `mikrotik.vlan.list` — VLAN filtering, the VLAN table and per-port ingress handling
- `mikrotik.system.detail` — model, OS version, firmware, serial, uptime, identity
- `mikrotik.service.list` — management services and their address restrictions
- `mikrotik.security.audit` — typed findings with evidence and remediation

Findings also flow into `security.scan` / `security.findings.*` through the
`mikrotik/config-audit` scanner. Backups run through `backup.run` with kind
`mikrotik`.

Every verb, field and finding id is listed in [CAPABILITIES.md](CAPABILITIES.md).
Device preparation is in [docs/mikrotik-setup.md](docs/mikrotik-setup.md).

## Layout

- `src/routeros.rs` — RouterOS REST client and typed responses
- `src/swos/` — SwOS client, digest auth and the `.b` body parser
- `src/audit.rs` — the security checks
- `src/scanner.rs` — the `security` seam scanner
- `src/backup.rs` — the `backup_kind` seam
- `src/tools.rs` — endpoint registry and verbs
