# mikrotik — capabilities

One plugin, two backends: **RouterOS 7** over the REST API (`/rest`, HTTP basic
auth, HTTPS) and **SwOS / SwOS Lite** over the web UI's `.b` endpoints (HTTP
digest auth). The endpoint's `os` field picks the backend; every verb below
works on both.

## Endpoint

`mikrotik.endpoint.create` registers a device:

| field | meaning |
|---|---|
| `name` | endpoint name, used by every verb |
| `os` | `routeros` or `swos` |
| `routes` | where to reach it, with scheme and port: `lan=https://10.10.10.3:443` (RouterOS), `lan=http://10.10.10.4:80` (SwOS) |
| `username` / `password` | read credentials (secret refs, e.g. `op://orca/<item>/username`); used by every read and the audit |
| `admin_username` / `admin_password` | admin credentials (secret refs); used only by backup and restore |
| `insecure` | accept a self-signed certificate (a device-local CA) |
| `enabled` | include in audits, backups and the shared-password comparison |

## Read verbs

All take `--name <endpoint>` and are role `read`.

| verb | returns |
|---|---|
| `mikrotik.interface.list` | `Port[]`: `name`, `kind` (`ether`/`sfp`/`bridge`/…), `link`, `speed` (SwOS only; RouterOS reports speed only through a monitor command), `enabled`, `comment`, `pvid` |
| `mikrotik.vlan.list` | `VlanReport`: `filtering`, `vlans[]` (`id`, `tagged`, `untagged`, `members`), `ports[]` (`port`, `mode`, `receive`, `defaultVlanId`) |
| `mikrotik.system.detail` | `SystemDetail`: `os`, `identity`, `model`, `osVersion`, `firmware`, `upgradeFirmware`, `serial`, `uptime` |
| `mikrotik.service.list` | `Service[]`: `name`, `enabled`, `port`, `allowedAddresses`, `certificate`. RouterOS: `/ip/service` (dynamic entries skipped). SwOS: `http`, `snmp`, `mikrotik-discovery` with the System "Allow From" restriction |
| `mikrotik.security.audit` | `AuditFinding[]`: `id`, `severity`, `device`, `evidence`, `recommendation`, `remediation[]` |

## Security findings

`mikrotik.security.audit` runs the checks below read-only. The same checks feed
orca's `security.scan` / `security.findings.*` through the registered scanner
`mikrotik/config-audit`; a unit is matched to the endpoint whose name equals
the unit claim's native id or provider instance.

| id | os | severity | condition |
|---|---|---|---|
| `vlan_filtering_off` | RouterOS | medium | a bridge has `vlan-filtering=no` |
| `default_pvid_no_vlan_table` | RouterOS | medium | every bridge port is on PVID 1 and the bridge VLAN table is empty |
| `insecure_service` | RouterOS | high | `telnet`, `ftp`, `www` or `api` is enabled |
| `service_unrestricted` | RouterOS | medium | an enabled service has no `address` restriction, or allows `0.0.0.0/0` or `::/0` |
| `https_no_certificate` | RouterOS | medium | `www-ssl` is disabled or has no certificate |
| `default_admin_present` | RouterOS | high | the `admin` user is enabled |
| `no_read_only_orca_user` | RouterOS | low | no enabled `orca` user in a group without the `write` policy |
| `firmware_mismatch` | RouterOS | medium | RouterBOOT `current-firmware` differs from `upgrade-firmware` |
| `os_outdated` | both | medium, or unknown | RouterOS: `/system/package/update` reports a `latest-version` newer than `installed-version`; unknown when the device has no `latest-version` (no update check has run). SwOS: the installed version is older than `https://upgrade.mikrotik.com/swoslite/<model>/LATEST`; unknown when that cannot be fetched |
| `mac_server_all_interfaces` | RouterOS | medium | MAC telnet allowed on any interface list but `none` |
| `mac_winbox_all_interfaces` | RouterOS | medium | MAC Winbox allowed on `all`/`static`/`dynamic`/`discover` |
| `discovery_all_interfaces` | both | low | RouterOS neighbor discovery on `all`/`static`/`dynamic`/`discover`; SwOS MikroTik Discovery Protocol on every port |
| `bandwidth_server_enabled` | RouterOS | medium | bandwidth-test server enabled |
| `proxy_enabled` | RouterOS | medium | `/ip/proxy` enabled |
| `socks_enabled` | RouterOS | medium | `/ip/socks` enabled |
| `upnp_enabled` | RouterOS | medium | `/ip/upnp` enabled |
| `dns_remote_requests` | RouterOS | medium | DNS `allow-remote-requests=yes` |
| `cloud_enabled` | RouterOS | low | IP cloud DDNS `yes` or back-to-home enabled |
| `snmp_public` | both | high | SNMP enabled with community `public` |
| `stp_disabled` | both | medium | RouterOS bridge `protocol-mode=none`; SwOS RSTP off on any port |
| `ntp_off` | RouterOS | low | NTP client disabled |
| `logging_not_remote` | RouterOS | low | no enabled logging rule targets a remote action with a real address |
| `management_unrestricted` | SwOS | high | System "Allow From" is unset |
| `vlan_mode_not_strict` | SwOS | medium | a port's VLAN mode is `disabled` or `optional` |
| `default_ip_or_identity` | SwOS | low | address or static address is `192.168.88.1`, or identity is `MikroTik` |
| `shared_password` | both | high | the read or admin password's SHA-256 equals one of another enabled endpoint's |

Every finding carries remediation steps; see the audit output.

## Backup and restore

The plugin registers backup kind `mikrotik` on orca's generic `backup` seam;
`backup.run` / `backup.restore` / `backup.check` drive it and the configured
backup target stores the payload. Instances are the enabled endpoints. Each
backup writes the artifact plus `<artifact>.sha256`, and returns the same
`sha256:` checksum in the backup record. Restore refuses a payload with no
recorded checksum, one whose checksum does not match, and one that is not a
RouterOS export (`#` header) or a parseable SwOS backup. Backup applies the
same shape check, so a login page is never stored as a backup.

| os | backup | restore |
|---|---|---|
| RouterOS | `export.rsc`: `/export show-sensitive` captured through `POST /rest/execute` (`as-string`) | upload the script with `PUT /rest/file` as `orca-restore.rsc`; validate it with `POST /rest/import` `dry-run` (the file is removed if that fails); then `POST /rest/system/reset-configuration` `no-defaults=yes keep-users=yes skip-backup=no run-after-reset=orca-restore.rsc`. The device reboots, saves an automatic pre-reset backup, applies the export onto a blank config so nothing is merged half-way, keeps its users so orca's account survives, and the script removes its own file last |
| SwOS | `backup.swb`: `GET /backup.swb` | multipart `POST /backup.swb` (the web UI's Restore Backup) |

The RouterOS export and the SwOS backup both contain credentials in clear
(SwOS stores the admin password hex-encoded); keep the backup target private.
