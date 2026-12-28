# MikroTik device setup

## RouterOS 7

The plugin uses the REST API, which is served by `www-ssl`.

```routeros
/certificate add name=local-ca common-name=local-ca key-usage=key-cert-sign,crl-sign
/certificate sign local-ca
/certificate add name=https common-name=<device-ip> subject-alt-name=IP:<device-ip>
/certificate sign https ca=local-ca
/ip service set www-ssl certificate=https disabled=no address=<management subnets>
/ip service set www,telnet,ftp,api disabled=yes

/user group add name=orca-read policy=read,api,rest-api
/user add name=orca group=orca-read password=<from the orca vault>
```

Register it with `mikrotik.endpoint.create`: `os=routeros`, a route
`lan=https://<device-ip>:443`, `insecure=true` for the self-signed certificate,
the `orca` user as `username`/`password` and an admin account as
`admin_username`/`admin_password`, all as `op://orca/...` refs.

Backups need the admin credentials: `/export show-sensitive` requires the
`sensitive` policy.

## SwOS / SwOS Lite

SwOS has a single `admin` account; register it with `mikrotik.endpoint.create`
as both credential pairs, `os=swos` and a route `lan=http://<device-ip>:80`.

In System, set Allow From to the management subnet before exposing the switch.
