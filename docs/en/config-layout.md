# Config directory: roles and load order

[Русская версия](../config-layout.md)

All three proxy engines are configured the same way: the configuration lives as a
**directory of fragments by role**, and the package rewrites exactly one of them —
the one the applied link goes into. Everything else belongs to you and is never
touched while Watchdog runs.

Ready-made examples are in [config-examples](../config-examples) and pass each
engine's own validation (`xray -test`, `mihomo -t`, `sing-box check`). Copy them
as they are and replace the values with your own.

On a fresh install the package seeds a minimal working Mihomo and sing-box role
set. On upgrade, every existing monolithic profile stays active — including one
created by an older project release. There is no reliable way to distinguish it
from a file the operator has since changed, and replacing it with static roles
could lose a custom TPROXY port or the active outbound.

Such an install moves to the role directory when the first link is applied. The
package creates the directory from the minimal set with the TPROXY port from
`tproxy_port`, validates it with the engine and restarts the service. If the
validation or the restart fails, the directory is removed and the engine keeps
running on the former file. The former profile is preserved: for sing-box it
stays in place, for Mihomo it is copied to `tproxy-manager.yaml.pre-managed`
before it is replaced, even when the package itself created it. Older copies are not
overwritten: the next one is named `.pre-managed.1`. If the copy cannot be saved, the
profile is left alone. Move your own outbounds and rules from it to roles `03` and `05`.

Inbound connections move to role `02` by themselves, so that Watchdog and the clients
keep their ports:

- Mihomo: `port`, `socks-port`, `mixed-port`, `allow-lan`, `bind-address`,
  `authentication`, `skip-auth-prefixes`, `lan-allowed-ips`, `lan-disallowed-ips` and
  extra `listeners`. Listeners with a `proxy` or `rule` field do not move: they refer
  to groups and rules of the former profile. Their names go to the Watchdog log, and so do
  the `tun`, `tunnels` and `external-controller` sections, which also stay in the copy;
- sing-box: every inbound except `tproxy`. Fields removed in newer versions are replaced:
  `sniff_timeout`, `domain_strategy` and `udp_disable_domain_unmapping` become `route`
  rules, `inet4_*` and `inet6_*` of `tun` are merged, `gso` is dropped. There is no
  replacement for `sniff_override_destination`, the log says so;
- if the former profile had no proxy port, the one from `watchdog_proxy_url` is used.

The Mihomo file is read without a full YAML parser. Quoted keys and lists in any spelling
move over. When the structure is unclear (`? key`, `<<`, an anchor or a tag before a key,
the whole file in braces, `listeners` on one line), the move is cancelled: the profile
stays as it is, the link is not applied, and the reason with the line number goes to the
Watchdog log. A password cannot get lost silently this way. Write those lines in the plain
form and apply the link again.

The TPROXY inbound is always the package's own, on the `tproxy_port` port.

One difference for sing-box: with a VLESS link UDP used to go out directly, while in the role
directory it goes through the proxy, as on a fresh install.

Xray has always used a directory. On older installs the managed file may be
called `/etc/xray/03_outbounds.json`: the path comes from the settings, and the
package does not rename it.

## Roles

The number sets the load order, and it matters: fragments are combined in
ascending filename order, and arrays (`outbounds`, `rules`) are **appended to**
rather than replaced.

| № | Role | Purpose |
|---|---|---|
| `00` | general | Engine-wide options. Omitted where an engine has none |
| `01` | log | Logging |
| `02` | inbounds | Inbound connections: socks and TPROXY |
| `03` | outbounds-user | **Your** proxies. The package never writes this file |
| `04` | outbounds-managed | The applied link. **The package rewrites it** |
| `05` | routing | Routing rules |
| `06` | policy | Policy and stats. Xray only, optional |

## Where things live

| | Xray | Mihomo | sing-box |
|---|---|---|---|
| directory | `/etc/xray` | `/etc/mihomo/tproxy-manager.d` | `/etc/sing-box/tproxy-manager.d` |
| extension | `.json` (comments allowed) | `.yaml` | `.json` (comments allowed) |
| reads a directory | yes, `-confdir` | **no**, the package combines fragments | yes, `-C` |
| the package rewrites | `04_outbounds.json` | `tproxy-manager-proxies.yaml` | `04-outbounds-managed.json` |

The paths are configurable: `<engine>_profile_config_dir`,
`<engine>_profile_managed_file`, `<engine>_profile_user_file` in
`/etc/config/tproxy-manager`. The defaults are described in one place,
`/usr/share/tproxy-manager/engines.conf`.

### What is different about Mihomo

Mihomo cannot read a config directory, so the fragments are combined into one file
(`mihomo_profile_assembled_file`, `/etc/mihomo/tproxy-manager.yaml` by default) by
`/usr/libexec/tproxy-manager/assemble-config` — when the service starts and after
a link is applied. Editing the combined file is pointless: it is rewritten from
the fragments.

Two requirements follow from that:

- **Top-level keys must not repeat across fragments.** In a YAML concatenation the
  last one would win, and a role declared twice would silently lose half its
  content. The assembler refuses to combine such a directory.
- The managed connection arrives through a **provider** rather than under the
  `proxies:` key, which would otherwise collide with your own fragment. That is
  why role `04` for Mihomo does not contain the connection but points at the file
  the package writes.
- The engine must run with `-d /etc/mihomo`: the provider's relative path resolves
  against that directory, and `GeoIP.dat` and `GeoSite.dat` live there too.

## Where to put your own proxies

Role `03`. The package does not touch it, so your proxy survives applying a link,
switching engines and upgrading the package.

Refer to it from the rules in role `05` by the tag you gave it. In the examples
that is `proxy-ru` — a separate server for the domains that have to leave through
a Russian address.

This used to require editing the connection template. It no longer does: a
template only describes the shape of the managed outbound, and your own proxies
live separately.

## The final rule

The last rule in role `05` has to send traffic to the managed connection. The
target has the same name in all three engines — `proxy`:

| engine | rule |
|---|---|
| Xray | `{ "type": "field", "inboundTag": ["redirect", "tproxy"], "outboundTag": "proxy" }` |
| Mihomo | `- MATCH,proxy` |
| sing-box | `"final": "proxy"` |

Without it, unmatched traffic follows the engine's own default. For Xray that is
the first outbound of the combined array, and the outbounds of each next file are
put **before** those already loaded. The file that sorts last supplies the
default: `04`, unless another outbound file sorts after it. If the managed file is
called `03_outbounds.json` and yours is `03_outbounds_user.json`, yours is last.

## The values used in the examples

The examples validate as they are, so they carry values that are valid in shape
rather than textual placeholders:

| value | in the examples | where it comes from in real life |
|---|---|---|
| socks port | `10808` | `watchdog_proxy_url` |
| TPROXY port | `61219` | `tproxy_port` |
| server address | `192.0.2.10`, `192.0.2.20` | the applied link |
| UUID | `00000000-0000-0000-0000-000000000000` | the link |
| REALITY public key | a throwaway example | the link |
| short id | `0123456789abcdef` | the link |

The addresses come from the range reserved for documentation (RFC 5737). The
values in role `04` are shown only to illustrate the result: that file is
rewritten every time a link is applied.

## Changing the server without a restart

To change the server inside a running engine the package enables its API, see the
[README](../../README_EN.md#changing-the-server-without-restarting-the-engine):

- Xray: an `api` section in `04_outbounds.json`, only for Xray 26.5.3 and newer. An
  older Xray does not start with it. A rollback from the `Xray` tab removes the
  section; after installing an old version with `opkg` or `apk`, run
  `tproxy-manager-xray-version.lua convert`;
- Mihomo: `external-controller-unix` in the assembled file;
- sing-box: `experimental.clash_api` in `04-outbounds-managed.json`. The `proxy` tag
  there is a selector, and every link is an outbound of its own tagged `tpm-<hash>`.

## Checking a change before it goes live

Every engine can validate its own configuration, and the package uses the same
tool — check an edit before the service restarts:

```sh
xray -test -confdir /etc/xray
sing-box check -C /etc/sing-box/tproxy-manager.d
/usr/libexec/tproxy-manager/assemble-config mihomo --check
```

For every engine `--check` invokes that engine's real validator. Applying a link
first validates a complete shadow configuration and only then replaces the
managed fragment; an assembly or restart failure restores the previous file.
