# vless2json.sh

[Русская версия](../vless2json.md)

`vless2json.sh` is the built-in protocol-aware converter used by `WATCHDOG`.

It is installed as:

- `/usr/bin/vless2json.sh`

Its job is intentionally small:

1. Read a file with links.
2. Take the first valid proxy link.
3. Parse the link.
4. Substitute parsed values into a JSON/JSONC template.
5. Print the resulting JSON to `stdout`.

## Usage

```sh
vless2json.sh -r /etc/tproxy-manager/watchdog.links -t /etc/tproxy-manager/watchdog-outbound.template.jsonc
```

Required arguments:

- `-r <links_file>`: file with links.
- `-t <template_file>`: JSON/JSONC template.

Help:

```sh
vless2json.sh --help
```

## Behavior

The converter:

- Ignores empty lines.
- Ignores lines starting with `#`.
- Supports `vless://...`, `hysteria2://...`, `hy2://...`, `vmess://...`, `trojan://...`, `ss://...`, and `link # comment`.
- Uses the first valid proxy link from the file.
- Reads the template as JSONC.
- Removes comments before parsing.
- Prints clean JSON.

This is deliberate. During Watchdog tests and apply operations, the runtime creates a temporary one-line `links_file`, so the converter does not merge multiple links into one multi-outbound config.

## links_file Format

Supported line:

```txt
vless://uuid@example.com:443?...#Comment
hysteria2://password@example.com:443/?sni=example.com#Comment
```

Also supported:

```txt
vless://uuid@example.com:443?... # Comment
hy2://password@example.com:443/?sni=example.com # Comment
```

The external comment after ` space # space ` is used only as a fallback when the link itself has no `#fragment`.

## Supported VLESS Fields

The converter extracts:

- `address`
- `port`
- `uuid`
- `encryption`
- `flow`
- `type` / `network`
- `security`
- `sni` / `serverName`
- `fp` / `fingerprint`
- `pbk` / `publicKey`
- `sid` / `shortId`
- `spx` / `spiderX`
- `headerType`
- `path`
- `host`
- `authority`
- `serviceName`
- `mode`
- `allowinsecure`
- `alpn`
- `#fragment` as `remarks`

## VLESS Transports

The stock template describes only REALITY over TCP. For other links the converter adds to `streamSettings` what the template lacks:

- `wsSettings`, `httpupgradeSettings`, `grpcSettings` or `xhttpSettings` by `type`, with `path`, `host`, `serviceName`, `authority`, `mode` and `extra` of the link;
- `tlsSettings` for `security=tls`: SNI, `fp`, `alpn`, `pcs` and, for Xray older than 26, `allowInsecure`;
- the HTTP header request for `headerType=http`.

A block the template already has is not changed. Nothing is added when the template itself sets another `network` or `security`. REALITY over TCP links are not affected.

`encryption=mlkem768x25519plus…` of a link replaces the template's `none`. It needs Xray 25.8.29 or newer. For an older one, and for a broken value, the converter exits with code 3 and prints the reason. Other `encryption` values are not used and `none` stays.

## Supported Hysteria 2 Fields

The converter extracts from `hysteria2://` and `hy2://` links:

- `auth`
- `address`
- `port`, default `443`
- `sni`
- `insecure`
- `pinSHA256`
- `ech`
- `alpn`
- `obfs`
- `obfs-password`
- `#fragment` as `remarks`

For Xray, HY2 links render to an outbound with `protocol: hysteria`, `settings.version = 2`, and `streamSettings.network = "hysteria"`. The recommended minimum Xray version for HY2 is `v26.3.27+`.
URI fields `pinSHA256`, `ech`, and `alpn` are mapped to Xray TLS fields `pinnedPeerCertSha256`, `echConfigList`, and `alpn`.
The `insecure` parameter is still parsed for URI compatibility, but the default HY2 template does not apply it: recent Xray builds removed `allowInsecure`, so `pinSHA256` should be used instead.

## VMess, Trojan and Shadowsocks

The outbound of these links is built as a whole, the template only places it with `__OUTBOUND__`. The package's own template is `/usr/share/tproxy-manager/watchdog-generic-outbound.template.jsonc`. `__REMARKS__`, `__ADDRESS__` and `__PORT__` are available there too.

- `vmess://` is accepted as base64 JSON and as `vmess://uuid@host:port?...`.
- `ss://` is accepted as SIP002 and in the older form with the whole link in base64.
- `allowInsecure` is written only for Xray older than 26. Xray 26 gets `pcs`, the SHA-256 of the server certificate.

When Xray cannot run a link (TUIC, AnyTLS, a Shadowsocks plugin, the H2, mKCP or QUIC transport) or the link is broken, the converter exits with code 3 and prints the reason to stderr as `skipping link: ...`.

## Template Placeholders

Supported placeholders:

- `__REMARKS__`
- `__ADDRESS__`
- `__HOST__`
- `__PORT__`
- `__UUID__`
- `__USER_ID__`
- `__ENCRYPTION__`
- `__FLOW__`
- `__NETWORK__`
- `__TYPE__`
- `__SECURITY__`
- `__SERVER_NAME__`
- `__SNI__`
- `__FINGERPRINT__`
- `__FP__`
- `__PUBLIC_KEY__`
- `__PBK__`
- `__SHORT_ID__`
- `__SID__`
- `__SPIDER_X__`
- `__HEADER_TYPE__`
- `__PATH__`
- `__WS_PATH__`
- `__HOST_HEADER__`
- `__AUTHORITY__`
- `__SERVICE_NAME__`
- `__MODE__`
- `__ALLOW_INSECURE__`
- `__ALLOW_INSECURE_BOOL__`
- `__ALPN__`
- `__ALPN_ARRAY__`

HY2 adds:

- `__AUTH__`
- `__HY2_AUTH__`
- `__PORT_RAW__`
- `__PIN_SHA256__`
- `__PINNED_PEER_CERT_SHA256__`
- `__ECH__`
- `__ECH_CONFIG_LIST__`
- `__HY2_ALPN_ARRAY__`
- `__OBFS__`
- `__OBFS_PASSWORD__`
- `__HY2_HYSTERIA_SETTINGS__`
- `__HY2_TLS_SETTINGS__`
- `__HY2_UDPMASKS__`
- `__HY2_STREAM_SETTINGS__`

## Typed Substitution

If a template value is exactly one placeholder, typed substitution is used:

- `__PORT__` becomes a number.
- `__ALLOW_INSECURE_BOOL__` becomes a boolean.
- `__ALPN_ARRAY__` and `__HY2_ALPN_ARRAY__` become arrays of strings.
- `__HY2_STREAM_SETTINGS__`, `__HY2_HYSTERIA_SETTINGS__`, `__HY2_TLS_SETTINGS__`, and `__HY2_UDPMASKS__` become JSON objects or arrays.

If a placeholder is embedded in a larger string, substitution is textual.

Example:

```json
{
  "remarks": "__REMARKS__",
  "port": "__PORT__",
  "tls": "__SECURITY__",
  "label": "Node: __REMARKS__"
}
```

Result:

```json
{
  "remarks": "My node",
  "port": 443,
  "tls": "reality",
  "label": "Node: My node"
}
```

## Default Template

The package ships seed templates:

- `/usr/share/tproxy-manager/watchdog-outbound.template.jsonc`
- `/usr/share/tproxy-manager/watchdog-hysteria-outbound.template.jsonc`

During first install it is copied to:

- `/etc/tproxy-manager/watchdog-outbound.template.jsonc`
- `/etc/tproxy-manager/watchdog-hysteria-outbound.template.jsonc`

The default template includes:

- Main `vless` outbound with `tag: proxy`.
- Main `hysteria` outbound with `tag: proxy` in the HY2 template.
- `freedom` outbound with `tag: direct`.
- `blackhole` outbound with `tag: block`.

Edit the working copy in `/etc/tproxy-manager`, not the seed file in `/usr/share`.

## VLESS form and the Xray version

Xray 26.12.22 rejects the nested `settings.vnext` form, and versions older than 25.9.11 do not know the flat one (`address`, `port`, `id` directly in `settings`). The template needs no change: the converter asks the installed Xray for its version and prints the matching form.

| Xray version | Printed form |
| --- | --- |
| older than 25.9.11 | nested |
| 25.9.11 to 26.12.21 | as in the template |
| 26.12.22 and newer | flat |

VMess, Trojan and Shadowsocks are printed nested, and flat for 26.12.22 and newer.

Without an installed Xray the template's form is kept. `XRAY_VERSION` sets the version by hand. An outbound with several servers or users in `vnext` is not converted, because it has no flat equivalent.

Xray 26.12.22 deprecates the blocking `blackhole` outbound. For that version and newer the converter prints `freedom` with a blocking `firewall` rule, older ones keep `blackhole`. The `redirect: 127.0.0.1:1` field in the new form is a safeguard: an old Xray does not know `firewall` and would otherwise send blocked traffic out directly.

## Limitations

- The converter does not remove incompatible template blocks automatically. Missing transport and TLS blocks are added, see "VLESS Transports".
- If `links_file` contains multiple links, only the first valid link is used.
- For a different generation format, override `watchdog_vless2json` with a custom script.

## Watchdog Integration

`WATCHDOG` uses `vless2json.sh` in two paths:

1. Generating the active `OUTBOUND_FILE`.
2. Generating temporary test-instance configs.

Therefore the converter, outbound template, and test templates must stay compatible.
