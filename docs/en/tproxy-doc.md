# TPROXY Engine: Low-Level Reference

[Русская версия](../tproxy-doc.md)

This document describes the low-level TPROXY engine used by TPROXY Manager:

- `/usr/bin/tproxy-manager.sh`
- `/etc/init.d/tproxy-manager`

The user-facing LuCI documentation for the `XRAY`, `MIHOMO`, `GEO updates`, and `WATCHDOG` tabs is in [README_EN.md](../../README_EN.md).

## Purpose

`tproxy-manager.sh` configures transparent traffic interception through `nftables` and policy routing on OpenWrt.

It:

- Manages the project `nftables` table.
- Creates and removes `ip rule` and `ip route` entries.
- Reads settings from the `tproxy-manager` UCI package.
- Uses list files from `/etc/tproxy-manager`.

Supported behavior:

- IPv4 and IPv6.
- Port modes: `bypass` and `only`.
- Source filtering modes: `off`, `only`, and `bypass`.
- Separate TCP and UDP `fwmark` values.
- Separate TCP and UDP routing table IDs.

## Main Files

UCI:

- `/etc/config/tproxy-manager`

Runtime scripts:

- `/usr/bin/tproxy-manager.sh`
- `/etc/init.d/tproxy-manager`

List files:

- `/etc/tproxy-manager/tproxy-manager.ports`
- `/etc/tproxy-manager/tproxy-manager.v4`
- `/etc/tproxy-manager/tproxy-manager.v6`
- `/etc/tproxy-manager/tproxy-manager.src4.only`
- `/etc/tproxy-manager/tproxy-manager.src6.only`
- `/etc/tproxy-manager/tproxy-manager.src4.bypass`
- `/etc/tproxy-manager/tproxy-manager.src6.bypass`

## Requirements

- OpenWrt with `nftables`
- `ip-full`
- `kmod-nft-tproxy`
- `kmod-nft-socket`
- root access

Package dependencies are declared in [pkg/tproxy-manager/CONTROL/control](../../pkg/tproxy-manager/CONTROL/control).

## Quick Start

Start through init.d:

```sh
/etc/init.d/tproxy-manager start
```

Stop:

```sh
/etc/init.d/tproxy-manager stop
```

Status:

```sh
/etc/init.d/tproxy-manager status
```

Diagnostics:

```sh
/etc/init.d/tproxy-manager diag
```

Direct backend calls:

```sh
/usr/bin/tproxy-manager.sh start
/usr/bin/tproxy-manager.sh restart only
/usr/bin/tproxy-manager.sh stop
/usr/bin/tproxy-manager.sh status
/usr/bin/tproxy-manager.sh diag
```

## Commands

Supported commands:

```txt
tproxy-manager.sh start [-q] [bypass|only]
tproxy-manager.sh restart [-q] [bypass|only]
tproxy-manager.sh reapply [-q]
tproxy-manager.sh refresh [-q]
tproxy-manager.sh stop
tproxy-manager.sh status
tproxy-manager.sh diag
```

The optional `[bypass|only]` argument overrides `port_mode` only for the current run.

`restart` removes the rules and sets them again. `reapply` applies the saved settings without a stop: the new rules replace the old ones in a single `nft` operation. The `Restart` button in LuCI calls the same command.

After a successful start the settings and lists the rules were built from are recorded in `/var/run/tproxy-manager.applied`. `refresh`, `status` and `diag` work with them, so settings that are saved but not applied do not get into the rules by accident.

`refresh` re-applies the rules when the LAN addresses have changed, for example after the ISP delegated a new IPv6 prefix. The port mode stays the one the rules were started with. It also completes a start that was postponed because an interface was missing. It never turns on interception that is off. `/etc/hotplug.d/iface/95-tproxy-manager` calls it 5 seconds after `ifup` and `ifupdate` events.

`start` warns when nothing listens on the TPROXY TCP port but still applies the rules: at boot the engine may start later.

## UCI Configuration

Base section:

```uci
config main 'main'
  option log_enabled '1'
  option nft_table 'tp_mgr'
  option ifaces 'br-lan'
  option ipv6_enabled '1'

  option tproxy_port '61219'
  option fwmark_tcp '0x1'
  option fwmark_udp '0x2'
  option rttab_tcp '100'
  option rttab_udp '101'

  option port_mode 'bypass'
  option ports_file '/etc/tproxy-manager/tproxy-manager.ports'

  option bypass_v4_file '/etc/tproxy-manager/tproxy-manager.v4'
  option bypass_v6_file '/etc/tproxy-manager/tproxy-manager.v6'

  option src_mode 'off'
  option src_only_v4_file '/etc/tproxy-manager/tproxy-manager.src4.only'
  option src_only_v6_file '/etc/tproxy-manager/tproxy-manager.src6.only'
  option src_bypass_v4_file '/etc/tproxy-manager/tproxy-manager.src4.bypass'
  option src_bypass_v6_file '/etc/tproxy-manager/tproxy-manager.src6.bypass'
```

Notes:

- `tproxy_port` is the common port when separate TCP/UDP ports are not used.
- `ifaces` is the list of LAN interfaces whose traffic is intercepted.
- `port_mode=bypass` means listed ports bypass the proxy.
- `port_mode=only` means only listed ports go through the proxy.
- `src_mode=off` disables source filtering.
- `src_mode=only` proxies only listed source addresses.
- `src_mode=bypass` excludes listed source addresses from proxying.

## GEO Datadir

The package creates `/usr/share/tproxy-manager` for GEO databases. The default `/etc/tproxy-manager/geo-sources.conf` downloads:

- `/usr/share/tproxy-manager/geoip.dat`
- `/usr/share/tproxy-manager/geosite.dat`

Point the proxy daemon to this directory. For Xray through UCI:

```sh
uci set xray.config.datadir='/usr/share/tproxy-manager/'
uci commit xray
/etc/init.d/xray restart
```

## List File Format

### ports_file

Supported examples:

```txt
80
1000-2000
tcp:443
udp:53
both:123
```

### bypass_v4_file / bypass_v6_file

IP addresses and CIDR networks are supported:

```txt
192.168.1.0/24
10.0.0.1
2001:db8::/32
```

### src_only_* / src_bypass_*

The same IP/CIDR rules apply.

Empty lines and comments are allowed in all list files.

## Diagnostics

Useful commands:

```sh
/etc/init.d/tproxy-manager status
/etc/init.d/tproxy-manager diag
logread | tail -n 200
nft list ruleset
ip rule
ip -6 rule
```

If rules are not applied, verify that `kmod-nft-tproxy`, `kmod-nft-socket`, and `ip-full` are installed and that `nft_table` is still `tp_mgr`.

## Own and Foreign Objects

The service changes and removes only what it has made itself:

| Object | Its mark |
| --- | --- |
| nft table | the comment `TPROXY rules of tproxy-manager` |
| `ip rule` and route | an entry in `/var/run/tproxy-manager.owned`, and also `protocol 221` |

```sh
nft list table inet tp_mgr | grep comment
cat /var/run/tproxy-manager.owned
ip rule | grep 'proto 221'
ip route show table all proto 221
```

Every rule and route is written to the record before it is added, so the record is right even after a crash in the middle of a start. `protocol 221` proves nothing: another program may use that number. Neither does a table name, a mark or a routing table number in the settings. Routing tables 0, 253, 254 and 255 are not accepted.

What happens to an object that is not in the record:

| Case | Behaviour |
| --- | --- |
| a start, a trial or a save, and the name, rule or route is taken | an error, the previous rules go on working |
| the routing table already has the same route (`local default dev lo`) | during a rollback, after a stop and while interception works it is used, but not changed or removed |
| a rollback, and an incompatible route has taken the routing table | it stays, the previous rules work through a free table with a number from 1000 until the next start, LuCI says so |
| a rollback, and the name of the nft table is taken | that table stays, the previous rules are restored under another name |
| the previous rules cannot be restored | the state `rollback_incomplete`, with what is in the way |
| a stop and the removal of the package | it stays |

Objects made by earlier versions have no mark. They are known from the state file and are replaced by marked ones at the first start, without a gap in interception.

What cannot be told apart:

- A rule or route of another program without a `protocol` that is equal in everything to one made by a version before 26.12.28 looks the same, and is replaced during the update. After the first start of the new version there is no such ambiguity.
- If both the record and the state files are lost or damaged, nothing but the marked nft table is removed, and `stop` warns about it. The next start uses the matching rules that are already there and does not make second ones, and a reboot removes everything.

## Trial of the Settings

`Apply with confirmation` in LuCI turns new settings on for 90 seconds, see [README_EN.md](../../README_EN.md#trial-with-an-automatic-rollback). During a trial `start`, `stop`, `restart` and `reapply` answer with code 3 and change nothing.

| State | What happens |
| --- | --- |
| `prepared` | the changes are shown, files and rules are the previous ones |
| `applying` | files and rules are being written; after 60 seconds the attempt is stopped and undone |
| `pending` | the new settings work, the 90 seconds are running |
| `rolling_back` | the previous rules are being restored first, then the files, up to three attempts |
| `rollback_incomplete` | not everything could be restored, the copies are kept |

```sh
/usr/libexec/tproxy-manager/safe-apply status         # the state and the reason of the last rollback
/usr/libexec/tproxy-manager/safe-apply confirm <id>   # keep the new settings
/usr/libexec/tproxy-manager/safe-apply rollback       # undo the trial now, or repeat a rollback
/usr/libexec/tproxy-manager/safe-apply discard        # delete the copies, leave the files as they are
```

The decision to roll back is kept in `/var/run/tproxy-manager.safe-apply/decided`, so a flash that cannot be written does not delay it. On disk an unconfirmed trial stays unconfirmed: after a restart it is undone before the rules start.

The copies are in `/etc/tproxy-manager/.safe-apply/txn`: `1.before` is the previous `/etc/config/tproxy-manager`, the other `N.before` files are lists, their paths are in `manifest`. If the commands are not available, put the files back by hand and start interception:

```sh
cp /etc/tproxy-manager/.safe-apply/txn/1.before /etc/config/tproxy-manager
rm -rf /etc/tproxy-manager/.safe-apply/txn
/etc/init.d/tproxy-manager restart
```
