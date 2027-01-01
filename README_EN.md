> [!IMPORTANT]
> **Disclaimer.** TPROXY Manager is not a tool for bypassing restrictions, hiding user activity, or violating access rules for information resources. The author does not support using this software to violate the laws of any country. The project is intended for local router administration: controlled traffic routing, transparent traffic handling, network load optimization, and maintenance of user-owned proxy services in lawful scenarios.

# TPROXY Manager for OpenWrt

[Русская версия](README.md)

![Dashboard](docs/screenshots/placeholder-dashboard.png)

TPROXY Manager is a LuCI panel and a set of OpenWrt system scripts. It manages transparent traffic interception through `nftables`, routing lists, Xray/Mihomo/sing-box configuration files, GEO databases, proxy subscriptions, and automatic outbound rotation through Watchdog.

The package is designed for routers where the proxy daemon is installed separately. Three managed engines are supported: Xray, Mihomo, and sing-box. The user selects the active engine on the `TPROXY` tab, and the project applies the matching Watchdog profile while stopping inactive daemons to avoid port conflicts.

Main features:

- TPROXY rules and policy routing management from LuCI.
- Port, address, and source traffic list editors.
- Active proxy engine selection: Xray, Mihomo, or sing-box.
- Service controls for the active engine.
- JSON/JSONC and YAML editors with server-side validation before saving.
- Configurable `geoip.dat` and `geosite.dat` download sources.
- Cron-based GEO database updates.
- Built-in converters for generating Xray, Mihomo, and sing-box configs from VLESS, Hysteria 2, VMess, Trojan, Shadowsocks, TUIC, and AnyTLS links.
- One-click Mihomo/sing-box engine install straight from the `TPROXY` tab, no manual binary download needed.
- One-click backup export and restore, with a per-module diff preview before anything is applied.
- Watchdog for subscriptions, batch link checks, dead-link exclusion, and automatic rotation.
- Router-side subscription sharing for v2RayTun, Happ, Shadowrocket, v2Box, and V2rayNG clients.
- Happ subscriptions with regular `https://` URLs, encrypted `happ://crypt*` URLs, and Xray-like JSON responses.
- Batch proxy checks through one test instance with separate outbound tags and SOCKS ports.
- routing of single resources: directly, through zapret2, through the proxy, or through zapret2 with the proxy in reserve, with a forecast, a trial and traffic counted by ways;
- DPI bypass for single Xray links: a search for a strategy of `nfqws2` from zapret2, a list of strategies that worked, and a strategy bound to a link, for its checks and the working traffic.
- Active-link selection modes: ordered, random, fastest, and the most stable. The last one keeps a history of checks and, when allowed, leaves a server that got worse and returns to the preferred one.
- Transactional saves: an operation that touches several files copies them to persistent storage first, and on failure either puts the previous state back or says plainly that it could not.
- Recovery from the UI for a change that was interrupted mid-write.
- Fast package builds without the OpenWrt SDK: `.ipk` for OpenWrt 24.10 and `.apk` for OpenWrt 25.12.

Low-level TPROXY engine reference: [docs/en/tproxy-doc.md](docs/en/tproxy-doc.md).  
Built-in link converter reference: [docs/en/vless2json.md](docs/en/vless2json.md).

Engine config directory, roles and ready-made examples: [docs/en/config-layout.md](docs/en/config-layout.md).

## Installation

Package feeds are published on GitHub Pages:

- OpenWrt 24.10: [https://rico-x.github.io/tproxy-manager/24.10/](https://rico-x.github.io/tproxy-manager/24.10/)
- OpenWrt 25.12: [https://rico-x.github.io/tproxy-manager/25.12/](https://rico-x.github.io/tproxy-manager/25.12/)

After installation, open LuCI: `Network -> TPROXY Manager`.

Check your OpenWrt version first:

```sh
cat /etc/openwrt_release
```

Use the package format that matches your OpenWrt branch:

| OpenWrt version | Package manager | Package format | Feed |
| --- | --- | --- | --- |
| `24.10.x` and older | `opkg` | `.ipk` | `/24.10/` |
| `25.12.x` and newer | `apk` | `.apk` | `/25.12/` |

Do not mix the commands. OpenWrt 25.12 uses `apk`, so `opkg` instructions do not apply. OpenWrt 24.10 uses `opkg`, so `apk add` is usually unavailable there.

### OpenWrt 24.10.x

For local installation, download the `.ipk` from the [latest release](https://github.com/rico-x/tproxy-manager/releases/latest) and install it:

```sh
opkg install /tmp/tproxy-manager.ipk
```

For feed installation:

```sh
wget -O /tmp/usign.pub https://rico-x.github.io/tproxy-manager/24.10/keys/usign.pub
opkg-key add /tmp/usign.pub
echo 'src/gz tproxy https://rico-x.github.io/tproxy-manager/24.10' >> /etc/opkg/customfeeds.conf
opkg update
opkg install tproxy-manager
```

### OpenWrt 25.12.x

For local installation, download the `.apk` from the [latest release](https://github.com/rico-x/tproxy-manager/releases/latest) and install it:

```sh
apk add --allow-untrusted /tmp/tproxy-manager.apk
```

For feed installation:

```sh
wget -O /etc/apk/keys/tproxy-manager.pem https://rico-x.github.io/tproxy-manager/25.12/keys/tproxy-manager.pem
echo 'https://rico-x.github.io/tproxy-manager/25.12/packages.adb' > /etc/apk/repositories.d/customfeeds.list
apk update
apk add tproxy-manager
```

If the feed key is already installed, updating is enough:

```sh
apk update
apk upgrade tproxy-manager
```

### What post-install does

The package post-install script:

- Runs `/etc/uci-defaults/90_tproxy_manager`.
- Creates `/etc/tproxy-manager`.
- Creates `/usr/share/tproxy-manager`.
- Creates default list files.
- Creates the Watchdog subscription database.
- Creates the Watchdog shared subscription profile.
- Creates `/etc/tproxy-manager/geo-sources.conf` if it is missing or empty.
- Copies Watchdog templates to `/etc/tproxy-manager` if they do not exist.
- Marks init scripts and helper scripts in `/usr/bin` executable.
- On a first install, enables and starts `/etc/init.d/tproxy-manager` only if a proxy engine is already listening on the TPROXY port. Otherwise interception stays off and the installer says how to enable it.
- On an upgrade, keeps the current state: enabled interception is re-applied by the new version, disabled interception stays disabled.
- On an upgrade, restarts Watchdog if it is running, so that it uses the new code.
- If a [trial of the settings](#trial-with-an-automatic-rollback) is running, an upgrade or a removal restores the previous ones first.
- Does not enable or start Watchdog unless the user explicitly does it.

The default GEO source file contains:

```json
[
  {
    "dest": "/usr/share/tproxy-manager/geoip.dat",
    "url": "https://github.com/Loyalsoldier/geoip/releases/latest/download/geoip.dat",
    "name": "GeoIP"
  },
  {
    "dest": "/usr/share/tproxy-manager/geosite.dat",
    "url": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
    "name": "GeoSite"
  }
]
```

After installation, point your proxy daemon to `/usr/share/tproxy-manager/` as its GEO data directory. For Xray with an UCI wrapper:

```sh
uci set xray.config.datadir='/usr/share/tproxy-manager/'
uci commit xray
/etc/init.d/xray restart
```

If your Xray installation has no UCI wrapper, configure an equivalent `datadir` in the daemon config or init script.

### Removing the package

Removal stops and disables TPROXY, Watchdog, and the `tproxy-manager-mihomo` / `tproxy-manager-sing-box` services. `/etc/sysctl.d/66-tproxy-manager.conf` and `99-bbr.conf` are deleted if the package created them; values already loaded stay in effect until a reboot. Settings under `/etc/tproxy-manager`, `/etc/mihomo` and `/etc/sing-box` are left in place.

### Going back to 26.8.13

Version 26.8.13 does not know the Xray 26.12.22 configuration, several addresses in `CHECK_URL`, protocols other than VLESS and Hysteria 2, or the connection journal. The order matters:

1. On the `XRAY` tab install Xray 26.11.9 while the new package is still in place: it converts the file with the active link to the former format. With Xray 26.12.22 the old version treats every link as dead.
2. On the `WATCHDOG` tab apply a VLESS or Hysteria 2 link. The old version skips the other protocols.
3. Stop the journal, leave one check address, install the old package and restart Watchdog:

```sh
/usr/libexec/tproxy-manager/journal stop
uci set tproxy-manager.main.watchdog_check_url='https://ifconfig.me/ip'
uci commit tproxy-manager
# install the 26.8.13 package
/etc/init.d/tproxy-manager-watchdog restart
```

The mode `the most stable` does not exist in 26.12.31 and older either: they pick the next link at random after a failure. Choose another mode before going back. The settings of the mode stay and work again after an upgrade.

The `subscriptions only` mode does not exist in 26.8.13: a running Watchdog switches links again. Installing 26.8.13 also turns TPROXY interception on, even if it was off.

### Firmware upgrade

A `sysupgrade` that keeps settings preserves `/etc/tproxy-manager`, `/etc/xray/*.json`, the profiles and fragments under `/etc/mihomo` and `/etc/sing-box`, and the GEO updater script. The list is in `/lib/upgrade/keep.d/tproxy-manager`.

The package itself, the engine binaries and the GEO databases are not preserved. After the upgrade, install the package and the engine, download the GEO databases, and check that interception is enabled.

## LuCI Tabs

![Navigation](docs/screenshots/placeholder-navigation.png)

The `TPROXY`, `GEO updates`, `WATCHDOG`, and `Connection journal` tabs are always available. The active proxy engine tab is selected on the `TPROXY` tab through the `Active proxy engine` block.

Available tabs:

- `TPROXY`
- `XRAY` when Xray is active
- `MIHOMO` when Mihomo is active
- `SING-BOX` when sing-box is active
- `GEO updates`
- `WATCHDOG`
- `Connection journal`
- `Resource routing`

The default active engine is Xray. The Watchdog service is not started by default until the user enables it explicitly.

If an editor contains unsaved changes, the UI warns before switching tabs.

## TPROXY

![TPROXY](docs/screenshots/placeholder-tproxy-main.png)

The `TPROXY` tab controls transparent traffic interception and routing lists.

It configures:

- Active proxy engine: Xray, Mihomo, or sing-box.
- LAN interfaces that feed intercepted traffic.
- IPv6 support.
- A common TPROXY port or separate TCP/UDP ports.
- TCP and UDP `fwmark`.
- TCP and UDP routing table IDs.
- Port mode: `bypass` or `only`.
- Source mode: `off`, `only`, or `bypass`.
- Paths to list files.

The default `nftables` table is `tp_mgr`.

Main list files:

- `/etc/tproxy-manager/tproxy-manager.ports`
- `/etc/tproxy-manager/tproxy-manager.v4`
- `/etc/tproxy-manager/tproxy-manager.v6`
- `/etc/tproxy-manager/tproxy-manager.src4.only`
- `/etc/tproxy-manager/tproxy-manager.src6.only`
- `/etc/tproxy-manager/tproxy-manager.src4.bypass`
- `/etc/tproxy-manager/tproxy-manager.src6.bypass`

The embedded editor can modify these files directly from LuCI. Source lists also support quick IP insertion from active DHCP leases.

There are three buttons at the bottom of the tab:

| Button | What it does |
| --- | --- |
| `Apply with confirmation` | shows what will change and turns the new settings on for 90 seconds |
| `Save without applying` | writes the settings and the list to disk; interception keeps working with the previous ones |
| `Discard edits` | puts the saved values back into the form |

### Trial with an automatic rollback

1. Change the settings or a list and press `Apply with confirmation`. Everything is checked before any change: the format of the lists, ports, marks, interfaces, tables of other programs and `nft --check`. On an error nothing changes and your edits stay in the form.
2. Look through the changes and press `Apply for a trial`. The new rules replace the old ones in a single `nft` operation; interception is not switched off meanwhile.
3. Check the internet on your devices and press `Keep the new settings`. You have 90 seconds.

Without an answer the router restores the previous files and rules itself. A separate process on the router watches the time, so the rollback happens with the page closed too, and even if the new settings cut you off from LuCI. `Roll back now` undoes the trial at once. After a restart during a trial the previous settings are restored before the network and interception start.

A rollback returns the rules that worked before the trial, and the files to what they were on disk. If interception was off, it is switched off again.

Other operations on the same settings are postponed or refused during a trial: starting and stopping interception, changing the engine or its version, restoring a backup, Watchdog rotation. The panel of the trial is shown on every tab.

The trial checks that the rules exist and that a running engine takes everything they send to it: TCP and UDP, IPv4 and IPv6, on each of the ports. If, for example, nothing listens on the UDP port, the trial does not start and the page names the protocol, the port and the reason. If the engine stops listening during the trial, the previous settings come back at once and the new ones cannot be confirmed. An engine that was off before the trial is not started: the page only says that passing of the traffic was not checked. Whether your sites open is for you to decide.

The rollback needs no writing to the flash: if it is full or has become read-only, the network still returns to the previous rules in time. A confirmation, on the contrary, counts only once it is written.

If the previous settings could not be restored completely, the page says so and keeps the copies. It does the same when the service of the resource rules did not start or could not be put back into autostart; after a reboot TPROXY works with the previous settings meanwhile. After a reboot the router does not wait for the process that switches rules to their reserve, but the copies stay until it works; if it did not start, the rollback counts as incomplete. If the files themselves could not be put back after a reboot, TPROXY does not start until they are there. Remove the cause, for example free some space, and press `Try again`: the files are put back, and TPROXY starts if it is in autostart. The same from a console:

```sh
/usr/libexec/tproxy-manager/safe-apply status
/usr/libexec/tproxy-manager/safe-apply rollback
```

`safe-apply discard` deletes the copies and leaves the files as they are now.

The `Restart` button applies the saved settings at once, without a trial. So does the command:

```sh
/etc/init.d/tproxy-manager restart
```

When the IPv6 prefix changes or a new LAN interface appears, the rules are re-applied automatically (`/etc/hotplug.d/iface/95-tproxy-manager`). This never turns on interception that is off.

While the proxy engine is stopped or restarting, intercepted traffic does not go past the proxy: IPv6 connections are refused at once, IPv4 connections wait for an answer.

The `Active proxy engine` block shows the state of all three daemons: installed/not installed, running/stopped, and autostart enabled/disabled. If an engine (Mihomo or sing-box) is not installed yet, an `Install` button appears next to its name; it downloads the latest GitHub release and installs the binary without leaving the tab. The release is downloaded and extracted in a temporary `/tmp` directory - only the binary itself is copied to the router's disk, the rest of the archive (GEO databases, licenses, etc.) is discarded. Activating an engine saves the current engine profile, applies the selected profile to TPROXY and Watchdog, stops the two inactive proxy daemons, starts the selected daemon if its binary exists, and restarts `tproxy-manager` / `tproxy-manager-watchdog`.

## Backup / Restore

The collapsible `Backup / Restore` panel lives on the `TPROXY` tab, right below the `Additional settings` block.

### Export

The `Export backup` button downloads a single `.tar.gz` archive containing:

- the full package UCI config (`/etc/config/tproxy-manager`);
- all 7 TPROXY list files (ports, bypass v4/v6, src only/bypass v4/v6);
- the configs of all three engines: `/etc/xray/*.json`, `/etc/mihomo/*.yaml`, `/etc/sing-box/*.json`;
- the role fragments from `/etc/mihomo/tproxy-manager.d` and `/etc/sing-box/tproxy-manager.d`, including your own proxies and rules;
- the Watchdog subscription database, `watchdog.links`, the sharing profile, and the Watchdog templates;
- GEO source definitions and the GEO update cron line;
- the settings of resource routing. After a restore they have to be applied on the tab. An archive with a damaged file of these settings is not restored.

Archives made by 26.8.13 and older contain no fragments or templates: make a new backup after upgrading. A restore never deletes files that are missing from the archive.

The subscription database is taken from the path in the Watchdog settings. Files at paths of your own (TPROXY lists, `watchdog.links`, the subscription database, the sharing profile) are restored only if the settings of this router already name the same path: on a clean router set it in LuCI first.

If the package settings cannot be read, no archive is made, and a preview or a restore stops. An archive without a single setting is not accepted: restoring it would remove every option.

The archive is built in `/tmp` and removed from the router right after it is streamed to the browser.

### Restore

1. Click `Import backup...` - a standalone upload page opens.
2. Choose the `.tar.gz` produced by the export button and click `Upload and show changes`.
3. You return to the `TPROXY` tab, where a change list appears under the buttons, grouped by module (`TPROXY`, `Xray`, `Mihomo`, `sing-box`, `Watchdog`, `GEO`): UCI settings that would change (old -> new) and a line-level diff for changed files.
4. Click `Apply` to restore the backup, or `Cancel` to discard it without changing anything.

The script cron runs is made anew together with the list of GEO sources, so the update uses the restored addresses at once. If the list in the archive is not valid JSON, the rest is restored, the script stays as it was, and the page warns about it.

Only the services actually affected by the restored changes are restarted - for example, a backup that only touches Watchdog data does not restart Xray or TPROXY. An engine is restarted by the init script from the restored settings. The path has to lead to an executable file in an `init.d` directory or be the one this router used before; otherwise the engine is not restarted and the page says so.

An uploaded-but-not-yet-applied backup is kept in `/tmp` for at most 20 minutes and is then removed automatically. Like the rest of TPROXY Manager, these actions require an authenticated LuCI session.

### Interrupted Changes

Every operation that writes more than one file (backup restore, GEO list save, sharing settings, subscription deletion, template editors) copies the affected files first and only then changes anything. The copy lives in a `0700` directory:

```txt
/etc/tproxy-manager/.rollback/
```

It is deliberately on persistent storage rather than `/tmp`: the point of the copy is to survive exactly the failure that loses `/tmp` - a power cut or a reboot.

If an operation does not finish - the process is killed, the router is powered off mid-write - the copy is kept and the `TPROXY` tab shows a warning listing the affected files, with two buttons:

- `Restore the previous state`: the files are put back byte-for-byte, with their original permissions; the copy is removed only after that is verified.
- `Discard`: accept what is on disk now and drop the copy.

When an operation completes normally the copy is removed by itself and no warning appears.

## XRAY

![XRAY](docs/screenshots/placeholder-xray.png)

The `XRAY` tab provides basic Xray maintenance:

- Start, stop, [apply config](#applying-a-config), and autostart controls for the `xray` service.
- Shared `logread` viewer.
- `*.json` editor for `/etc/xray`.
- File creation and deletion.
- JSONC validation before saving.
- Full configuration validation through `xray -test -format json -confdir /etc/xray`.
- Xray version view with the current binary version, latest stable GitHub release, router architecture asset, one-click update, and rollback.
- The release list is downloaded only by the `Refresh versions` button and kept in `/tmp` until a reboot; opening the tab never contacts GitHub. The Mihomo and sing-box tabs work the same way.
- The release is downloaded and extracted in `/tmp`; only the `xray` binary is copied to disk, the rest of the archive is discarded.

Xray 26.12.22 rejects the former outbound form (`settings.vnext` of VLESS and VMess, `settings.servers` of Trojan and Shadowsocks). The package handles it:

- applied links are written in the form the installed Xray accepts, the template needs no change. The same goes for the `block` outbound: 26.12.22 gets `freedom` with a `firewall` rule instead of the deprecated `blackhole`;
- an update or rollback from this tab converts the file the Watchdog writes the link to (`04_outbounds.json`, on older installs possibly `03_outbounds.json`), and the former one is kept next to it with a `.previous` extension;
- if the new version rejects your other files in `/etc/xray`, it is not installed and the reason is shown. Replace `vnext` in them with the flat form, see [docs/config-examples/xray](docs/config-examples/xray/03-outbounds-user.json).

Before an update or a rollback the new version checks the whole config directory. If the former version accepts it and the new one does not, nothing changes and the page shows the reason. After the swap the config is checked again, Xray is restarted, and the package waits up to 60 seconds for the new process to accept connections. On any error the former binary and file come back, Xray is started on them again, and the page shows the reason. While Xray is stopped, a config that was already broken does not block the change, but the message warns about it. If Xray is running and the config on disk is already broken, the version is not changed: Xray would not come up after the restart.

When there is no space for a second binary next to the running one, the engine is stopped before the replacement: a removed file keeps its space until its process ends. The proxy is unavailable while the file is copied. If the new file still does not fit, the former one comes back and the engine is started on it. When another process runs the same binary, nothing changes and the page shows the process number. Updates and rollbacks of Mihomo and sing-box work the same way. If the replaced version could not become the copy for the next rollback, the message names the file it was kept in.

Before an installation the version being replaced is copied to `/tmp`, so that you can go back to it. The earlier copy stays until the new one is written and checked. If there is no space for both copies or the copying fails, the installation is cancelled, and the running version, the earlier copy and its number do not change.

If Xray was updated with `opkg` or `apk`, run `/usr/bin/tproxy-manager-xray-version.lua convert` or apply a link again. Details: [docs/en/vless2json.md](docs/en/vless2json.md#vless-form-and-the-xray-version).

### Applying a config

Saving a file in the editor does not change the running engine. The `Apply config` button next to `Stop` does; it is there while the engine runs:

| Engine | How | Connections through the proxy |
| --- | --- | --- |
| Xray | a restart: it cannot read its config again | closed, no new ones for about a second |
| Mihomo | without a restart | closed, new ones are accepted at once |
| sing-box | without a restart of the process | closed, new ones may wait up to a second |

- the engine checks the config first. If it does not accept it, nothing changes and the page shows the reason;
- if Mihomo or sing-box has not read the config again within 20 seconds, the engine is restarted;
- afterwards the engine has to run and listen on the ports that TPROXY (TCP and UDP) and the Watchdog (TCP) use. If it does not, the page shows the port and what the engine said. The previous config is not brought back: correct the file and press `Apply config` or `Start`;
- the check does not notice a port that is taken. Mihomo then goes on without that port, Xray and sing-box do not start;
- the Watchdog is held off meanwhile. A config is not applied during a trial of the TPROXY settings or a change of the engine version.

The same from a console: `/usr/libexec/tproxy-manager/engine-apply xray`, `mihomo` or `singbox`. The `reload` command of the `tproxy-manager-mihomo` and `tproxy-manager-sing-box` services reads the config again without a restart too.

### Changing the engine version

Xray, Mihomo and sing-box follow the same rules:

- an engine that was running has to start and accept connections after the swap. Otherwise the former version comes back and the engine is started on it;
- a running engine is left alone if its present version could no longer start with the configuration on disk, for example after edits made for the new version: there would be nothing to go back to. Fix the configuration or stop the engine, then the version can be changed;
- if the engine was not running and does not start after the swap either, the new version stays and the message says so. An inactive engine is not started;
- the Watchdog is held off during the swap, so that it does not test links without an engine. If it is busy checking or switching for more than a minute, the version is not changed;
- a second version change does not begin until the first one has ended;
- the page waits up to 45 seconds for the result. A longer change goes on in the background, and its result is written to the system log with the `tproxy-manager` tag.

## MIHOMO

![MIHOMO](docs/screenshots/placeholder-mihomo.png)

The `MIHOMO` tab edits the active profile. A fresh install uses YAML fragments
under `/etc/mihomo/tproxy-manager.d`; on upgrade an existing monolithic profile
is preserved and the editor keeps using it under `/etc/mihomo` until the first
link is applied. The package then moves to the directory, see
[docs/en/config-layout.md](docs/en/config-layout.md).

It provides:

- Service controls for `tproxy-manager-mihomo`, with [apply config](#applying-a-config).
- YAML editor for `mihomo_profile_config_dir`.
- File creation and deletion.
- Full assembled-profile validation through `assemble-config mihomo --check` before saving.
- Mihomo version manager through GitHub Releases `MetaCubeX/mihomo`; the release is downloaded and extracted in `/tmp`, only the binary is copied to disk.
- Managed config generation from the shared Watchdog link list.

The TPROXY port is defined in `listeners` with the `::` address, not with the `tproxy-port` key. That key follows `bind-address`, which is `127.0.0.1`, so intercepted IPv6 reached the router's own services instead of Mihomo. On a package upgrade, a `02-inbounds.yaml` you have not changed (ports aside) and the package's own `tproxy-manager.yaml` are converted, and the previous file is kept with a `.pre-ipv6` extension. Restart Mihomo afterwards. In an edited `02-inbounds.yaml` replace the key by hand, see [docs/config-examples/mihomo](docs/config-examples/mihomo/02-inbounds.yaml).

## SING-BOX

![SING-BOX](docs/screenshots/placeholder-singbox.png)

The `SING-BOX` tab edits the active profile. A fresh install uses JSON fragments
under `/etc/sing-box/tproxy-manager.d`; on upgrade an existing monolithic profile
is preserved and the editor keeps using it under `/etc/sing-box` until the first
link is applied. The package then moves to the directory, see
[docs/en/config-layout.md](docs/en/config-layout.md).

It provides:

- Service controls for `tproxy-manager-sing-box`, with [apply config](#applying-a-config).
- Shared `logread` viewer.
- `*.json` editor for `singbox_profile_config_dir`.
- File creation and deletion.
- JSONC editor validation and server-side validation of a shadow directory through `sing-box check -C` before saving.
- sing-box version manager through GitHub Releases `SagerNet/sing-box`; the release is downloaded and extracted in `/tmp`, only the binary is copied to disk.
- Managed outbounds fragment `/etc/sing-box/tproxy-manager.d/04-outbounds-managed.json`.

The shipped configuration targets sing-box 1.11 and newer. sing-box 1.13 removed the inbound `sniff` and `sniff_override_destination` fields in favour of the `{ "action": "sniff" }` rule. On a package upgrade, a `02-inbounds.json` you have not changed (ports aside) is converted and the previous file is kept as `02-inbounds.json.pre-1.13`. An edited file is left as is and a warning goes to the system log: replace the fields by hand.

## GEO Updates

![GEO Updates](docs/screenshots/placeholder-geo-updates.png)

The GEO module manages:

- `/etc/tproxy-manager/geo-sources.conf`
- `/usr/bin/tproxy-manager-geo-update.sh`
- Optional cron schedule for automatic updates.

Each source contains:

- `name`
- `url`
- `dest`

A new file replaces the old one only after a complete download. If the source publishes `<url>.sha256sum`, the digest must match; otherwise only the size is checked. On failure the old database stays and the reason goes to the system log. An updater script generated by 26.8.13 or older gets these checks once the source list is saved again.

Invalid JSON/JSONC is rejected server-side and never overwrites the existing source list with an empty config.

After the first update, make sure the proxy daemon uses `/usr/share/tproxy-manager/` as its GEO directory.

## WATCHDOG

![Watchdog](docs/screenshots/placeholder-watchdog.png)

Watchdog is a separate LuCI tab and a separate OpenWrt service:

- `/etc/init.d/tproxy-manager-watchdog`
- `/usr/bin/tproxy-manager-watchdog.sh`
- `/usr/bin/tproxy-manager-subscriptions.lua`

It checks the active proxy through `CHECK_URL`. If the check fails repeatedly, Watchdog selects another proxy link, probes it with a test instance, generates an outbound config, and applies it: inside the running engine when it can, by restarting the configured managed service otherwise, see [Changing the server without restarting the engine](#changing-the-server-without-restarting-the-engine). This can be turned off with `Only update subscriptions, do not switch`, see [Updating subscriptions without switching](#updating-subscriptions-without-switching).

How it decides:

- a `200` or `204` answer counts as success;
- `CHECK_URL` accepts several addresses separated by spaces, for example `https://ifconfig.me/ip https://www.gstatic.com/generate_204`, see [Several check addresses](#several-check-addresses). The active proxy is considered working if at least one of them answers;
- if the router itself has no internet access, rotation is not started and the result is "the router has no internet access" (`WAN_DOWN`);
- if no link in the list works, the next attempt is postponed: the pause grows from one check interval to 10 minutes and is cleared as soon as the active proxy answers;
- after a restart the engine must reopen its local proxy port within 30 seconds, otherwise the previous config is restored;
- if a link was applied but the live proxy did not answer the check, the result is "link applied, but the proxy does not answer" (`APPLIED_UNVERIFIED` instead of `APPLIED`).

The status line shows:

- service state;
- failure counter;
- last HTTP code;
- last check status;
- last check timestamp;
- active subscription/source when the current config matches a known link;
- time and result of the last full link check.

While a full link check runs, the header shows how many links are checked, being checked now and queued, with the interim number of working and failed links. The counters refresh every 3 seconds without reloading the page, also for a background check if the tab is opened during it. An interrupted check is marked as such. The progress is kept in `/tmp/tproxy-manager-watchdog-scan.progress`, never on flash.

### Subscriptions

![Watchdog subscriptions](docs/screenshots/placeholder-watchdog-subscriptions.png)

Watchdog can update the proxy list from subscriptions while preserving local links.

If the database of subscriptions cannot be read or is damaged, neither LuCI nor the console writes to it, and the page says why. Restore the file from a backup or move it away: an empty database is made only when there is no file.

Supported subscription behavior:

- Happ subscriptions can use a regular `https://` URL or an encrypted `happ://crypt*` URL.
- Raw text responses are scanned for links of the [supported protocols](#supported-protocols).
- Base64 responses are decoded and scanned.
- Xray-like JSON responses are parsed and VLESS, Hysteria, VMess, Trojan, and Shadowsocks outbounds are converted to normal shareable links.

Each subscription has its own refresh timer, set in hours; fractions such as `1.5` work. When a subscription changes, Watchdog updates the subscription database and synchronizes the final `watchdog.links` file. Only the lines that the subscription has added itself are changed:

- local links, their order, repeats, comments, empty lines and line endings stay byte for byte;
- new links of subscriptions are added at the end of the file, each of them once, even if several subscriptions have it;
- a link that the file already has is not added again;
- a line of a subscription is removed when the link is gone from all subscriptions, is excluded, or the subscription is deleted. Your copy of the same link stays;
- if nothing has changed, the file is not written.

Changes made on the Watchdog page are taken into account at once: a link that you delete and add again by hand becomes yours, and a line of a subscription stays one after it is moved. When it is not clear whose a line is, it counts as yours and an update does not remove it. Delete a line too many by hand. This happens when:

- one of equal blocks is deleted in the editor, for example `A, Y` is left of `A, Y, A, Y`: the text does not show which `A` is gone. Empty lines are not taken into account;
- `watchdog.links` is changed past the page, over SSH for example: there are fewer equal links than before, or the line above a link of a subscription has changed.

The editor saves a list of up to 100 KB, which is the LuCI limit for one field. LuCI refuses a longer one with error 500 and the file stays as it is. The limit does not apply to the buttons of the table.

A line with your comment after ` # ` is always yours. In a list made by an earlier version the first line without a comment that has an address from a subscription belongs to the subscription, the others are yours. If the subscription database cannot be read, the update ends with an error and changes nothing.

Source labels in the link table:

- `local`: manually added link.
- `happ N`: link from Happ subscription `N`.

Subscription links are not edited directly. They can be checked, applied, excluded from rotation, moved, or restored.

`Force rotation` and `Check now` try servers one by one. If there is no result within 20 seconds, the page opens anyway and the search goes on in the background: the outcome is shown in the Watchdog log and under `Last result` ("switched to another link", `ROTATED`, or "no working link found", `ROTATE_FAILED`).

The Watchdog log, including subscription updates, is in Russian whatever the LuCI language is. What the engines and curl say is logged as is, in English.

#### Updating subscriptions without switching

`Only update subscriptions, do not switch` in the `Watchdog settings` block (`watchdog_subscriptions_only=1`, default `0`) keeps the subscription list current without touching the active connection:

- subscriptions are updated on their own timers, and the background link check runs on its own;
- the current connection is not checked or switched automatically;
- `Check now` performs the check but does not start a rotation when the failure threshold is reached;
- manual `Apply` and `Force rotation` keep working.

The Watchdog service must be running and each subscription needs a refresh timer. The background link check is enabled separately. Saving in LuCI applies the option at once; after a console `uci commit`, the running service picks it up on its next tick.

#### Changing the server without restarting the engine

When the engine is already running, Watchdog changes the server through its API. New connections are accepted all along and direct connections are not dropped.

| Engine | Change without a restart | Open connections through the proxy |
|---|---|---|
| Mihomo | yes, with the role directory layout | kept |
| sing-box | yes, with the role directory layout | kept |
| Xray 26.5.3 – 26.12.21 | yes, for a manual apply and a forced rotation | kept |
| Xray 26.12.22 and newer | yes | closed by Xray itself |
| Xray older than 26.5.3 | no, restart | closed |

- When the server is changed because it failed, the connections through it are closed: they would hang until their own timeouts otherwise. Xray older than 26.12.22 cannot do that and is restarted in this case.
- Xray cannot replace a server with one command: the old one is removed and the new one is added right behind it. Both commands are prepared beforehand and sent one after the other, so Xray is without a server for a fraction of a millisecond. A connection opened at that very instant may fail, but never goes direct. On the test stand, with 48 new connections a second, Xray 26.11.9 lost none in 600 changes. Xray 26.12.22 closes the connections that have only just begun together with the old server: up to 7 in 100 changes. Mihomo and sing-box lost none.
- On any API error, or when the proxy does not answer after the change, the link is applied the former way, with a restart.
- If the previous file cannot be put back after a failed apply, its copy stays next to it and the Watchdog log says where.
- The new file is prepared before the API is called, so a lack of space leaves the engine alone. If the engine has taken the new server and the file cannot be written, the same API gives it the previous one; if that fails too, the engine is restarted with its own file. With Xray no file is created after the old server has been removed: a full `/tmp` stops neither the change nor the way back.
- A restart also happens when other files in the engine's config directory changed after it started, otherwise those edits would not take effect.
- The first link applied after a package upgrade needs a restart: the engine has to start with the API enabled.
- The chosen server is written to the managed file and stays in use after the engine or the router restarts.
- sing-box cannot add servers while running, so its managed file holds every link from `watchdog.links` and a `proxy` selector. A link added to the list later needs a restart the first time it is applied. 500 links take about 4 MB of memory.

The API is not reachable from the LAN: Xray listens on the abstract unix socket `@tproxy-manager-xray`, Mihomo on a socket in a root-only directory, sing-box on `127.0.0.1:9091` with a random secret (the address comes from `singbox_profile_controller`, only `127.x.x.x` is accepted). The Xray socket is open to any process on the router itself. If your own files already configure `api` (Xray), `clash_api` (sing-box) or `external-controller-unix` (Mihomo), the package leaves them alone and applies links with a restart.

To turn it off: `uci set tproxy-manager.main.watchdog_hot_switch=0; uci commit tproxy-manager`.

### Shared Router Subscription

The `Shared router subscription` block publishes the final `watchdog.links` list as a subscription URL for other devices.

Supported clients:

- v2RayTun
- Happ
- Shadowrocket
- v2Box
- V2rayNG

The block generates two universal URLs:

- `plain`: newline-separated proxy links.
- `base64`: base64 of the same newline-separated list.

Recommended format:

- `base64`: v2RayTun, Shadowrocket, v2Box, and V2rayNG.
- `plain`: Happ and clients that accept raw proxy lists.

Sharing is disabled by default.

Link access (`Access mode`):

- `Token` (default): the URL carries a token, and without it the endpoint answers `404`. A token is created automatically when sharing is enabled; `Generate / rotate token` issues a new one and invalidates every link handed out earlier, immediately.
- `Public`: no token required. This is a deliberate choice - anyone who knows the URL can download the proxy list.

The endpoint fails closed: the token check is skipped **only** for an explicit `Public`. A missing or unrecognised value is treated as `Token`.

URL format:

```txt
http://<router>/cgi-bin/luci/tproxy-manager/subscription/<base64|plain>/<token>
```

**On upgrade.** Configurations created before `Access mode` existed served the list without a token. The install script repairs that: with sharing enabled the mode is set to `Token`, and a token is generated if there was none (logged to syslog). If no randomness is available, sharing is disabled instead - it is never left public. **Links handed out earlier without a token stop working**; re-share them from the `Shared router subscription` block.

Selection modes:

- `All links`: export every valid proxy link from the current `watchdog.links`.
- `Selected links`: enable the `Shared` checkbox column in the proxy table and export only checked rows.

Links excluded from rotation are not exported because they are not part of the active `watchdog.links` file. Link health does not filter the export by itself; use selected mode when you need manual filtering.

Sharing profile file:

```txt
/etc/tproxy-manager/watchdog-share.json
```

### Happ Capture

![Watchdog Happ capture](docs/screenshots/placeholder-watchdog-happ-capture.png)

`Happ capture` is inside the shared collapsible `Happ` block. It is used to capture the real HTTP headers sent by a phone or client when requesting a subscription.

Workflow:

1. Open the `Happ` block.
2. Start capture.
3. Copy the phone link.
4. Open it on the phone in the app or browser that performs the subscription request.
5. Return to LuCI and show the last request if needed.
6. Fill the Happ form from the last request.

Capture is enabled only for a limited time. TTL, port, and log path are configured on the Watchdog tab.

### Happ Decrypt

`Happ decrypt` is in the same `Happ` block.

It decrypts:

- `happ://crypt/`
- `crypt2`
- `crypt3`
- `crypt4`
- `crypt5`

The result is displayed as plain text only. It is not added automatically to subscriptions, `watchdog.links`, or UCI because the decrypted payload may be an `https` URL, a `vless` link, JSON, or any other text.

### Link Checks And Rotation

![Watchdog links](docs/screenshots/placeholder-watchdog-links.png)

`Check all links` uses batch mode on Xray, Mihomo, and sing-box. Watchdog creates one temporary test config for a chunk of links; every link receives its own outbound and local SOCKS inbound, then `curl` checks `CHECK_URL` through the corresponding port.

The checks use the ports `watchdog_test_port` (10881) and `watchdog_batch_check_port_start` (10882) with those after it. The Watchdog adds them and the local ports of the proxy and TPROXY to `net.ipv4.ip_local_reserved_ports`, so that Linux does not give them to outgoing connections. Otherwise the port of a connection closed a moment ago stays taken for up to a minute, and the engine of a check does not start. Your entries in that list stay; the list lasts until a reboot and is completed when the Watchdog starts and before checks.

Per-link state stores:

- `OK` or `Error`;
- last HTTP code;
- last check time;
- request time in milliseconds;
- cooldown state for dead links;
- source label and active marker.

Selection modes:

- `ordered`: cyclic order based on `watchdog.links`.
- `random`: randomized candidate order.
- `fastest`: uses alive links sorted by saved request time, with ordered fallback when no speed data exists.
- `the most stable`: uses the links with the best rating over their last checks first, see [The most stable](#the-most-stable).

For `fastest`, enable background link checks or run `Check all links` periodically so Watchdog has fresh request-time data.

#### The most stable

`fastest` looks at the time of the last check. `the most stable` takes the last 30 checks of every link: how often it answered, how fast and how evenly. A link that answers in 70 ms without failures is rated above one with 45 ms that fails every fifth time.

By itself the mode only changes the order in which a rotation tries the links after a failure. Everything else is switched on separately and is off by default:

| Setting | Default | What it does |
| --- | --- | --- |
| `Checks in the rating` | 30 | how many of the last checks of a link count, 20 to 50, not older than a day |
| `Leave a server that got worse` | off | change the server before it fails altogether |
| `Needed advantage, points` | 12 | how much better the reserve must be, 5 to 40 |
| `Pause between changes, sec` | 600 | how long to wait after any change, also one by hand, 60 to 3600. A server that failed is changed without a pause |
| `Check the reserve more often` | off | extra checks: at most 6 in 10 minutes, one link at a time |
| `Preferred server` | not chosen | chosen in the list: press the rating of a link |
| `Return to the preferred server` | off | give the traffic back when it has recovered |

**The rating** is from 0 to 100:

```text
100 × share of answers × (0.50 + 0.15 × share of addresses + 0.20 × 50 / (50 + spread) + 0.15 × 200 / (200 + time))
```

The time is the median of the answers in milliseconds, the spread is the median deviation from it. Five answers of 100 ms give 95, four answers and a failure give 76. With fewer than five checks a link is `Few checks`, with old ones `Out of date`: such links come after the rated ones. A failed check counts against a link only if the router itself had internet at that time. The rating only orders. Availability, the exclusion of dead links and the preferred country matter more, and a link is always checked before it is applied.

**Leaving a server that got worse** needs three scheduled checks in a row with the same sign:

- the answer takes more than 350 ms and twice the usual time. The usual time is the median of at least five scheduled checks of this server, so right after a change a slowdown is not detected;
- eight or fewer of the last ten checks succeeded.

The reserve must be better by the given number of points, and in case of a slowdown also faster by 20% and by 50 ms. If the server became three times slower than usual and takes more than 600 ms, no points are needed, but the reserve must be twice as fast and without failures in its last five checks. If the other servers got worse at the same time, the cause is not this server, and nothing is changed.

Such a change is made only [without a restart of the engine](#changing-the-server-without-restarting-the-engine). When that is not possible, the present server stays. What happens to open connections depends on the engine, see the table there. If the new server does not answer, or it cannot be confirmed that the traffic goes through it, or the engine took it and the file could not be written, the previous one comes back (through the API, or with a restart when the API refuses), and the next attempt is not made before the pause is over. If the settings were changed while the reserve was being checked, the change is called off, and the next check decides by the new ones.

**Returning to the preferred server** needs three full answers in a row since it was left, a rating of at least 85 and not more than 5 points below the current one. The failures it was left for stay in the rating, so the return is not immediate: with the extra checks alone it takes one to two and a half hours, with background link checks less. The page says what it waits for. With neither `Check the reserve more often` nor background checks there is nothing to see the recovery by, and there is no return.

**Nothing is changed by itself** while the router has no internet, in the subscriptions-only mode, during a trial of TPROXY settings, and when it is not clear which link of the list has the traffic. Applying by hand and `Force rotation` work as in the other modes. For a link with a [DPI bypass strategy](#dpi-bypass) the rating belongs to that strategy: with another one the history begins anew.

**On the page.** Every link of the list has a rating, and the list can be ordered by it. Pressing it opens the last checks. The status shows the rating of the current server, the rest of the pause, the last decision in words and the journal of decisions. The frequent ones:

| Decision | Code | What to do |
| --- | --- | --- |
| there are not enough checks yet | `COLD_START` | wait for five checks |
| the reserve is better by N points, M are needed | `NO_BETTER_BACKUP` | nothing; lower the advantage if it should change earlier |
| there is a reason to change, but the pause is not over | `HOLD` | wait or apply a link by hand |
| the other servers got worse too | `COMMON_DEGRADATION` | look at the line and at the check addresses |
| it is not clear which link has the traffic | `UNCERTAIN_ACTIVE` | apply the link you need |
| the engine would have to be restarted | `SWITCH_NEEDS_RESTART` | apply any link by hand once |

**The cost.** Without `Check the reserve more often` there are no extra requests. With it there are up to 36 checks an hour, each of them asks every check address and starts a temporary engine. The preferred server is checked first, then the best reserve, and every third check goes to the others. With 1000 links they will not all be fresh; that is what the background check is for.

**Where it is kept.** The history is in RAM, `/var/run/tproxy-manager.quality`, up to 600 KB for 1000 links. It is not written to flash, is no part of a backup and holds no addresses or keys. It is erased by a reboot, by `Clear the ratings`, when the engine or the check addresses change, when the mode is left and when the package is removed.

### Link List

The list is shown in pages of 50 links; the size can be changed to 25 or 100. The order, the filter by state and the search work on the whole list, not on the open page. If the working link is on another page, there is a link to it above the list. After a button in the list is pressed, the same page opens at the same place.

Links to share can be ticked on different pages: all the ticks are kept together.

Equal links are separate lines: `Edit`, `Delete`, `Up` and `Down` change only the one whose button was pressed. Everything else in the file, including headers, empty lines, comments after ` # ` and line endings, stays as it was, and a comment moves together with its link. If the list has changed since the page was opened, the action is refused and the typed text stays on the screen.

The text of the links file is loaded when you open the editor. If the file has changed since then, for example after a subscription update, the save is refused and your text stays on the page.

The list scrolls in its own pane and the table header stays in place.

The subscription list shows how many links of each subscription are `OK` and how many are `Error` after the last check. Links with a partial answer, unchecked links, links the engine does not support and excluded links are shown separately, only when there are any.

### Several Check Addresses

A check site can break by itself, and then every proxy looks dead. The `Check URL` field therefore accepts several addresses separated by spaces. They are requested at the same time.

| Answered | Link status | Choice during rotation |
|---|---|---|
| all addresses | `OK` | as usual, by the selection mode |
| some addresses | `OK 1/2`, the tooltip names the silent ones | after links that answered on every address |
| none | `Error` | not applied |

- A link is always checked again before it is applied. A link that had no answers last time is tried last and is applied only if it answers now. `Exclude dead links` removes it from rotation for the configured period.
- If three checked links answer on some addresses only, the search stops and the first of them is applied: the check site itself is probably down. If none of them can be applied, the search goes on with the remaining links. With a preferred country the three links are counted apart for it and for the rest: a site may be out of reach from one country only.
- A partial answer of the active proxy is not a failure and does not start a rotation. The silent addresses are written to the log.
- An address that stays silent for three checks in a row while others answer gets at most 5 seconds instead of `Max request time`. The first answer restores the full time.
- The link's response time is the average over the addresses that answered.

With a single address everything works as before.

### Exit Country

While checking a link, Watchdog learns the country it goes out from: `https://www.cloudflare.com/cdn-cgi/trace` is requested through the same temporary proxy together with the `Check URL`. If that address is already among the check URLs, there is no second request. If the country cannot be learned, the link status does not change and the last known country stays. The answer gets 5 seconds, or 2 seconds after three misses in a row.

- The country is shown in the `Country` column as a flag and a code. Where the browser draws no flags, such as Chrome and Edge on Windows, only the code is left. The `Order` list above the table sorts it by country, working links first. This is only a view: the order in the file stays, and the move arrows are disabled while it is on.
- `Find out the exit country` is on by default. Turning it off removes the extra request.
- `Prefer the same country when switching` is off by default. When on, a rotation tries links in this order:
  1. answered on every address, same country;
  2. answered on every address, another or unknown country;
  3. answered on some addresses, same country;
  4. answered on some addresses, another or unknown country;
  5. no answers last time.

  Inside a group the selection mode applies.
- The country is set by the link applied by hand and is shown next to the option. Automatic switching does not change it: if a rotation had to leave the country, the next one looks for it again. If no country is set, the one of the current link is used. The return happens at the next rotation; a working connection is not switched for it.
- Countries are kept in `/etc/tproxy-manager/watchdog.countries` and survive a reboot. Another address that answers with `loc=XX` can be set through UCI: `watchdog_country_url`.

### DPI Bypass

When the provider cuts an Xray link, a strategy of `nfqws2` from [zapret2](https://github.com/bol-van/zapret2) can be found for it and bound to it. The checks of the link and the working traffic through it then use this strategy. Other links and the rest of the router's traffic are not touched.

It is off by default. The mode is experimental. `DPI bypass (experimental)` in the Watchdog settings turns it on, and a `DPI bypass` button appears in the link list. It is the last resort, so only the links that failed their last check have it. Links that work and links not checked yet do not. A link with a bound strategy always keeps the button, with a `✓` and the strategy itself in the tooltip: that is where the strategy is changed or removed. While the option is off, there is no button, no process and no `nft` rule; bound strategies are kept but not used. When the router has no zapret2, the commands that install it are shown next to the option and in the window of a link.

What it needs:

- Xray as the active engine and a VLESS or Trojan link over plain TCP with TLS or REALITY. WebSocket, gRPC, XHTTP, QUIC and IPv6 server addresses are not supported;
- zapret2 1.0.7, 1.0.8 or 1.0.9 in `/opt/zapret2` with unmodified `zapret-lib.lua` and `zapret-antidpi.lua`. The package does not install it. The zapret2 service need not run. If it does run, it need not be stopped either: packets of these links are marked so that it lets them pass;
- `kmod-nft-queue` and at least 48 MB of available memory: a second Xray runs during the test.

The window of a link has three ways to choose a strategy: automatic search, typing it in and the list of working strategies.

**Automatic search.** Strategies that already helped other links are tried first, beginning with those that helped more of them. After that the system makes strategies out of techniques (cuts of the first TLS packet in different places, parts in reverse order, overlapping, a fake packet before the real one, a SYN with data) and their parameters, more than a thousand variants in all. Every attempt changes the choice of the next one: strategies similar to those that failed are put off, and when the connection starts to fail in another way, the neighbouring ones are tried. A strategy counts as working when the link got through with it twice and did not without it, before and in between. The search then ends, shows its options for `nfqws2` and adds it to the list of working ones. The limit is 15 minutes; that is enough for several dozen strategies, usually not for all of them. Another start begins from scratch.

**Type in.** Takes the options of one strategy: `--payload`, `--out-range`, `--lua-desync` and `--blob` with a hexadecimal value or a file from `/opt/zapret2/files`. The filters `--filter-tcp`, `--filter-l7` and `--filter-l3` may stay in the text, they are dropped. Functions that need answers of the server are not accepted.

**Check of a strategy.** A temporary Xray opens the link without the strategy (A), then with it (B), and then both once more. The addresses come from `CHECK_URL`. If the link works at once, the strategy is not tried. A test usually takes up to 30 seconds, 90 at most.

A search and a check do not change the working connection, the rotation and the settings. The window may be closed: they go on, and the result is kept in RAM for a day, the latest 20 at most.

**Use for this link.** The button is there for a strategy that was found, typed in or chosen from the list. From then on the link is checked only with it, by the rotation and a full check as well, and the button in its row gets a tick. If the link is the working one, it is applied again at once. The working link is taken from the Xray configuration of that moment, not from the open page, so a link the Watchdog has already replaced does not come back. The order: first a check with the strategy, then the switch. If the check fails, the traffic stays as it was.

- For the working traffic `nfqws2` runs all the time under the service `tproxy-manager-dpi` and starts with the router. It handles only the first packets of the TCP connections of Xray to the server of this link. When a link without a strategy is applied or another engine is active, it starts nothing.
- If `nfqws2` crashes, it is started again; until then packets pass without it.
- With a strategy the connection to the server uses IPv4 only.
- `Take the strategy away` returns the link to normal work. If it does not pass the check without the strategy, the working traffic stays with it until another link is applied, and the window says so.
- When a link is edited in the list, its strategy stays with it. A link of a subscription whose text changed there is another link, and the strategy has to be bound again; it is in the list of working ones.
- Bindings and the list are kept in `/etc/tproxy-manager/dpi-strategies` and are a part of the backup. The list holds 50 strategies at most. When a backup is restored, the rules and `nfqws2` for the working link are made anew. If that fails, the page gives the reason, and the link stays without the bypass. The packet mark the strategy left in the Xray configuration is then removed, and the page warns about it. Marks you set in the template or in the outbound are not changed. When the backup does not tell whose mark it is, the mark stays, and the page asks to apply the link again.
- The working link is recognized by the whole connection in the Xray configuration: server, account, transport, security and the other settings. If several links of the list give the same connection and even the name does not tell them apart, nothing is applied by itself and the page says so. Apply the link you need.

| Result | What it means |
| --- | --- |
| `With the strategy the connection worked in 2 checks of 2, without it in 0 of 2` | the strategy helped this time, and it is confirmed that it handled this very connection. This speaks for interference with TLS on the way but does not prove it |
| `A working strategy was found` | the result of a search: the strategy worked twice in a row. With another provider or after a while it may not help |
| `The link does not work with this strategy either` | the strategy worked but did not help. Start the automatic search; the cause may also be the server or a block by address |
| `The link works without a strategy` | the link is fine now |
| `No conclusion` | there was nothing to compare, and the reason is given: an attempt had no TCP connection, the check site answered with a redirect, a refusal or an error, `curl` did not report on every address, the link came back by itself, the route changed and so on |
| `The test failed`, a wrong certificate or key | the cause is the link or the server, not the way to it |
| `The test is not possible now` | a program or memory is missing, or another handler has the connection |

One reset or timeout says nothing about DPI, so the test never concludes that from it. If a block does not act every time, repeated tests may differ.

The same from the command line, with answers in JSON:

```sh
/usr/bin/tproxy-manager-watchdog.sh dpi-capabilities
/usr/bin/tproxy-manager-watchdog.sh dpi-start <line_hash> auto
/usr/bin/tproxy-manager-watchdog.sh dpi-status <job_id> [check]
/usr/bin/tproxy-manager-watchdog.sh dpi-cancel <job_id>
/usr/bin/tproxy-manager-watchdog.sh dpi-clear <job_id>
/usr/bin/tproxy-manager-watchdog.sh dpi-list
/usr/bin/tproxy-manager-watchdog.sh dpi-use <line_hash> '<options>'
/usr/bin/tproxy-manager-watchdog.sh dpi-unuse <line_hash>
/usr/bin/tproxy-manager-watchdog.sh dpi-forget '<options>'
```

`auto` starts the search, `custom '<options>'` checks one strategy, and a ready-made profile can be named as well: `tls_split_1` cuts the first TLS packet into parts, `tls_disorder_1` also sends them in reverse order. `<line_hash>` is the MD5 of the link without its comment. `dpi-status` only reads the state; with `check` the answer also has `outdated`: whether the link, the check addresses or the programs have changed since.

After a crash. The temporary rules live in a table of their own, `tpm_dpi_<id>`, and touch only the marked packets of the test Xray. If the processes of a test are killed, the rules stay but let traffic through. The next start, a cancel or clearing the result removes them, and by hand:

```sh
/usr/bin/tproxy-manager-watchdog.sh dpi-stop
nft list tables | grep tpm_dpi_
pgrep -f /tmp/tproxy-manager-dpi/run-
```

`dpi-stop` repeats the cleaning for up to 20 seconds and fails when something is left; until the cleaning is confirmed, no new test starts. The last two commands should print nothing.

Removing or upgrading the package during a test stops the test first, in the same way. If the rules could not be removed, syslog says so and the state stays in `/tmp/tproxy-manager-dpi`: a package installed again finishes the cleaning at the first start of a test or with `dpi-stop`.

A reboot removes everything as well: nothing is written to flash.

### Templates

![Watchdog outbounds template](docs/screenshots/placeholder-watchdog-outbounds-template.png)

#### Supported protocols

| Protocol | Xray | Mihomo | sing-box |
| --- | --- | --- | --- |
| VLESS, Hysteria 2 | yes | yes | yes |
| VLESS encryption (`encryption=mlkem768x25519plus…`) | since 25.8.29 | yes | no |
| VMess | TCP, WS, HTTPUpgrade, gRPC, XHTTP | TCP, WS, HTTPUpgrade, gRPC, H2 | TCP, WS, HTTPUpgrade, gRPC, H2 |
| Trojan | TCP, WS, HTTPUpgrade, gRPC, XHTTP | TCP, WS, HTTPUpgrade, gRPC | TCP, WS, HTTPUpgrade, gRPC, H2 |
| Shadowsocks (AEAD and 2022) | yes, no plugins | yes, `obfs-local` and `v2ray-plugin` | yes, `obfs-local` and `v2ray-plugin` |
| TUIC v5 | no | yes | yes |
| AnyTLS | no | yes | yes |

A link the active engine cannot run is marked unsupported with the reason and does not disturb the check of the others. It can be checked again after switching the engine. The name of a `vmess://` link comes from its `ps` field.

- Xray 26 calls VMess, Trojan, and Shadowsocks deprecated and logs a warning, but they work.
- Xray 26 cannot skip certificate verification (`allowInsecure`). A link to a server with a self-signed certificate works there only with `pcs=`, the SHA-256 of the certificate. Mihomo and sing-box accept `allowInsecure=1`.
- ShadowsocksR, Hysteria 1, TUIC v4, Shadowsocks stream ciphers (`rc4-md5`, `aes-*-cfb`), and the mKCP and QUIC transports are not supported.

#### Outbound templates

VMess, Trojan, Shadowsocks, TUIC, and AnyTLS outbounds are built from the link as a whole and have no user templates. The editor exposes six user-owned outbound templates, VLESS and Hysteria 2 for each engine:

- `/etc/tproxy-manager/watchdog-outbound.template.jsonc`
- `/etc/tproxy-manager/watchdog-hysteria-outbound.template.jsonc`
- `/etc/tproxy-manager/watchdog-mihomo-vless-outbound.template.yaml`
- `/etc/tproxy-manager/watchdog-mihomo-hysteria-outbound.template.yaml`
- `/etc/tproxy-manager/watchdog-singbox-vless-outbound.template.jsonc`
- `/etc/tproxy-manager/watchdog-singbox-hysteria-outbound.template.jsonc`

The selected outbound template is used for live application, single-link probes,
and batch probes. Probe-layout and batch-layout templates are package internals
and are deliberately not editable in the form.

The default converter is:

```sh
/usr/bin/vless2json.sh
```

Template placeholders are documented in [docs/en/vless2json.md](docs/en/vless2json.md).

## Resource Routing

The tab decides for single sites and networks which way they go: directly, through zapret2, through the proxy, or through zapret2 with the proxy in reserve. A rule works for all devices behind TPROXY or for chosen ones.

It is off by default. While the router has no such rules, the package adds no `nft` rules, processes or requests, and the engine config stays the same.

### Requirements

- TPROXY switched on. The rules work only for the traffic it intercepts.
- Rules by name need Xray. Mihomo and sing-box support only the rules `Directly` and `Only through zapret2` by address, with `Decide before TPROXY`. The page refuses the others with an explanation and does not put a simpler rule in their place.
- The ways through zapret2 need zapret2 in `/opt/zapret2` and the `nft` queue modules, as for the [DPI bypass](#dpi-bypass). The package does not install them and does not change the settings of the zapret2 service.
- About 16 MiB of free memory and 6 MiB more for every profile in use. With less memory the settings are not applied. Routers with 128 MiB usually do not have enough.

### Ways

| What to do | How the traffic goes | If the way does not work |
| --- | --- | --- |
| `Directly` | through the provider, unchanged | the connection fails |
| `Only through zapret2` | through the provider, the profile changes the first packets | the connection is refused. Nothing goes unprocessed or through the proxy |
| `Zapret2, the proxy in reserve` | with the profile while it works | new connections go through the proxy, open ones are not moved |
| `Only through the proxy` | through the proxy | the connection is refused |

On the first two ways, and on the third while it is not in reserve, the resource sees the address of your provider.

The first rule from the top that matches decides. There are two exceptions: `Only through the proxy` always goes before the others, and what your Xray config blocks stays blocked. Traffic without a rule goes as before.

`Decide before TPROXY, by address` keeps the traffic out of the engine altogether. Such a rule sees only addresses, so it suits only networks that belong to this one resource: on shared CDN addresses it would also match other sites. The networks have to be marked as dedicated in the list, and the rule asks you to confirm that.

### Lists, devices and profiles

A list has one entry per line: `example.com` is that name alone, `domain:example.com` is the name with its subdomains. `keyword:`, `regexp:`, `geosite:NAME`, `geoip:NAME`, addresses and networks are accepted too. `!` in front excludes an entry. Before anything is added the page shows how many lines were accepted and the numbers of the wrong ones.

The addresses of the names can be taken from the DNS of the router for decisions before TPROXY, but only inside the dedicated networks. This needs the package `ucode-mod-socket`; the settings of dnsmasq stay as they are, its answers are only read.

- An address counts for as long as the DNS answer is valid, an hour at most. An answer with a TTL of zero is not used. When the address changes or the name is gone, the old address is taken out at once, and a shorter time counts at once. After a restart of the service the addresses come back with the next DNS answer; until then the engine decides.
- `example.com` gives the address to that name alone, `domain:example.com` to its subdomains too. An address that the DNS gave out for a foreign name as well is left to the engine, which sees the name of every connection.
- When a rule by names comes first (`Only through the proxy`, for example) or your Xray config blocks something by more than addresses, addresses from the DNS are not used before TPROXY: the engine decides by the name. The preview says so.
- The first connection right after a DNS answer may still go through the engine. A client with a DNS of its own, or with DNS over TCP, goes the usual way through the engine. A foreign name at a dedicated address that the DNS of the router was never asked about, or was asked about while the service was not running, cannot be recognised, so name only networks that belong to the resource.

A device is given by addresses or MAC. A MAC is more reliable: it does not change with the lease and covers the IPv6 addresses.

A profile is a set of `nfqws2` parameters: `--payload`, `--out-range`, `--lua-desync` and `--blob`. Whether it handles TCP and UDP (QUIC) is marked separately. No more than four profiles work at once. A strategy that already helped a Watchdog link can be taken over.

### Applying

1. `Check` reads the settings, checks the rules with `nft` and the config with Xray. Nothing changes.
2. `Prepare a trial` shows the changes and starts a [trial with an automatic rollback](#trial-with-an-automatic-rollback), the same as for the TPROXY settings.
3. Without a confirmation everything goes back by itself, also after a reboot of the router.

Xray is restarted when its part of the rules changes, so open connections break. Your config files are not changed: the package adds a file of its own, `zy-tproxy-manager-resources_tail.json`. After you edit the Xray config, `Apply config` builds this file anew by itself. If the rules cannot work with the new config, another engine or an updated GEO file, the change is refused with an explanation.

`Why this way?` shows a forecast for a client, an address and a name: which rule would decide. It is computed from the settings and sends no requests.

### Checks and return

When the zapret2 handler stops, a rule with a reserve goes over to the proxy by itself. For it to notice that the resource itself stopped answering, set a check address and allow regular checks. The rule goes to the reserve after two failures in a row if the resource answers through the proxy at that time.

A check asks over TCP only and says nothing about UDP (QUIC). If the rule and its profile cover both protocols, failed checks move only new TCP connections to the proxy and back, and UDP stays with the profile. A rule for UDP only is not checked regularly. When the handler stops, or when you choose the reserve by hand, both protocols move.

The return to the profile is a separate setting. It happens after two successful checks and not earlier than after five minutes. Without it the page only says that the profile works again. If a failure follows two returns, the rule has to be returned by hand. A stop and start of the handler while the rule is in reserve after failed checks does not lift these conditions.

Rules with a reserve are switched by a process of their own. While it does not run, hangs or has not taken the new rules yet, a [trial](#trial-with-an-automatic-rollback) cannot be confirmed. Once it works again the confirmation goes through; if it is missing for more than 10 seconds, the previous settings come back. After a restart of Xray, a crash included, it puts the rules that used their reserve back on it within a few seconds. Until then their new connections go with the profile, or are refused if the handler is stopped.

The whole router sends no more than 12 requests in 15 minutes.

`Check variants` looks for a way for one address: the proxy first for comparison, then the variants you allowed, up to the first that worked twice. It starts only after you agree that the resource may see the address of your provider. It keeps within 12 requests, a minute and 2 MiB, and changes no rules. Resources with the rule `Only through the proxy` get no direct checks. Addresses of the router and private addresses are refused.

### Traffic and recommendations

`Count the traffic` shows for the last hour and for up to 24 hours how much went each way and to which resources. The data is kept in memory only and is not sent anywhere.

- Bytes of packets between the clients and the router are counted, every connection once.
- The tunnel to the server is shown apart. It carries the same data encrypted and must not be added to the rest.
- Names are visible only with `Show the names of resources`: Xray then writes the names of visited sites to the system log of the router.
- With Mihomo and sing-box the way of what entered the engine is marked as unknown.
- `nf_conntrack_acct=1` is needed. If it is off, the page says so and does not switch it on.
- If the table of connections of the kernel cannot be read, the page keeps the earlier data and says for how long this has lasted.

`Worth checking` lists resources that received at least 50 MiB through the proxy in three connections or more. A recommendation checks and changes nothing.

### Limits

- Up to 256 rules and lists, 20,000 entries in a list and 40,000 in total.
- A site without a name in its first packet (ECH, a protocol of its own) cannot be told by name. It follows the rule for its address or goes through the proxy.
- zapret2 works through a queue of the kernel, so flow offloading does not apply to the first packets of these connections. The offloading settings are not changed.
- The test stand has no real DPI. Only a check on your own line shows which profile helps with your provider.

### Switching off

Clear `Resource routing is on` and apply: the rules, the handlers and the Xray file are removed, the settings stay. From the console: `/usr/libexec/tproxy-manager/resources remove`. The command starts the same trial and prints its number; unless it is confirmed (`/usr/libexec/tproxy-manager/safe-apply confirm <number>`), the rules come back.

A trial of switching off checks that nothing is left: the table and the rules, the handlers, the autostart and the Xray file. If something is, the page names it and the previous settings come back. When there are no saved settings, `resources remove` saves the lists that work now, switched off.

The rules keep working over a package upgrade. Removing the package and `opkg install --force-reinstall` take them away and leave the settings file: after a new installation apply it on the tab again.

## Connection Journal

A debugging tab: it shows what the router and the proxy engine did with every connection of a chosen client or to a chosen address.

Filter:

- source: an IP, a CIDR subnet or a MAC. The arrow to the right of the field opens the list of active DHCP leases: the chosen client's IPv4 is put into the field. To see the client's IPv6 too, enter its MAC;
- destination: an IP, a CIDR subnet or a domain. The domain is resolved through the router's DNS when the journal starts, so addresses the client got from another DNS may be missed;
- destination port, optional.

At least a source or a destination is required. `New connections` records the first packet of each connection, `Every packet` records all of them.

Each row shows two decisions: the router's (`nftables` rules) and the engine's (Xray, Mihomo or sing-box routing). The journal scrolls in its own pane with new rows on top; when it is scrolled down, the visible rows stay in place. The buttons above it filter the rows by group:

| Group | Contents |
| --- | --- |
| `Through proxy` | handed to the engine, which used a proxy outbound |
| `Direct: router` | not intercepted by the TPROXY rules; the reason is shown: an exclusion list, a port, an interface and so on |
| `Direct: proxy engine` | handed to the engine, which chose a direct outbound |
| `Blocked: router` | rejected by the firewall (the rule is shown), or nothing listens on the TPROXY port |
| `Blocked: proxy engine` | the engine chose a blocking outbound |
| `No engine decision` | handed to the engine, but its log has no record |

Below the journal is `Traffic by resource`: how many connections went to each resource, and how many of them went through the proxy, went directly, were blocked or have no engine decision. The router's and the engine's decisions are added up here. `By domain` joins the hosts of one domain (`rr3.googlevideo.com` and `rr5.googlevideo.com`), `By host` lists them separately. Choosing a resource leaves only its connections in the journal.

It counts connections, not HTTP requests or volume: one connection can carry many requests. Domains are known only from the engine log, so traffic the router sent directly or blocked is listed by IP address.

`Detailed proxy engine log` is needed to see the engine's decisions. The engine restarts with a detailed log when the journal starts and once more when it stops; open connections drop. The user's configuration files are not changed. Without this option the engine log is used as configured: at the `error` level it contains no decisions.

Limits:

- the journal stops by itself after the chosen time (15 minutes by default, 240 at most) and does not survive a reboot;
- records are kept in RAM, the latest 1000–2000 per level, and the table shows up to 500 rows. The traffic summary covers every stored record; their period is shown above it. They stay readable after the stop until the next start or reboot. `Clear journal` erases the records and the traffic summary; a running journal goes on with the same filter;
- the router marks at most 40 packets per second (bursts up to 80); the rest are not recorded;
- the router's own traffic is not shown, only traffic passing through it.

While the journal is off, its `nft` table, its processes and its changes to the engine start-up do not exist.

## Useful Paths

| Component | Path |
| --- | --- |
| Main init.d | `/etc/init.d/tproxy-manager` |
| Main runtime | `/usr/bin/tproxy-manager.sh` |
| LuCI model | `/usr/lib/lua/luci/model/cbi/tproxy_manager/manage.lua` |
| Trial of the TPROXY settings | `/usr/libexec/tproxy-manager/safe-apply` |
| Copies of the previous settings during a trial | `/etc/tproxy-manager/.safe-apply` |
| Return of the settings after a restart during a trial | `/etc/init.d/tproxy-manager-recover` |
| Applying an engine config | `/usr/libexec/tproxy-manager/engine-apply` |
| Watchdog init.d | `/etc/init.d/tproxy-manager-watchdog` |
| Watchdog runtime | `/usr/bin/tproxy-manager-watchdog.sh` |
| Watchdog subscriptions | `/usr/bin/tproxy-manager-subscriptions.lua` |
| Xray version helper | `/usr/bin/tproxy-manager-xray-version.lua` |
| Mihomo version helper | `/usr/bin/tproxy-manager-mihomo-version.lua` |
| sing-box version helper | `/usr/bin/tproxy-manager-singbox-version.lua` |
| Watchdog libs | `/usr/libexec/tproxy-manager/watchdog/*` |
| History of checks for `the most stable` (RAM) | `/var/run/tproxy-manager.quality` |
| DPI bypass: results of checks (RAM) | `/tmp/tproxy-manager-dpi` |
| DPI bypass: working strategies and bindings | `/etc/tproxy-manager/dpi-strategies` |
| DPI bypass: the strategy of the working link | `/etc/tproxy-manager/dpi-live` |
| Resource routing: settings | `/etc/tproxy-manager/resources.json` |
| Resource routing: what is applied | `/etc/tproxy-manager/resources` |
| Resource routing: successful checks and hidden recommendations | `/etc/tproxy-manager/resources-notes.json` |
| Resource routing: commands and service | `/usr/libexec/tproxy-manager/resources`, `/etc/init.d/tproxy-manager-resources` |
| Resource routing: state and traffic (RAM) | `/var/run/tproxy-manager-resources` |
| Connection journal | `/usr/libexec/tproxy-manager/journal`, `/etc/init.d/tproxy-manager-journal` |
| Journal records (RAM) | `/var/run/tproxy-manager-journal` |
| Link converter | `/usr/bin/vless2json.sh` |
| Mihomo converter | `/usr/bin/proxy2mihomo.lua` |
| sing-box converter | `/usr/bin/proxy2singbox.lua` |
| GEO updater | `/usr/bin/tproxy-manager-geo-update.sh` |
| Verified GEO download | `/usr/libexec/tproxy-manager/geo-fetch` |
| Rule refresh on address changes | `/etc/hotplug.d/iface/95-tproxy-manager` |
| Main config | `/etc/config/tproxy-manager` |
| Watchdog links | `/etc/tproxy-manager/watchdog.links` |
| Link exit countries | `/etc/tproxy-manager/watchdog.countries` |
| Watchdog subscriptions DB | `/etc/tproxy-manager/watchdog-subscriptions.json` |
| Watchdog shared subscription profile | `/etc/tproxy-manager/watchdog-share.json` |
| GEO data directory | `/usr/share/tproxy-manager` |
| Xray configs | `/etc/xray` |
| Mihomo config fragments | `/etc/mihomo/tproxy-manager.d` |
| Mihomo managed config | `/etc/mihomo/tproxy-manager.yaml` |
| Mihomo managed provider | `/etc/mihomo/tproxy-manager-proxies.yaml` |
| sing-box config fragments | `/etc/sing-box/tproxy-manager.d` |
| sing-box managed outbounds | `/etc/sing-box/tproxy-manager.d/04-outbounds-managed.json` |

## Build

The project builds packages without the OpenWrt SDK. The repository keeps separate fast builders for `.ipk` and `.apk`.

Build only `.ipk`:

```sh
./scripts/build-ipk.sh pkg/tproxy-manager dist/24.10 2026.01.01-1 ./ipkg-build
```

Build only `.apk`:

```sh
./scripts/build-apk.sh pkg/tproxy-manager dist/25.12 2026.01.01-r1 ./.apk-tools/apk.static
```

Get `ipkg-build`:

```sh
curl -fsSL https://raw.githubusercontent.com/openwrt/openwrt/49e8f532989c342fff44c1c558f8182585673833/scripts/ipkg-build -o ipkg-build
echo "60714afe9b93fd0d3ecfd2fcef7839928b1a99e826ae30e2e3c0e24f1efde474  ipkg-build" | sha256sum -c -
chmod +x ipkg-build
```

Get `apk.static` (uses Docker and an `alpine:3.24.1` image pinned by digest):

```sh
./scripts/fetch-apk-static.sh ./.apk-tools/apk.static
```

The build also compiles the bundled Russian LuCI translation catalog into:

```txt
/usr/share/tproxy-manager/i18n/ru/tproxy-manager.tpm.lmo
```

## Tests

Static checks run on the developer machine:

```sh
bash scripts/smoke-local.sh
```

It covers Lua and shell syntax, shellcheck, the absence of hardcoded Russian strings in `usr/lib/lua/luci/**`, translation-catalog compilation, payload hygiene, JSON/JSONC template validity, and diff whitespace.

The functional suites need `nixio` and the LuCI Lua tree. They can run in an OpenWrt container (requires Linux x86_64, Docker and the `nft_tproxy` kernel module):

```sh
scripts/fetch-test-engines.sh .test-engines
ENGINES_DIR=.test-engines scripts/test-in-container.sh openwrt/rootfs:x86_64-24.10.8
ENGINES_DIR=.test-engines scripts/test-in-container.sh openwrt/rootfs:x86_64-25.12.7
```

The first script downloads pinned Xray, Mihomo and sing-box versions. GitHub Actions does the same for every pull request and for `main` (`.github/workflows/tests.yml`).

Reboots, power cuts, client traffic and the browser are checked on a disposable router in QEMU, started by hand: [tools/stand/README.md](tools/stand/README.md). The latest results: [docs/testing/release-blockers.md](docs/testing/release-blockers.md), measurements of speed: [docs/testing/performance-safe-apply.md](docs/testing/performance-safe-apply.md). All of them are in Russian.

On a real router, the runner stages the working tree into a separate directory and executes the suites against it, so the installed package is never overwritten:

```sh
scripts/test-on-device.sh root@192.168.1.1 -p 22
```

Suites in `tests/`:

| Suite | What it covers |
| --- | --- |
| `backup-cycle.lua` | the end-to-end export -> extract -> diff -> apply cycle, backup contents and allowed paths, directory-name entropy, absence of leaks |
| `backup-faults.lua` | a backup with unreadable settings, a subscription database of your own, one file for two options, names of days in the schedule, the GEO update script after a restore |
| `config-assembly.sh` | assembling fragment profiles and checking them with the real engines |
| `config-bootstrap.sh` | seeding the initial fragments, keeping an existing profile |
| `config-examples.sh` | the examples in `docs/config-examples`: roles, ports, engine checks |
| `connection-journal.lua` | the connection journal: filter validation, the `nft` rules, parsing of the trace and of the three engine logs, grouping |
| `engine-autostart.lua` | engine autostart: exactly one engine armed |
| `engine-cache-store.lua` | the store of downloaded engine versions |
| `engine-change.sh` | changing the Xray, Mihomo and sing-box version: the start check, keeping the earlier copy when something fails, the former version coming back, no space for a second binary, holding the Watchdog off, refusing a second change |
| `engine-probe-routing.sh` | how links are probed for each engine |
| `hardening-faults.sh` | bounded gzip decompression, list validators, raw-capture TTL, fail-closed sharing, private temp directories, the lifecycle lock |
| `carry-listeners.lua` | ports and access carried over from a single-file profile: YAML spellings, refusing unclear ones, removed sing-box fields |
| `managed-apply-atomic.sh` | validating the managed fragment before replacing it; the move from a single file: a copy of the profile, ports and access carried over; the previous file cannot be put back: its copy stays |
| `mihomo-proxy-names.sh` | unique names and value quoting for Mihomo |
| `outbound-templates.sh` | user outbound templates |
| `rollback-faults.lua` | the rollback subsystem: read, write and `chmod` faults, byte and mode restoration, abandoned copies, UCI staging |
| `stabilization.sh` | the sing-box migration, Watchdog state and rotation pause, engine restart verification, GEO downloads, the `refresh` command |
| `subscription-fetch.sh` | subscription downloads, including compressed and corrupt ones |
| `subscription-links-preserve.sh` | an update of subscriptions does not change local lines: the file is compared byte by byte for repeats, comments, LF and CRLF, exclusions, the timer, write errors, simultaneous work, lists of 500 and 1000 links and the database of an earlier version |
| `tproxy-state.sh` | the TPROXY delta model: fwmark normalisation, route-table numbers, desired vs recorded rule sets, telling our objects from foreign ones, what the rules need from the engine |
| `watchdog-subscriptions-only.sh` | the subscriptions-only mode: the active connection is neither probed nor switched |
| `proxy-protocols.sh` | VMess, Trojan, Shadowsocks, TUIC and AnyTLS links: parsing, generation and the full check through real engines and servers |
| `vless-transports.sh` | VLESS links over WebSocket, HTTPUpgrade, gRPC, XHTTP, TLS and with encryption: generation, traffic and the link written to `03_outbounds.json` |
| `xray-outbound-shape.sh` | the VLESS outbound form for Xray 25.1.30, 26.11.9 and 26.12.22, config conversion on update and rollback, the binary and the file coming back after an error or a failed Xray start |
| `config-loading.sh` | reading Watchdog and TPROXY settings in one request: values match `uci get`, including quotes, lists and line breaks |
| `hot-switch.sh` | changing the server without a restart, with the real engines, also between protocols and with the old `03_outbounds.json`: what happens to open connections, the fallback to a restart, the API not being reachable from the LAN |
| `engine-apply.sh` | the `Apply config` button: reading again or a restart, a rejected config, an engine that ends, a port that is gone or taken. The real engines with traffic are in `tools/stand/engine_apply.py` |
| `watchdog-ports.sh` | the ports of checks are not given to outgoing connections, entries of the user stay |
| `safe-apply.lua` | the trial of the TPROXY settings: a save is all or nothing, confirmation, rollback by time and with failed writes, killed processes, a restart and the start of TPROXY after a repeated rollback, the ports and addresses the engine listens on |
| `safe-apply-race.lua` | the executor and the confirmation reading the record of a trial at the same time, 50 cycles in a row |
| `safe-apply-resources.lua` | a trial together with resource routing: saved and working settings, losing parts during the trial, the process of the reserve, an incomplete switching off, switching off from the console |
| `safe-apply-network.sh` | the same steps with real rules: interception does not stop, the network is as before after a rollback, tables, rules and routes of other programs stay, an update from older versions. It changes the rules, so it runs only with `TPM_DISPOSABLE=1` |
| `subscription-links-owner.lua` | which of equal lines belongs to a subscription after changes in the editor and with the buttons, after equal blocks are deleted, after a change of the file past the page and in databases of earlier versions; 6000 random actions and 4000 random deletions are compared with a model |
| `watchdog-pagination.lua` | pages, order, filter and search in the link list, ticks on different pages, editing, deleting and moving one of equal links with the file compared byte by byte, an outdated page, a damaged subscription database |
| `translations.lua` | the package finds its texts in a catalog of its own, the journal gets its first data with the page |
| `watchdog-check-urls.sh` | several check addresses: link status, rotation order, behaviour when a check site is down, exit country and its priority |
| `watchdog-old-modes.sh` | the modes `ordered`, `random` and `fastest`: order of candidates, requests, the state that is written, the change of the server. The suite passes on 26.12.31 as well |
| `watchdog-quality.lua` | calculations of `the most stable`: rating, window, signs of getting worse, what forbids a change, the return, extra checks; 5000 random sequences are compared with a reference written separately |
| `watchdog-quality.sh` | the history of checks: what gets into it, another engine, other addresses or DPI strategy, a changed clock, damaged files, 1000 links |
| `watchdog-quality-switch.sh` | what follows from the history: order of a rotation, leaving a server that got worse, the pause, the return, a change called off or undone, the budget of checks, an interrupted change |
| `watchdog-quality-view.lua` | ratings, history and decisions on the page, checks of the settings, no secrets in the markup |
| `scan-progress.sh` | progress of a full check: the checker's counters and what LuCI shows, an interrupted check included |
| `watchdog-link-counts.lua` | link counts of a subscription by state |
| `watchdog-long-commands.lua` | a long Watchdog command does not hold the page and finishes in the background |
| `dpi-job.sh` | DPI bypass with stand-ins: the decisions of the comparison and of the search, the list of strategies, refusals, the life of a job and its cleaning |
| `dpi-outbound.sh` | DPI bypass: which links qualify, the test config on real Xray versions, the choice of marks and queue |
| `resource-routing.lua` | resource routing: the model and the lists, priorities, the rules of the router and of Xray, building, applying and rollback. Decisions are compared with a model written separately |
| `resource-stats.lua` | counting of traffic: every connection once, ways, the tunnel, windows of time, limits |
| `resource-recovery.lua` | going to the reserve and back: thresholds, pauses, a stop of the handler, clock changes, the limit of requests |
| `resource-files.lua` | the files of resource routing: reading the settings and refusals of the console, switching off, removing the package, another engine with failed writes, the reserve after a restart of Xray, rules that could not be written, requests of the page |
| `dpi-stand.sh` | DPI bypass with the real `nfqws2`, Xray and NFQUEUE: checks and the working traffic. Needs an OpenWrt virtual machine, the packages are listed at the top of the file; skipped in a container |

The suites work inside their own temp directories and leave the package configuration alone. Two exceptions:

- `hardening-faults.sh` calls the real `tproxy-manager.sh start`, which applies the TPROXY rules. If interception was off on the router, run `/etc/init.d/tproxy-manager stop` afterwards;
- `backup-cycle.lua` applies a backup of the router's own current configuration, writing back identical bytes, and skips that step if the diff is non-empty.

## Post-Install Recommendations

### Update GEO databases

Open the GEO Updates tab and run `Update all`, or use:

```sh
/usr/bin/tproxy-manager-geo-update.sh run
```

Then configure your proxy daemon to use `/usr/share/tproxy-manager/`.

### Enable Watchdog gradually

Start with:

1. Add proxy links or a Happ subscription.
2. Run `Check all links`.
3. Apply one known-good link.
4. Enable Watchdog service.
5. Enable background checks if `fastest` or `the most stable` is used.

### Run optional tuning scripts

The package includes:

```sh
/usr/bin/optimize-sysctl.sh
/usr/bin/setup-bbr.sh
```

`postinst` runs them on the first install only and does not fail the installation if they cannot apply every setting. If you delete the files they created, a package upgrade does not bring them back. After kernel upgrades, firmware changes, or manual sysctl edits, you can run them again:

```sh
/usr/bin/optimize-sysctl.sh
/usr/bin/setup-bbr.sh
```

`optimize-sysctl.sh` writes supported values to `/etc/sysctl.d/66-tproxy-manager.conf`.  
`setup-bbr.sh` enables TCP BBR when the kernel and `kmod-tcp-bbr` support it.

### Protect DNS from leaks

To avoid exposing DNS queries through the ISP resolver, install HTTPS DNS proxy packages:

```sh
opkg update
opkg install https-dns-proxy luci-app-https-dns-proxy luci-i18n-https-dns-proxy-ru
```

On OpenWrt 25.12:

```sh
apk update
apk add https-dns-proxy luci-app-https-dns-proxy luci-i18n-https-dns-proxy-ru
```

After installation, configure a DNS-over-HTTPS provider in LuCI and make sure LAN clients use the router as their DNS server.

## Diagnostics

Main service:

```sh
/etc/init.d/tproxy-manager status
/etc/init.d/tproxy-manager diag
logread | grep -i tproxy
```

To see where a client's traffic goes, use the [`Connection journal`](#connection-journal) tab.

Watchdog:

```sh
/usr/bin/tproxy-manager-watchdog.sh status
/usr/bin/tproxy-manager-watchdog.sh check-all
/usr/bin/tproxy-manager-watchdog.sh quality-status [<line_hash>]   # the rating of the working or of the given link
/usr/bin/tproxy-manager-watchdog.sh quality-explain                # the last decision and the journal
/usr/bin/tproxy-manager-watchdog.sh quality-clear                  # forget the checks and the ratings
logread | grep -i watchdog
```

Package files:

```sh
opkg files tproxy-manager
apk info -L tproxy-manager
```
