<p align="right"><a href="README.md">简体中文</a> · <b>English</b></p>

<p align="center">
  <img src="docs/logo.png" width="140" alt="TinyLane">
</p>

<h1 align="center">TinyLane</h1>

<p align="center"><b>Whole-home transparent proxy for low-RAM routers · single binary, install and go</b></p>

<p align="center"><i>Built for 128–256 MB routers: trimmed sing-box core + supervisor daemon + mobile web panel in one executable.</i></p>

<p align="center">
  <a href="../../releases"><img src="https://img.shields.io/github/v/release/sprigly/tinylane?label=release&color=0a84ff" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-34c759" alt="license"></a>
  <img src="https://img.shields.io/badge/OpenWrt-25.12-00b5e2?logo=openwrt&logoColor=white" alt="OpenWrt">
  <img src="https://img.shields.io/badge/arch-arm64-5856d6" alt="arch">
  <img src="https://img.shields.io/badge/sing--box-1.14.4-ff9500" alt="sing-box">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/changelog-updates-ff6b35" alt="changelog"></a>
</p>

<p align="center">
  <a href="#designed-for-minimal-memory">Minimal Memory</a> ·
  <a href="#features">Features</a> ·
  <a href="#stability-security--updates">Stability &amp; Security</a> ·
  <a href="#install--first-boot">Install</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#known-limitations">Limitations</a> ·
  <a href="#building--reproducible-releases">Building</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center"><img src="docs/screenshots/preview-1.png" width="720" alt="Overview · Nodes · Devices"></p>

<details>
<summary>More screenshots (Subscriptions · Rules · Settings)</summary>
<p align="center"><img src="docs/screenshots/preview-2.png" width="720" alt="Subscriptions · Rules · Settings"></p>
</details>

<p align="center"><sub>Screenshots use demo data. The panel UI is currently Chinese only.</sub></p>

> **Who it's for**: Your router only has 128–256 MB of RAM where heavier proxy stacks struggle; you want every home device (TVs, consoles, phones, guests) routed automatically without per-device apps, while checking line health, devices and connections right from your phone.

---

## Designed for Minimal Memory

The author runs TinyLane daily on a **Xiaomi AX3000T (OpenWrt 25.12, 256 MB RAM)**. Under normal home load, observed resident memory is roughly **~35 MB for the proxy core and 20–28 MB for the daemon/panel, leaving 77–93 MB of RAM available** (observations from one home router; high-concurrency peak stress tests and side-by-side OpenClash benchmarks have not been run yet).

Key architectural choices to stay lean on small routers:

| Area | Design |
|---|---|
| **Trimmed core** | Statically links sing-box 1.14.4 with a minimal protocol registry ([`src/include/registry.go`](src/include/registry.go)) to cut binary size and memory footprint |
| **Kernel-level China bypass** | In rule mode, `geoip-cn.srs` is compiled into an nftables `@cn4` set so mainland China IP traffic forwards directly in the kernel without entering sing-box |
| **Two processes + soft memory limits** | Core and daemon run separately; core defaults to a 40 MB Go `GOMEMLIMIT` (hot-tunable 30–120 MB in the panel without restarting) and daemon is capped at 24 MB; `oom_score_adj` (`-800` core / `-500` daemon) protects networking first under pressure |
| **Embedded zero-CDN panel** | Mobile-first iOS-style web UI (~52 KB gzipped), embedded directly inside the binary with no external assets |
| **Zero-flash-wear telemetry** | Live connections, 24 h history, per-device traffic counters and 48 h memory/latency charts live strictly in RAM (tmpfs / ring buffers); speed tests are refused when available RAM is below 40 MB |

---

## Features

### 1. Routing Modes & Rule Engine

- **Three modes**: switch **Rule (default)** / **Global proxy** / **Global direct** from the top bar; turning off "Enable proxy" sends all devices direct immediately while keeping the router and panel reachable.
- **Custom rules**: match by domain, suffix, keyword, regex, IP CIDR, port or source IP; route to any group, node, direct or block. Drag to reorder priority; "Pinned" rules remain active even in global proxy or per-device global mode.
- **Built-in & remote rule sets**: auto-updated `geosite-cn.srs` / `geoip-cn.srs` plus custom `.srs` or sing-box source `.json` rule sets validated by sing-box's own parser before loading (scheduled updates run 04:00–06:00).
- **Quick rules & import**: tap any domain in live/history connections to add a direct or group rule; import Clash rule lines, plain domain lists or a full config with preview before applying.

### 2. Subscriptions, Nodes & Fast Failover

- **Multi-format subscriptions**: supports Clash / mihomo YAML, sing-box JSON, Base64 and plain share links across **Hysteria2 (with auto MTU fix), VLESS (Reality / WS / gRPC / HTTPUpgrade), VMess, Trojan, Shadowsocks (obfs / v2ray-plugin), TUIC and AnyTLS**. Shows added / removed / changed diffs before applying, filters fake "info" entries (traffic/expiry) by keyword, and preserves manual nodes.
- **Automatic exit detection**: probes each newly imported node's actual exit IP, region and ASN/org once and caches it by outbound fingerprint.
- **Dynamic groups**: each group is **hand-picked nodes (priority order) + auto-include name filter − exclude filter**, recomputed automatically whenever subscriptions update.
- **Watchdog + fast failover**:
  - Periodically tests both latency and small download/upload throughput; switches back automatically when a higher-priority node recovers and passes throughput checks; manual selection pauses auto-switching (default 60 min).
  - **Fast failover**: a single probe failure enters fast retesting (default every 15 s; fails over immediately if >50% fail within 30 s). Batches of QUIC/handshake timeout errors in core logs also trigger immediate retesting. Backup nodes are probed alongside the active node, with a 5-minute cooldown before switching back.
  - **Uplink outage detection**: when every tested node fails, TinyLane checks domestic direct connectivity first so ISP outages won't cause pointless failover flapping.
- **Per-group kill switch**: drops traffic instead of leaking direct when all nodes in a strict group are down.

### 3. Per-Device Control

- **Three-state presence & stale-connection cleanup**: combines `hostapd`, `ip neigh`, DHCP leases and outbound traffic to classify devices as **online / sleeping / offline**, avoiding false "online" states from sleeping laptops (e.g. Mac Power Nap) and closing orphaned connections after 2 minutes offline. Displays Wi‑Fi band, signal strength and today's total traffic (direct bypass traffic included).
- **Per-device modes** (static DHCP lease recommended):
  - `Follow global` / `Global proxy` / `Global direct`;
  - **China direct, abroad via group**: keeps China sites and IPs on kernel-direct while routing foreign traffic through a chosen group (e.g. phone via US group, laptop via JP group);
  - **Everything via group (China included)**.
  - Custom rules still take priority over device modes.
- **Guest & access controls**: mark devices as guest (direct only), optionally treat newly discovered devices as guests, block by MAC (drop all packets at firewall), or kick Wi‑Fi clients (once or ban for 5 min / 1 h / 24 h) with safeguards against locking out your own current device.

### 4. Connection Visibility & Charts

- **Live connections & 24 h history**: filter by device or search globally, pause scrolling, or switch to an auto-grouped app view. Even firewall-bypassed "kernel direct" connections are labeled with their domain via a one-line read-only DNS answer hook + `nf_conntrack` scanner.
- **Interactive overview charts**: live throughput graph plus a **48-hour core memory & node latency chart** (with backup latency, failover markers and failure ticks); touch-and-hold or hover to inspect any minute without blocking page scrolling.

### 5. Optional Network Features

- **Smart shaping (cake-autorate)**: enables CAKE on WAN with [cake-autorate](https://github.com/lynxthecat/cake-autorate) to keep gaming and calls smooth under heavy downloads, complete with a memory-guarded built-in speed test to pre-fill suggested rates (leave off on unstable/shared links).
- **Guest Wi‑Fi**: one-click isolated SSID on bridge `br-tlguest` and dedicated firewall zone (WAN + DHCP/DNS only, isolated from LAN and peer guests, naturally bypassing the proxy). Automatically verifies main Wi‑Fi and management link reachability after reload and rolls back on failure.

---

## Stability, Security & Updates

- **Crash self-protection**: if the core crashes 3 times within 2 minutes, transparent proxying and DNS takeover are withdrawn so the home network stays online direct; proxying resumes automatically once the core stays healthy for 60 seconds.
- **Unbreakable management bypass**: router-local traffic never enters TProxy; remote management subnets (such as WireGuard) can be baked into the binary at build time via `TL_BUILTIN_BYPASS` so no config edit can remove them.
- **Safe trial run**: `tinylane-safe-apply 5` rolls back to plain routing if not confirmed within 5 minutes, and disables autostart during the trial window (restored on `confirm`) so even a reboot returns safely to plain routing.
- **Guarded raw JSON editor**: advanced mode masks secrets, validates with line-numbered errors, protects pinned rules and management bypasses, and auto-rolls back if not confirmed within 90 seconds.
- **Hardened panel auth (no extra password to manage)**:
  - Binds to LAN IPs only (`0.0.0.0` is rejected); accessible at `http://<router IP>:9999` or via LuCI **Services → TinyLane**;
  - Automatic SSO when signed into LuCI (verified via `ubus session access`), with fallback login against the router's `/etc/shadow` `root` password (pure-Go `crypt(3)`, storing no separate password hash);
  - Rate-limited login, HttpOnly + `SameSite=Strict` cookies, `X-TL` header and same-origin checks on all mutating endpoints.
- **Signed OTA updates with 3-minute self-check & rollback** (0.4.5+):
  - Checks GitHub stable releases daily; supports update now, schedule for 4:00 AM, later, or skip version (auto-update is off by default and only installs stable tags at 4:00 AM);
  - Checks flash and RAM budgets upfront (requires available RAM ≥ package + 40 MB), verifies the Ed25519 signature (`SHA256SUMS-arm64.txt.sig`) against the embedded public key, and checks both SHA256 and ELF architecture before swapping;
  - Backs up the previous binary and config (prefers flash `/etc/tinylane/prev`; falls back to RAM and skips auto-update if flash is tight), runs the helper outside procd's cgroup, and runs a **3-minute, 5-point self-check** (core, panel, domestic site, proxied site, `wg0` handshake) — rolling back automatically on failure or deadman timeout while preserving panel login sessions across restart.

---

## Install & First Boot

> Prebuilt binaries are currently `linux/arm64` only (tested on Xiaomi AX3000T / OpenWrt 25.12). Build from source for other architectures.

### 1. Install dependencies

```sh
apk add kmod-nft-tproxy dnsmasq-full curl ca-bundle
# Optional (only needed for cake-autorate smart shaping):
apk add kmod-sched-cake kmod-ifb tc-tiny fping
```

### 2. Deploy binary and support files

1. Download `tinylane-<version>-linux-arm64` (or decompress the `.gz`) from [Releases](../../releases), place it at `/usr/bin/tinylane`, and make it executable:
   ```sh
   chmod +x /usr/bin/tinylane
   ```
2. Copy everything under `files/` to the matching paths on your router (init script `/etc/init.d/tinylane`, `/usr/libexec/tinylane/*`, `/usr/sbin/tinylane-safe-apply`, LuCI menu and `cake-autorate`).

### 3. Create initial config

Choose either option and save to `/etc/tinylane/tinylane.json`:

- **Option A (recommended — boot straight into the panel and add subscriptions there)**: use this minimal empty config (`"filter": "/.*/"` lets the main group start cleanly with zero nodes and automatically pick up nodes as soon as you import a subscription):
  ```json
  {
    "enabled": true,
    "mode": "rule",
    "main_group": "主线路",
    "lan": { "iface": "br-lan", "cidr": ["192.168.1.0/24"] },
    "nodes": [],
    "groups": [
      { "name": "主线路", "type": "failover", "members": [], "filter": "/.*/" }
    ]
  }
  ```
- **Option B (full example)**: copy `files/etc/tinylane/tinylane.json.example` to `/etc/tinylane/tinylane.json` and fill in your nodes (or boot with the placeholder nodes first and replace them in the panel).

> Make sure `lan.cidr` matches your router's LAN subnet, and add any remote management CIDRs (e.g. WireGuard) to `always_bypass.cidr`.

### 4. Safe trial run

```sh
/etc/init.d/tinylane enable
tinylane-safe-apply 5        # starts with 5-minute auto-rollback (autostart paused during trial)
```

Open `http://<router IP>:9999` (or LuCI **Services → TinyLane**, sign in with the router's `root` password). Once everything works, confirm:

```sh
tinylane-safe-apply confirm  # cancels rollback and restores autostart
```

### 5. Updating & uninstalling

- **Updating (0.4.5+)**: open panel → Rules & Settings → Settings → **Update** → Check for updates → Update now (upgrading from 0.4.4 or earlier requires replacing `/usr/bin/tinylane` manually once).
- **Uninstalling**:
  ```sh
  /etc/init.d/tinylane disable && /etc/init.d/tinylane stop
  rm -rf /usr/bin/tinylane /etc/tinylane /usr/libexec/tinylane /usr/sbin/tinylane-safe-apply \
         /etc/init.d/tinylane /etc/init.d/cake-autorate /usr/share/cake-autorate \
         /usr/share/luci/menu.d/luci-app-tinylane.json \
         /usr/share/rpcd/acl.d/luci-app-tinylane.json \
         /www/luci-static/resources/view/tinylane.js
  ```
  The router automatically reverts to plain routing and fallback DNS.

---

## Commands

```sh
tinylane mode [rule|global|direct]                                    # show or hot-switch mode
tinylane select <group> [node]                                        # show or switch active node
tinylane conns [keyword]                                              # inspect live connections
tinylane members                                                      # print effective group members
tinylane check -c /var/run/tinylane/config.json                       # validate generated sing-box config
tinylane gen -i /etc/tinylane/tinylane.json -o sb.json --nft t.nft    # generate config & nft without starting
tinylane update-rules --force                                         # force-update built-in China rule sets
tinylane version                                                      # show TinyLane & sing-box versions
```

---

## Known Limitations

- **No IPv6 proxying yet**: IPv6 traffic bypasses TinyLane and DNS returns empty `AAAA` answers.
- **In-memory telemetry only**: connection history, device activity and 48 h charts clear on reboot (by design, to avoid flash wear).
- **Limited benchmark scope**: memory figures are single-router observations under normal home usage; sustained high-concurrency peak loads and OpenClash head-to-head tests have not been measured yet.
- **Architecture & UI language**: prebuilt releases target `linux/arm64` only, and the panel UI is currently Chinese only.
- **Safe trial timer caveat**: `tinylane-safe-apply` relies on a regular background process; if the router freezes completely without rebooting, timed rollback is not guaranteed.

---

## Building & Reproducible Releases

Requires **Go 1.25+** (official releases pin **Go 1.27.4**) and **sing-box `v1.14.4`** source. Build tags: `with_quic,with_clash_api,with_gvisor,with_utls`.

### Standard build

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
SB=/tmp/sing-box OUT=out/tinylane-linux-arm64 GOARCH=arm64 sh build.sh

# Optional: bake remote management CIDRs into the binary (comma-separated, unremovable via config)
TL_BUILTIN_BYPASS=203.0.113.10/32,10.0.0.0/24 SB=/tmp/sing-box GOARCH=arm64 sh build.sh
```

### Verifying reproducible builds

Official releases are built with Go `1.27.4`, `CGO_ENABLED=0 -trimpath -buildvcs=false` and fixed `-ldflags`, with dependencies pinned by sing-box's `go.sum`. Anyone can reproduce a byte-identical binary and check it against the signed manifest:

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
V=0.4.6; mkdir -p dist
TL_RELEASE=1 SB=/tmp/sing-box OUT=dist/tinylane-$V-linux-arm64 GOARCH=arm64 sh build.sh
gzip -9 -n -k dist/tinylane-$V-linux-arm64
(cd dist && sha256sum tinylane-* | diff - ../release-sigs/v$V/SHA256SUMS-arm64.txt && echo identical)
```

`release-sigs/v<version>/` holds the author's offline-signed `SHA256SUMS` and `.sig` (the signing key never touches GitHub or Actions Secrets). On release publication, [`.github/workflows/release.yml`](.github/workflows/release.yml) rebuilds the binary and aborts unless the hashes match the pre-signed manifest byte-for-byte and pass public-key verification.

---

## Layout

| Path | Contents |
|---|---|
| `src/cmd/tinylane/` | Main Go source (copied into `cmd/tinylane` inside the sing-box tree at build time) |
| `src/include/` | Trimmed protocol registry (registers only needed protocols to minimize size & RAM) |
| `src/patch/` | One-line read-only sing-box patch (DNS answer tap for labeling kernel-direct flows) |
| `web/` | Mobile panel source; `assemble.py` bundles and gzips it into the binary |
| `files/` | Router files: init scripts, nftables / SQM / guest Wi‑Fi scripts, safe-apply, LuCI menu, example config |
| `release-sigs/` | Offline-signed `SHA256SUMS` and Ed25519 `.sig` manifests per release |
| `test/` | Integration & screenshot test scripts |
| `docs/` | Logo and preview screenshots |

---

## Credits & License

- [sing-box](https://github.com/SagerNet/sing-box) (GPL-3.0-or-later): proxy core. Statically linked, so TinyLane is distributed under **GPL-3.0-or-later** (see [`LICENSE`](LICENSE)).
- [cake-autorate](https://github.com/lynxthecat/cake-autorate) (GPL-2.0, see `files/usr/share/cake-autorate/LICENCE.md`).
- Panel design rules and system colors follow [gotired/apple-design-skills](https://github.com/gotired/apple-design-skills) (no code copied). Not affiliated with Apple Inc.
- TinyLane is an independent open-source project and is not affiliated with or endorsed by sing-box.
