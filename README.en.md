<div align="right">
  <a href="README.md">简体中文</a> &nbsp;|&nbsp; <b>English</b>
</div>

<br />

<div align="center">
  <img src="docs/logo.png" width="116" alt="TinyLane Logo" />
  <h1>TinyLane</h1>
  <p><b>Whole-home transparent proxy for 128–256 MB OpenWrt routers</b></p>
  <p>One binary = trimmed sing-box core + supervisor daemon + 52 KB mobile web panel</p>

  <p>
    <a href="https://github.com/sprigly/tinylane/releases">
      <img src="https://img.shields.io/github/v/release/sprigly/tinylane?style=flat-square&label=Release&color=0A84FF" alt="Release" />
    </a>
    <a href="https://github.com/sprigly/tinylane/actions/workflows/ci.yml">
      <img src="https://img.shields.io/github/actions/workflow/status/sprigly/tinylane/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" />
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/badge/License-GPL--3.0-34C759?style=flat-square" alt="License" />
    </a>
    <img src="https://img.shields.io/badge/OpenWrt-25.12-00B5E2?style=flat-square&logo=openwrt&logoColor=white" alt="OpenWrt" />
    <img src="https://img.shields.io/badge/Arch-linux%2Farm64-5856D6?style=flat-square" alt="Arch" />
    <img src="https://img.shields.io/badge/sing--box-1.14.4-FF9500?style=flat-square" alt="sing-box" />
  </p>

  <p>
    <a href="#highlights">Highlights</a> &nbsp;·&nbsp;
    <a href="#architecture--minimal-memory">Architecture</a> &nbsp;·&nbsp;
    <a href="#features">Features</a> &nbsp;·&nbsp;
    <a href="#quick-install">Quick Install</a> &nbsp;·&nbsp;
    <a href="#building">Building</a> &nbsp;·&nbsp;
    <a href="CHANGELOG.md">Changelog</a>
  </p>
</div>

<br />

<div align="center">
  <img src="docs/screenshots/preview-1.png" width="760" alt="Overview · Nodes · Devices" />
  <br />
  <sub>Overview charts · Nodes &amp; failover · Per-device controls (demo data; panel UI is currently Chinese only)</sub>
</div>

<br />

<details>
  <summary><b>More screenshots (Subscriptions · Rules · Settings)</b></summary>
  <p align="center">
    <br />
    <img src="docs/screenshots/preview-2.png" width="760" alt="Subscriptions · Rules · Settings" />
  </p>
</details>

<br />

---

## Highlights

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🪶 Built for Minimal RAM</h3>
      Trimmed protocol registry + kernel-level China IP bypass + Go <code>GOMEMLIMIT</code> soft caps.<br />
      Observed on Xiaomi AX3000T (256 MB): core <b>~35 MB</b>, panel daemon <b>20–28 MB</b>, free RAM <b>77–93 MB</b>.
    </td>
    <td width="50%" valign="top">
      <h3>⚡ Fast Failover Without Flapping</h3>
      Dual latency + throughput watchdog with <b>15 s fast retesting</b>, core timeout-burst triggers, ISP outage detection, and per-group <b>kill switch</b>.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ Lockout-Proof Safety Net</h3>
      Two-process isolation with automatic direct fallback on repeated crashes, compile-time baked management bypasses, <b>5-min safe trial run</b>, and <b>90-sec raw editor rollback</b>.
    </td>
    <td width="50%" valign="top">
      <h3>🔄 Signed Self-Checking OTA</h3>
      Reproducible builds + offline Ed25519 signatures. One-tap updates back up the previous binary &amp; config, run a <b>3-min, 5-point self-check</b> (incl. <code>wg0</code>), and roll back automatically on failure.
    </td>
  </tr>
</table>

> [!NOTE]
> Memory readings come from the author's daily home usage on one Xiaomi AX3000T (OpenWrt 25.12, 256 MB RAM). Sustained high-concurrency stress tests and side-by-side OpenClash benchmarks have not been run yet.

---

## Architecture & Minimal Memory

```mermaid
flowchart LR
  LAN["LAN Devices<br/>Phones / Laptops / TVs / Guests"] --> NFT["nftables (prerouting)"]
  NFT -- "China IPs (@cn4) / Mgmt / Guests" --> DIRECT["Kernel Direct Forward<br/>Bypasses proxy core"]
  NFT -- "Other Traffic (TProxy)" --> CORE["Trimmed sing-box Core<br/>GOMEMLIMIT 40 MB · OOM -800"]
  CORE -. "DNS tap / clash_api" .-> DAEMON["TinyLane Daemon<br/>52 KB UI · Watchdog · conntrack · OTA<br/>GOMEMLIMIT 24 MB · OOM -500"]
  DIRECT -. "nf_conntrack polling" .-> DAEMON
```

| Optimization | How it works |
| :--- | :--- |
| **Trimmed binary** | [`src/include/registry.go`](src/include/registry.go) registers only needed protocols to minimize size & RAM |
| **Zero-core overhead for CN** | In rule mode, `geoip-cn.srs` compiles into nftables `@cn4` so domestic flows skip sing-box entirely |
| **Two processes + soft caps** | Core defaults to 40 MB `GOMEMLIMIT` (hot-tunable 30–120 MB without restart), daemon 24 MB; refuses speed tests when free RAM < 40 MB |
| **Zero flash wear** | Live connections, 24 h history, device traffic and 48 h memory/latency charts stay strictly in RAM / tmpfs ring buffers |
| **Zero-CDN embedded UI** | Mobile-first HTML/CSS/JS + icons gzip down to **~52 KB**, embedded directly inside the binary |

---

## Features

### 1. Routing & Per-Device Modes

**Global modes** (hot-switch from the top bar):

| Mode | Behavior |
| :--- | :--- |
| **Rule** *(default)* | China sites & IPs go kernel-direct; everything else follows rules |
| **Global proxy** | All traffic via main group, except `Pinned` rules |
| **Global direct** | Proxy idle; behaves like a plain router |
| **Proxy switch off** | Withdraws TProxy & DNS takeover while the panel stays reachable |

**Per-device modes** (static DHCP lease recommended; custom rules always take priority):

| Device Mode | Behavior |
| :--- | :--- |
| **Follow global** | Follows the global mode above |
| **CN direct · abroad via group** | China stays kernel-direct; foreign traffic routes to a chosen group (e.g. phone → US, laptop → JP) |
| **All via group (incl. CN)** | All traffic from this device uses the chosen group |
| **Global proxy / direct** | Force main group or force direct |
| **Guest** | Direct only; optional "treat new devices as guests" |

### 2. Full Capability Matrix

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>🌐 Subscriptions, Nodes &amp; Groups</h4>
      <ul>
        <li><b>Protocols</b>: <code>Hysteria2</code> (auto MTU fix), <code>VLESS</code> (Reality / WS / gRPC / HTTPUpgrade), <code>VMess</code>, <code>Trojan</code>, <code>Shadowsocks</code>, <code>TUIC</code>, <code>AnyTLS</code></li>
        <li><b>Subscriptions</b>: Clash / mihomo YAML, sing-box JSON, Base64 / plain links; previews diffs before applying, filters fake traffic/expiry entries, preserves manual nodes</li>
        <li><b>Dynamic groups</b>: hand-picked priority + auto-include filter − exclude filter, recomputed on every update</li>
        <li><b>Auto exit detection</b>: probes actual exit IP, country and ASN/org once per new node</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🧭 Rules &amp; Full Visibility</h4>
      <ul>
        <li><b>Custom rules</b>: match domain, suffix, keyword, regex, IP CIDR, port or source IP; drag to reorder and mark <code>Pinned</code></li>
        <li><b>Remote rule sets</b>: <code>.srs</code> and sing-box <code>.json</code> validated by sing-box's own parser, updated 04:00–06:00</li>
        <li><b>Quick rules &amp; import</b>: one-tap rule from connection logs; import Clash rule lines, domain lists or full configs</li>
        <li><b>Telemetry &amp; charts</b>: live flows, 24 h history, app grouping, DNS-labeled kernel-direct flows, and interactive <b>48 h memory &amp; latency charts</b></li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>📱 Devices &amp; Optional Enhancements</h4>
      <ul>
        <li><b>3-state presence</b>: combines <code>hostapd</code>, <code>ip neigh</code>, DHCP leases &amp; outbound bytes to separate <b>online / sleeping / offline</b> and clean stale connections</li>
        <li><b>Controls</b>: Wi‑Fi band/signal and today's total traffic (direct included); MAC block and Wi‑Fi kick (ban 5m / 1h / 24h) with self-lockout protection</li>
        <li><b>Smart shaping (optional)</b>: WAN CAKE + <a href="https://github.com/lynxthecat/cake-autorate">cake-autorate</a> with memory-guarded speed test</li>
        <li><b>Guest Wi‑Fi (optional)</b>: isolated SSID &amp; bridge with LAN/peer isolation, naturally direct; rolls back if main Wi‑Fi or management ping fails</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🔐 Security &amp; Reliability</h4>
      <ul>
        <li><b>No extra password</b>: binds LAN IPs only (rejects <code>0.0.0.0</code>); LuCI SSO via <code>ubus</code> plus fallback login against router <code>/etc/shadow</code> <code>root</code> password</li>
        <li><b>Hardened Web API</b>: login rate-limiting, HttpOnly + <code>SameSite=Strict</code> cookies, <code>X-TL</code> header &amp; same-origin enforcement</li>
        <li><b>Safe trial run</b>: <code>tinylane-safe-apply</code> pauses autostart during trial so timeout or reboot returns safely to plain routing</li>
        <li><b>Signed OTA</b>: stable releases only (auto-update off by default), checks RAM &amp; flash budgets first, preserves panel sessions across restart</li>
      </ul>
    </td>
  </tr>
</table>

---

## Quick Install

> [!IMPORTANT]
> Prebuilt binaries are currently `linux/arm64` only (tested on Xiaomi AX3000T / OpenWrt 25.12). See [Building](#building) for other architectures.

### Step 1: Install dependencies

```sh
apk add kmod-nft-tproxy dnsmasq-full curl ca-bundle

# Optional: only required if you enable cake-autorate smart shaping
apk add kmod-sched-cake kmod-ifb tc-tiny fping
```

### Step 2: Deploy binary & support files

1. Download `tinylane-<version>-linux-arm64` (or decompress `.gz`) from [Releases](https://github.com/sprigly/tinylane/releases), place at `/usr/bin/tinylane`, and make executable:
   ```sh
   chmod +x /usr/bin/tinylane
   ```
2. Copy everything under [`files/`](files) to the matching paths on your router (init scripts, firewall / SQM / guest Wi‑Fi scripts, `tinylane-safe-apply`, LuCI menu, etc.).

### Step 3: Create initial config

Save this **minimal empty config** to `/etc/tinylane/tinylane.json` (adjust `lan.cidr` to match your LAN; `"filter": "/.*/"` lets the main group boot cleanly and auto-pick up nodes once you add a subscription in the panel):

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

> Or start from [`files/etc/tinylane/tinylane.json.example`](files/etc/tinylane/tinylane.json.example). Add remote management CIDRs (e.g. WireGuard) to `always_bypass.cidr`.

### Step 4: Safe trial run & confirm

```sh
/etc/init.d/tinylane enable
tinylane-safe-apply 5        # starts with 5-minute auto-rollback (autostart paused during trial)
```

Open `http://<router IP>:9999` (or LuCI **Services → TinyLane**, sign in with the router's `root` password). Once verified:

```sh
tinylane-safe-apply confirm  # cancels rollback and restores autostart
```

> [!TIP]
> **Future updates (0.4.5+)**: go to panel **Rules & Settings → Settings → Update → Check for updates**, then tap Update now for signed installation with 3-minute self-check and auto-rollback (upgrading from 0.4.4 or earlier requires replacing `/usr/bin/tinylane` manually once).

<details>
<summary><b>📦 CLI Commands &amp; Full Uninstall</b></summary>

#### Commands

```sh
tinylane mode [rule|global|direct]                                    # show / hot-switch mode
tinylane select <group> [node]                                        # show / switch active node
tinylane conns [keyword]                                              # inspect live connections
tinylane members                                                      # print effective group members
tinylane check -c /var/run/tinylane/config.json                       # validate generated core config
tinylane gen -i /etc/tinylane/tinylane.json -o sb.json --nft t.nft    # generate config & nft without starting
tinylane update-rules --force                                         # force-update China rule sets
tinylane version                                                      # show version info
```

#### Uninstall

```sh
/etc/init.d/tinylane disable && /etc/init.d/tinylane stop
rm -rf /usr/bin/tinylane /etc/tinylane /usr/libexec/tinylane /usr/sbin/tinylane-safe-apply \
       /etc/init.d/tinylane /etc/init.d/cake-autorate /usr/share/cake-autorate \
       /usr/share/luci/menu.d/luci-app-tinylane.json \
       /usr/share/rpcd/acl.d/luci-app-tinylane.json \
       /www/luci-static/resources/view/tinylane.js
```

The router returns cleanly to plain routing and default DNS.

</details>

---

## Building

Requires **Go 1.25+** (official releases pin **Go 1.27.4**) and **sing-box `v1.14.4`** source. Build tags: `with_quic,with_clash_api,with_gvisor,with_utls`.

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
SB=/tmp/sing-box OUT=out/tinylane-linux-arm64 GOARCH=arm64 sh build.sh

# Optional: bake management CIDRs into the binary (comma-separated, unremovable via config)
TL_BUILTIN_BYPASS=203.0.113.10/32,10.0.0.0/24 SB=/tmp/sing-box GOARCH=arm64 sh build.sh
```

<details>
<summary><b>🔍 Reproducible Build Verification &amp; Repo Layout</b></summary>

#### Reproducible builds

Official releases use Go `1.27.4`, `CGO_ENABLED=0 -trimpath -buildvcs=false` and fixed `-ldflags`. Anyone can reproduce byte-identical binaries and verify against the offline-signed manifests in [`release-sigs/`](release-sigs) (the signing key never touches GitHub or Actions Secrets):

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
V=0.4.6; mkdir -p dist
TL_RELEASE=1 SB=/tmp/sing-box OUT=dist/tinylane-$V-linux-arm64 GOARCH=arm64 sh build.sh
gzip -9 -n -k dist/tinylane-$V-linux-arm64
(cd dist && sha256sum tinylane-* | diff - ../release-sigs/v$V/SHA256SUMS-arm64.txt && echo identical)
```

#### Repository layout

| Path | Contents |
| :--- | :--- |
| `src/cmd/tinylane/` | Main Go source (synced into sing-box `cmd/tinylane` on build) |
| `src/include/` | Trimmed protocol registry (size & RAM optimization) |
| `src/patch/` | One-line read-only sing-box DNS answer hook |
| `web/` | Mobile panel source bundled & gzipped via `assemble.py` |
| `files/` | OpenWrt init / nft / SQM / guest Wi‑Fi scripts, LuCI menu & example config |
| `release-sigs/` | Offline-signed `SHA256SUMS` & Ed25519 `.sig` per release |
| `test/` | Integration & screenshot test scripts |
| `docs/` | Logo & screenshots |

</details>

---

## Known Limitations

- **No IPv6 proxying yet**: IPv6 bypasses TinyLane and DNS returns empty `AAAA` answers.
- **In-memory telemetry only**: connection history, device activity and 48 h charts clear on reboot (zero flash wear).
- **Prebuilt target & UI language**: prebuilt releases are `linux/arm64` only; panel UI is currently Chinese only.
- **Safe trial timer**: `tinylane-safe-apply` runs as a regular background process; timed rollback is not guaranteed if the router hangs completely without rebooting.

---

## Credits & License

- [sing-box](https://github.com/SagerNet/sing-box) (GPL-3.0-or-later): proxy core. Statically linked, so TinyLane is released under **[GPL-3.0-or-later](LICENSE)**.
- [cake-autorate](https://github.com/lynxthecat/cake-autorate) (GPL-2.0, see [`files/usr/share/cake-autorate/LICENCE.md`](files/usr/share/cake-autorate/LICENCE.md)).
- Panel styling follows [gotired/apple-design-skills](https://github.com/gotired/apple-design-skills) (no code copied); not affiliated with Apple Inc.
- TinyLane is an independent project, not affiliated with or endorsed by sing-box.
