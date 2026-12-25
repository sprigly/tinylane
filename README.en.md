<div align="center">

<img src="docs/logo.png" alt="TinyLane Logo" width="120" />

# TinyLane

**Whole-home transparent proxy for small routers — one binary, install and go.**

A **single-binary**, **minimal-RAM-first** transparent proxy and router manager built for **128–256 MB OpenWrt routers** — bundling a trimmed sing-box core, supervisor daemon, failover watchdog, and an ~90 KB bilingual (EN/ZH) mobile web panel in one executable.

[![OpenWrt 25.12](https://img.shields.io/badge/OpenWrt-25.12-00B5E2?logo=openwrt&logoColor=white)](https://github.com/sprigly/tinylane/releases)
[![sing-box 1.14.4](https://img.shields.io/badge/sing--box-1.14.4-F05138)](src/include/registry.go)
[![Arch arm64](https://img.shields.io/badge/Arch-linux%2Farm64-5856D6)](#3-installation--building-from-source)
[![CI](https://img.shields.io/github/actions/workflow/status/sprigly/tinylane/ci.yml?branch=main&label=CI)](https://github.com/sprigly/tinylane/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-16A34A)](LICENSE)
[![GitHub Release](https://img.shields.io/github/v/release/sprigly/tinylane?color=6366F1)](https://github.com/sprigly/tinylane/releases)

[中文](README.md) | **English** | 🤖 [**Deploy with AI (`docs/AI-DEPLOY.md`)**](docs/AI-DEPLOY.md)

<br />

<img src="docs/screenshots/preview-1-en.png" alt="TinyLane Overview, Nodes and Devices" width="860" />

</div>

> [!TIP]
> **Want an AI coding/ops agent to deploy TinyLane for you?**  
> Hand **[`docs/AI-DEPLOY.md`](docs/AI-DEPLOY.md)** to Claude Code, Codex, Cursor, Antigravity, OpenClaw, or any SSH-capable AI agent. It is a deterministic, zero-lockout deployment runbook covering read-only preflight checks, official Ed25519 signature verification, dry-run config validation, and 5-minute auto-rollback trial activation (`tinylane-safe-apply`).

---

## Table of Contents

- [Screenshots](#screenshots)
- [1. Problems TinyLane Solves](#1-problems-tinylane-solves)
- [2. Why TinyLane? Key Advantages](#2-why-tinylane-key-advantages)
- [3. Installation & Building from Source](#3-installation--building-from-source)
- [4. Feature Overview](#4-feature-overview)
  - [4.1 Three Routing Modes & Master Switch](#41-three-routing-modes--master-switch)
  - [4.2 Subscriptions, Protocols, Auto Exit Detection & Dynamic Groups](#42-subscriptions-protocols-auto-exit-detection--dynamic-groups)
  - [4.3 Dual-Layer Watchdog, Fast Failover & Kill Switch](#43-dual-layer-watchdog-fast-failover--kill-switch)
  - [4.4 Custom Rules, Remote Rule Sets & Kernel-Level China Bypass](#44-custom-rules-remote-rule-sets--kernel-level-china-bypass)
  - [4.5 Three-State Device Presence, Per-Device Routing & Guest Control](#45-three-state-device-presence-per-device-routing--guest-control)
  - [4.6 Live Connections, 24 h History, Ad-Block Logs & 48 h Charts](#46-live-connections-24-h-history-ad-block-logs--48-h-charts)
  - [4.7 Optional Enhancements: cake-autorate & Guest Wi-Fi](#47-optional-enhancements-cake-autorate--guest-wi-fi)
  - [4.8 Signed GitHub Release Updates with Auto-Rollback](#48-signed-github-release-updates-with-auto-rollback)
- [5. Architecture, Storage Layout & Security Design](#5-architecture-storage-layout--security-design)
- [6. CLI Commands & Uninstall Reference](#6-cli-commands--uninstall-reference)
- [7. FAQ & Known Limitations](#7-faq--known-limitations)
- [8. Repository Layout & License](#8-repository-layout--license)

---

## Screenshots

> Mobile-first UI previews rendered with synthetic demo data (the web panel supports one-tap **English / 中文** switching right from the top bar):

<table>
  <tr>
    <td align="center">
      <img src="docs/screenshots/preview-1-en.png" alt="Overview, Nodes and Devices" width="840" /><br />
      <sub><b>Overview (live throughput &amp; 4-pill KPI bar) · Nodes with chained proxy &amp; latency reorder · 3-state devices &amp; per-device ad-block</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/preview-2-en.png" alt="Subscriptions, Rule Sets and DNS Ad-Block Logs" width="840" /><br />
      <sub><b>Live subscription quota &amp; calibration · Rule-set ↑↓ priority, toggle &amp; online mirrors · Per-device DNS ad-block logs</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/preview-3-en.png" alt="SOCKS5 Chained Landing, DNS Hosts and 5-Point Health Check" width="840" /><br />
      <sub><b>SOCKS5 / HTTP chained landing &amp; quick parser · Optimistic DNS cache &amp; static Hosts · 1-tap 5-point network health check</b></sub>
    </td>
  </tr>
</table>

---

## 1. Problems TinyLane Solves

Running whole-home transparent proxying on a 128–256 MB OpenWrt router almost always hits the same **6 pain points**:

| Common Pain Point | Why Traditional Setups Struggle | How TinyLane Solves It |
| :--- | :--- | :--- |
| **1. Low-RAM routers OOM and reboot** | Heavy proxy suites consume 100+ MB of RAM alongside extra runtimes, bloated UIs, and dozens of unused protocol implementations. | **Single statically linked binary** with a trimmed sing-box protocol registry, kernel-level China IP bypass via nftables, soft `GOMEMLIMIT` caps (40 MB core / 24 MB daemon), and `oom_score_adj` protection. |
| **2. Flaky nodes stall pages, or flap endlessly** | Plain latency checks take minutes to fail over, ignore half-dead QUIC tunnels, or thrash across nodes during a brief ISP hiccup. | **Dual latency + throughput watchdog** with **15 s fast retesting**, immediate retest triggers on core timeout bursts, domestic direct uplink verification to avoid ISP-outage flapping, and per-group kill switch. |
| **3. One bad config edit locks you out remotely** | A mistake in firewall, routing, or Wi‑Fi scripts breaks SSH and WireGuard until you physically reset the router. | Router-local traffic never enters TProxy; management subnets can be baked into the binary at build time; **`tinylane-safe-apply` 5-min trial run** disables autostart during trial; raw JSON editor auto-rolls back after 90 s; repeated crashes withdraw TProxy automatically. |
| **4. Firewall bypass turns domestic traffic into a black box** | Bypassing the proxy core at nftables saves CPU, but domestic connections vanish from connection logs and per-device traffic totals. | A **one-line read-only DNS answer hook** + zero-allocation `nf_conntrack` scanner + dedicated `inet tinylane_acct` counter table bring domain labels and full traffic accounting back into the panel. |
| **5. Sleeping devices look online; family needs differ** | Sleeping laptops (e.g. Mac Power Nap) keep stale connections open forever; phones, laptops, TVs, and guests all need different routing policies. | Combines `hostapd`, `ip neigh`, DHCP leases, and outbound traffic to distinguish **online / sleeping / offline** and close stale sockets; supports per-device **"China direct, abroad via group"** and strict guest isolation. |
| **6. Upgrading a router is risky** | Manually replacing binaries risks running out of flash, downloading tampered files, or bricking internet access if a new version fails to start. | **Reproducible builds + offline Ed25519 signatures**; checks flash & RAM budgets upfront, backs up old binary & config, and runs a **3-min, 5-point self-check** (including `wg0`) with automatic rollback on failure. |

---

## 2. Why TinyLane? Key Advantages

1. **Engineered for Minimal Memory**
   - Daily-driven by the author on a **Xiaomi AX3000T (OpenWrt 25.12, 256 MB RAM)** with observed resident memory around **~35 MB for the core and 20–28 MB for the daemon/panel, leaving 77–93 MB free** (single-router observations; see [Known Limitations](#7-faq--known-limitations)).
   - One executable spawns **two isolated processes** (`tinylane daemon` supervises `tinylane run`), so a core panic never takes down the panel. `oom_score_adj` (`-800` core / `-500` daemon) protects networking first, and speed tests are refused when free RAM drops below 40 MB.
   - The embedded web panel compresses to **~90 KB** (icons inlined, native **English / 中文** switcher, zero external CDN, zero extra router RAM). Live connections, DNS ad-block logs, 24 h history, device stats, and 48 h charts live strictly in RAM (tmpfs / bounded ring buffers) with **zero flash wear**.
2. **Kernel-Level China Bypass with Full Visibility**
   - In rule mode, `geoip-cn.srs` is extracted into an nftables `@cn4` interval set so domestic traffic forwards directly in the Linux kernel without touching TProxy or sing-box (while exempting global-proxy devices and proxied IP rules).
   - The daemon combines the DNS tap reverse table with `/proc/net/nf_conntrack` to label bypassed domestic connections with hostnames inside live logs, 24 h history, and per-device views.
3. **Fast, Calm, Dual-Layer Failover**
   - Combines lightweight `generate_204` latency probes with periodic small download/upload throughput probes via a hidden `tl-probe` selector so stalled nodes are caught accurately.
   - A single failure triggers fast retesting (default 15 s interval, fails over if >50% fail within 30 s); bursts of core QUIC/handshake timeout errors trigger immediate retests; backup nodes are probed alongside active ones, with a 5-minute cooldown against oscillation.
   - Per-group **kill switch** drops traffic when all members fail instead of leaking direct.
4. **Defense-in-Depth Against Self-Lockout**
   - **Crash self-protection**: 3 core crashes within 2 minutes withdraw TProxy and DNS takeover until the core runs stably for 60 seconds.
   - **Compile-time management bypass**: `TL_BUILTIN_BYPASS` bakes WireGuard or admin subnets into the binary so no runtime config edit can remove them.
   - **Guarded changes**: `tinylane-safe-apply` pauses autostart until confirmed; the raw JSON editor validates with line numbers, protects pinned rules, and reverts automatically if unconfirmed within 90 seconds.
5. **Hardened Panel Auth with Zero Extra Passwords**
   - Binds to LAN IPs only (`0.0.0.0` is rejected), reachable at `http://<router IP>:9999` or via LuCI **Services → TinyLane**.
   - Supports automatic LuCI SSO verified against `ubus session access` (automatically expiring when LuCI logs out), plus fallback login directly verifying the router's `/etc/shadow` `root` password via pure-Go `crypt(3)`.
   - All mutating endpoints enforce `X-TL` headers, same-origin `Origin` checks, HttpOnly + `SameSite=Strict` cookies, and per-IP + global login rate limits.
6. **Reproducible Builds & Signed Self-Checking OTA**
   - Official builds pin Go `1.27.4` and `sing-box v1.14.4` for byte-identical verification. Signing keys stay offline on the author's machine — never in GitHub or Actions Secrets — and CI refuses to upload unless hashes match the pre-signed manifest.
   - One-tap updates verify signatures, check RAM/flash budgets, back up the old binary & config, swap via a detached helper outside procd's cgroup (preserving panel sessions across restart), and auto-rollback if the 3-minute self-check fails or power is lost mid-swap.

---

## 3. Installation & Building from Source

- **OS requirement**: OpenWrt 25.12 (`apk` package manager, nftables TProxy)
- **Prebuilt target**: `linux/arm64` (tested on Xiaomi AX3000T); build from source for other architectures
- **🤖 AI-assisted deployment**: Give **[`docs/AI-DEPLOY.md`](docs/AI-DEPLOY.md)** to your AI agent for guided, signature-verified, auto-rollback deployment over SSH.

### Option 1: Install Prebuilt Binary (Recommended)

#### 1. Install dependencies

```sh
apk add kmod-nft-tproxy dnsmasq-full curl ca-bundle

# Optional (only needed for cake-autorate smart shaping):
apk add kmod-sched-cake kmod-ifb tc-tiny fping
```

#### 2. Deploy binary and support files

1. Download `tinylane-<version>-linux-arm64` (or decompress `.gz`) from [GitHub Releases](https://github.com/sprigly/tinylane/releases), copy to `/usr/bin/tinylane`, and make it executable:
   ```sh
   chmod +x /usr/bin/tinylane
   ```
2. Copy everything under `files/` to the matching paths on your router (`/etc/init.d/tinylane`, `/usr/libexec/tinylane/*`, `/usr/sbin/tinylane-safe-apply`, LuCI menu, and `cake-autorate`).

#### 3. Create initial config

Save this **minimal empty config** to `/etc/tinylane/tinylane.json` (adjust `lan.cidr` to match your LAN; `"filter": "/.*/"` lets the main group boot cleanly with zero nodes and automatically pick up nodes once you add a subscription in the panel):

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

#### 4. Safe trial run and confirm

```sh
/etc/init.d/tinylane enable
tinylane-safe-apply 5        # starts with 5-minute auto-rollback (autostart paused during trial)
```

Open `http://<router IP>:9999` (or LuCI **Services → TinyLane** for SSO; direct login uses the router's `root` password). Once verified, confirm:

```sh
tinylane-safe-apply confirm  # cancels rollback and restores autostart
```

> **Updating later (0.4.5+)**: open panel **Settings → System → Check Now** for one-tap signed updates (upgrading from 0.4.4 or earlier requires replacing `/usr/bin/tinylane` manually once).

### Option 2: Build from Source & Verify Reproducibility

Requires **Go 1.25+** (official releases pin **Go 1.27.4**) and **sing-box `v1.14.4`** source. Build tags: `with_quic,with_clash_api,with_gvisor,with_utls`.

```sh
# 1. Clone sing-box v1.14.4 source
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box

# 2. Build for linux/arm64 (change GOARCH for other targets)
SB=/tmp/sing-box OUT=out/tinylane-linux-arm64 GOARCH=arm64 sh build.sh

# 3. Optional: bake remote management CIDRs into the binary (comma-separated, unremovable via config)
TL_BUILTIN_BYPASS=203.0.113.10/32,10.0.0.0/24 SB=/tmp/sing-box GOARCH=arm64 sh build.sh

# 4. Verify byte-identical reproducible build against release-sigs/v<ver>/
V=0.6.0; mkdir -p dist
TL_RELEASE=1 SB=/tmp/sing-box OUT=dist/tinylane-$V-linux-arm64 GOARCH=arm64 sh build.sh
gzip -9 -n -k dist/tinylane-$V-linux-arm64
(cd dist && sha256sum tinylane-* | diff - ../release-sigs/v$V/SHA256SUMS-arm64.txt && echo identical)
```

---

## 4. Feature Overview

### 4.1 Three Routing Modes & Master Switch
- **Rule (default)**: China sites and China IPs go direct; everything else follows your rules.
- **Global proxy**: all traffic routes through the main group except rules marked `Pinned`.
- **Global direct**: proxy stays idle; router behaves as a plain router.
- **Master switch**: turning off "Enable proxy" withdraws transparent proxying and DNS takeover immediately while keeping the router and panel online.

### 4.2 Subscriptions, Protocols, Auto Exit Detection & Dynamic Groups
- **Formats, protocols & chained landing (0.6.0+)**: Clash / mihomo YAML (incl. `dialer-proxy`), sing-box JSON, Base64/plain share links, and a SOCKS5/HTTP landing form (with 1-paste `IP:port:user:pass` parser); supports **Hysteria2 (with auto MTU fix), VLESS (Reality / WS / gRPC / HTTPUpgrade), VMess, Trojan, Shadowsocks (obfs / v2ray-plugin), TUIC, AnyTLS, SOCKS5, and HTTP(S)**; supports per-node chained proxy (`detour` with cycle detection and remote DNS preservation) plus on-demand standard share link export (zero secrets exposed in `/state`).
- **Safe preview, real-time quota & filtering**: daily or weekly auto-updates, diff preview before applying, automatic keyword filtering for fake traffic/expiry entries, `Subscription-Userinfo` progress bars with real-time per-subscription local byte accumulation and automatic airport calibration, permanent preservation of manual nodes & detour settings, and Clash SHA256 fingerprint pinning converted into sing-box public-key pins.
- **Auto exit detection, 11-service unlock check & filtering**: sequentially probes each new or modified node once for actual exit IP, country/region, and ASN/org; supports on-demand 11-service AI & streaming unlock checks (ChatGPT, Claude, Gemini, Google Search, Netflix, Disney+, YouTube, TikTok, Spotify, Bilibili, Bahamut), live search, Hide-failed filter, quick "+ Add" node entry, Priority / Latency view toggle, and 1-tap "Apply Latency Order".
- **Dynamic groups**: **hand-picked members (drag priority order) + auto-include name filter − exclude filter**, recomputed automatically when subscriptions change.

### 4.3 Dual-Layer Watchdog, Fast Failover & Kill Switch
- **Latency + throughput checks**: tests `generate_204` latency regularly and runs small download/upload throughput tests through the hidden `tl-probe` selector; auto-switches back once a higher-priority node recovers and passes speed checks; manual selection pauses auto-failover (default 60 min).
- **Fast failover (0.4.5+)**: a single failure enters fast retesting (default 15 s interval, switches if >50% fail within 30 s); bursts of core QUIC/handshake timeout errors trigger immediate retesting; probes the next backup node alongside active nodes and enforces a 5-minute cooldown after fast failover.
- **Uplink detection & kill switch**: verifies domestic direct reachability before failing over during an ISP outage; strict groups drop traffic rather than leaking direct when all nodes are unavailable.

### 4.4 Custom Rules, Remote Rule Sets & Kernel-Level China Bypass
- **Custom rules**: match full domain, suffix, keyword, regex, IP CIDR, port, or source IP; route to any group, node, direct, or block; drag to reorder; `Pinned` rules stay active in global proxy modes.
- **Remote rule sets, online preset catalog, real progress bar & per-device DNS ad-block logs**: editable online mirrors and update schedule for `geosite-cn.srs` / `geoip-cn.srs`; on-demand online preset catalog ([`presets/rulesets.json`](presets/rulesets.json), 22 curated presets across 4 categories, zero resident RAM); `↑↓` priority reorder, 1-tap enable/disable switches, and smooth background download progress bars; `block` rule sets emit DNS-layer `NXDOMAIN` rejection and track per-device blocked counts & domain logs (~16 KB fixed RAM, private LAN ECS stripped before upstream DNS, one-tap allow for false positives).
- **Route diagnostics (real `.srs`/`.json` matching), quick rules & import**: test any domain (optionally per LAN device) to inspect local DNS, real rule-set match order, and final outbound; tap `⋯` in connection logs to add a rule instantly; import Clash rule lines, plain domain lists, or full configs with preview.
- **DNS optimistic cache, static Hosts, kernel China bypass & QUIC block**: Settings → Network → DNS exposes `optimistic` DNS caching (on by default), `cache_capacity` (default 2048), and custom static Hosts; domestic IPs bypass sing-box at nftables in rule mode, plus a 1-tap Block QUIC (UDP 443) toggle.

### 4.5 Three-State Device Presence, Per-Device Routing & Guest Control
- **Auto-discovery & 3-state presence**: fuses `hostapd`, `ip neigh`, DHCP leases, and outbound traffic to report **online / sleeping / offline**, cleans orphaned sockets from devices offline >2 minutes, and displays device type, Wi‑Fi band/signal, and today's total traffic (direct included).
- **Per-device modes** (automatically tracks MAC-bound DHCP IP changes every 30 s; custom rules always take priority):
  - `Follow global` / `Global proxy` / `Global direct`;
  - **China direct, abroad via group**: domestic sites and IPs stay kernel-direct while foreign traffic uses a chosen group (e.g. phone → US group, laptop → JP group);
  - **All via group (incl. China)**: routes all traffic from the device through the selected group.
- **Guest, block & kick**: mark MACs as guests (direct only), optionally mark new devices as guests automatically, block all traffic by MAC, or kick Wi‑Fi clients (once or ban 5 min / 1 h / 24 h) with safeguards against locking out your current admin device.

### 4.6 Live Connections, 24 h History, Ad-Block Logs & 48 h Charts
- **5-tab log center, 1-tap 5-point health check & instant disconnect**: organizes telemetry into `Devices · Conns · 24h · Blocked · Events` with top-right **Health Check** (5 concurrent checks: CN direct, proxy, local DNS, egress IP, router RAM/core) and **Diagnose** buttons; supports per-device/global filtering, search, pause, single/per-device/close-all flow disconnects, auto-grouped app view, and per-device DNS ad-block logs with one-tap false-positive allow; firewall-bypassed domestic flows are labeled "Kernel direct" with DNS-resolved hostnames.
- **Interactive overview charts**: real-time traffic chart plus a **48-hour core memory & node latency chart** (Go heap line, backup latency dashed line, failover markers, failure ticks); touch-and-hold or hover to inspect any minute without interfering with page scrolling.

### 4.7 Optional Enhancements: cake-autorate & Guest Wi-Fi
- **Smart shaping (cake-autorate)**: enables CAKE on WAN with [cake-autorate](https://github.com/lynxthecat/cake-autorate) to reduce bufferbloat lag during heavy downloads, including a memory-guarded built-in speed test to pre-fill suggested rates (keep off on unstable/shared lines); adjustable direct TCP connect timeout.
- **Guest Wi‑Fi**: creates an isolated SSID, bridge `br-tlguest`, and firewall zone (WAN + DHCP/DNS only, isolated from LAN and peer guests, naturally direct). Verifies main Wi‑Fi `hostapd` interfaces and remote management ping after reload, rolling back automatically on failure.
- **Zero-SDK Webhook alerts**: auto-adapts to Bark, Feishu, WeCom, DingTalk, Telegram, ntfy, or generic JSON for error, subscription-failure, and auto-update alerts with 30 s deduplication and hourly rate limiting.

### 4.8 Signed GitHub Release Updates with Auto-Rollback
- **Configurable checks & SemVer release channels**: customizable check interval (default hourly; 1 / 6 / 12 / 24 h with GitHub `ETag` conditional caching costing 0 API quota on `304`), following [`docs/RELEASING.md`](docs/RELEASING.md) (strict dual-key isolation between stable releases and rolling `Prerelease-Alpha` with atomic versioned checksums/signatures), and release-note popups offering Update now, 4:00 AM schedule, Later, or Skip version.
- **End-to-end safe swap**: checks flash & RAM budgets (free RAM ≥ package + 40 MB) → verifies `SHA256SUMS-arm64.txt.sig` with the embedded Ed25519 public key → verifies unpacked SHA256 & ELF architecture → backs up old binary & config (prefers flash, falls back to RAM and skips auto-update if flash is tight) → swaps via a detached helper while preserving panel sessions → runs a 3-minute, 5-point self-check (core, panel, domestic, proxied, `wg0`) → auto-rolls back on failure or deadman timeout; manual "Revert to previous version" is also available anytime.

---

## 5. Architecture, Storage Layout & Security Design

### Architecture Overview

```mermaid
flowchart TD
    LAN["LAN Devices (Phones / Laptops / TVs / Guests)"] --> NFT["nftables (table inet tinylane · prerouting)"]
    LAN --> ACCT["nftables (table inet tinylane_acct · traffic accounting)"]

    NFT -->|"China IPs (@cn4) / Mgmt Bypass / Guests / IPv6"| DIRECT["Linux Kernel Direct Forward (bypasses core)"]
    NFT -->|"Remaining TCP / UDP (TProxy :7893)"| CORE["tinylane run (trimmed sing-box 1.14.4 · OOM -800)"]

    DNS["dnsmasq (LAN DNS)"] -->|"upstream 127.0.0.1#1053"| CORE
    CORE -->|"read-only DNS answer tap (rdns.sock)"| DAEMON["tinylane daemon (supervisor · OOM -500)"]
    CORE <-->|"clash_api (127.0.0.1:9090 only)"| DAEMON
    DIRECT -.->|"/proc/net/nf_conntrack 5 s scan"| DAEMON
    ACCT -.->|"per-device daily traffic"| DAEMON

    DAEMON --> PANEL["Mobile Web Panel (~90 KB EN/ZH embedded · LAN IP:9999 · LuCI SSO)"]
    DAEMON --> WD["Watchdog (latency + speed + 15 s fast retest + uplink check)"]
    DAEMON --> OTA["Signed OTA Updater (Ed25519 + detached helper + 3-min rollback)"]
```

### Router Storage Layout (Flash vs. RAM)

TinyLane strictly separates persistent config from volatile telemetry to protect small router flash:

```text
/usr/bin/tinylane                     # Single executable (core + daemon + embedded ~90 KB EN/ZH panel)
/etc/tinylane/                        # [Flash] Low-frequency persistent state only
├── tinylane.json                     # Main configuration
├── egress.json                       # Cached node exit regions (invalidated by outbound fingerprint)
├── ruleset/                          # geosite-cn.srs, geoip-cn.srs & custom rule sets
├── update.json                       # Update check state & skipped version
└── prev/                             # Compressed previous binary & config backup (when flash permits)

/var/run/tinylane/                    # [RAM / tmpfs] Generated runtime files
├── config.json                       # Generated sing-box config
├── tinylane.nft / acct.nft           # Generated TProxy & traffic-accounting nftables rules
├── memlimit                          # Live GOMEMLIMIT control file (hot-applied without core restart)
└── env / sqm.env / guest.env         # Helper script environment files

/tmp/tinylane/                        # [RAM / tmpfs] Logs & cache (cleared on reboot, zero flash wear)
├── history.log / history.log.1       # 24 h connection history (rotating ~2 MB cap)
├── events.log                        # Latest 300 system & failover events (128 KB cap)
├── acct.json                         # Today's per-device traffic totals
├── rdns.sock                         # Kernel DNS reverse-lookup, ad-block & outbound traffic Unix socket
└── cache.db                          # sing-box manual selector cache
```

- **Minimal exposure**: `clash_api`, mixed proxy, and watchdog probe listeners bind exclusively to `127.0.0.1`; the web panel refuses `0.0.0.0` and binds only to LAN IPs.
- **No duplicate credentials**: panel auth reuses LuCI sessions (`ubus` write check on `luci-app-tinylane`) or `/etc/shadow` `root` password hashes directly without storing any extra password in config.

---

## 6. CLI Commands & Uninstall Reference

### Common CLI Commands

| Command | Purpose |
| :--- | :--- |
| `tinylane mode [rule\|global\|direct]` | Show or hot-switch routing mode without restarting core |
| `tinylane select <group> [node]` | List group members or switch active node |
| `tinylane conns [keyword]` | Inspect active connections, outbound chains, and matched rules |
| `tinylane members` | Print effective group members after include/exclude rules |
| `tinylane check -c /var/run/tinylane/config.json` | Validate generated sing-box config with the core parser |
| `tinylane gen -i /etc/tinylane/tinylane.json -o sb.json --nft t.nft` | Generate sing-box config and nft rules without starting |
| `tinylane update-rules --force` | Force re-download `geosite-cn.srs` / `geoip-cn.srs` |
| `tinylane-safe-apply 5` / `confirm` / `rollback` | Start 5-min safe trial / confirm / roll back immediately |
| `tinylane version` | Print TinyLane and embedded sing-box versions |

### Full Uninstall

```sh
/etc/init.d/tinylane disable && /etc/init.d/tinylane stop
rm -rf /usr/bin/tinylane /etc/tinylane /usr/libexec/tinylane /usr/sbin/tinylane-safe-apply \
       /etc/init.d/tinylane /etc/init.d/cake-autorate /usr/share/cake-autorate \
       /usr/share/luci/menu.d/luci-app-tinylane.json \
       /usr/share/rpcd/acl.d/luci-app-tinylane.json \
       /www/luci-static/resources/view/tinylane.js
```

After removal, the router automatically returns to plain routing and fallback DNS.

---

## 7. FAQ & Known Limitations

### FAQ

**Q: How do I boot cleanly with zero nodes and add subscriptions in the panel?**  
A: Use the [minimal empty config in Section 3](#3-create-initial-config). The main group includes `"filter": "/.*/"`, allowing sing-box to boot legally in direct fallback until you import a subscription, after which imported nodes automatically populate the main group.

**Q: Why can't I update directly from 0.4.4 or earlier inside the panel?**  
A: Built-in OTA updates were introduced in `0.4.5`. Manually replace `/usr/bin/tinylane` once to reach `0.4.5+`, and all future stable releases can be updated inside the panel.

**Q: What if my router only has a few MB of flash left during an OTA update?**  
A: TinyLane calculates flash and RAM budgets before downloading. If flash only fits the new binary, the previous binary is kept temporarily in RAM (`/tmp/tinylane-prev` for 24 h, or evicted earlier if free RAM drops below 40 MB); 4:00 AM auto-updates are skipped in RAM-backup mode, while manual updates still work as long as free RAM is at least `package + 40 MB`.

**Q: What password does the panel ask for?**  
A: Your router's `root` password (same as SSH and LuCI; there is no separate panel password). If you are already logged into LuCI, opening **Services → TinyLane** signs you in automatically.

**Q: Will lowering the core memory limit to 30 MB drop my internet connection?**  
A: No. The setting adjusts Go's soft `GOMEMLIMIT` (excluding ~23 MB of static binary mappings). Reaching it makes GC run more aggressively without killing the process or dropping routes, at the cost of slightly higher CPU usage during peak transfers.

### Known Limitations

- **No IPv6 proxying yet**: IPv6 traffic bypasses TinyLane and DNS returns empty `AAAA` answers.
- **In-memory telemetry only**: connection history, device activity, and 48 h charts reset on reboot.
- **Limited benchmark scope**: memory figures are single-router observations under normal home usage; high-concurrency peak loads and head-to-head OpenClash benchmarks have not been measured yet.
- **Prebuilt target**: prebuilt releases target `linux/arm64` only; build from source for other architectures.
- **Safe trial timer caveat**: `tinylane-safe-apply` relies on a standard background process; timed rollback is not guaranteed if the router freezes without rebooting.

---

## 8. Repository Layout & License

```text
tinylane/
├── src/
│   ├── cmd/tinylane/         # Main Go source (synced into sing-box's cmd/tinylane during build)
│   ├── include/              # Trimmed protocol registry (keeps binary & RAM lean)
│   └── patch/                # Read-only sing-box DNS answer & ad-block tap patch
├── web/                      # Mobile web panel source, bundled & gzipped via assemble.py
├── presets/                  # Online rule-set presets catalog (rulesets.json, fetched on demand with zero router RAM)
├── docs/                     # AI deployment runbook (AI-DEPLOY.md), release standard (RELEASING.md), logo & screenshots
├── files/                    # OpenWrt scripts (init / nft / SQM / guest Wi‑Fi / safe-apply / LuCI)
├── release-sigs/             # Offline-signed SHA256SUMS & Ed25519 signatures per release
├── test/                     # API integration & UI screenshot tests
├── build.sh                  # Reproducible build script
└── .github/workflows/        # CI tests, rolling Prerelease-Alpha & offline-signed release workflows (ci.yml / release.yml)
```

### Credits & License

- [sing-box](https://github.com/SagerNet/sing-box) (GPL-3.0-or-later): proxy core. Statically linked, so TinyLane is released under **[GPL-3.0-or-later](LICENSE)**.
- [cake-autorate](https://github.com/lynxthecat/cake-autorate) (GPL-2.0, see [`files/usr/share/cake-autorate/LICENCE.md`](files/usr/share/cake-autorate/LICENCE.md)).
- Panel design rules and system colors reference [gotired/apple-design-skills](https://github.com/gotired/apple-design-skills) (no code copied); not affiliated with Apple Inc.
- TinyLane is an independent open-source project and is not affiliated with or endorsed by sing-box.
