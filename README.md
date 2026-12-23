<p align="right"><b>简体中文</b> · <a href="README.en.md">English</a></p>

<p align="center">
  <img src="docs/logo.png" width="140" alt="TinyLane">
</p>

<h1 align="center">TinyLane</h1>

<p align="center"><b>面向小内存路由器的全家透明代理 · 单二进制，装上即用</b></p>

<p align="center"><i>围绕 128–256 MB 路由器设计：精简 sing-box 内核 + 守护进程 + 移动端面板，全部打包在一个可执行文件里。</i></p>

<p align="center">
  <a href="../../releases"><img src="https://img.shields.io/github/v/release/sprigly/tinylane?label=release&color=0a84ff" alt="release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-34c759" alt="license"></a>
  <img src="https://img.shields.io/badge/OpenWrt-25.12-00b5e2?logo=openwrt&logoColor=white" alt="OpenWrt">
  <img src="https://img.shields.io/badge/arch-arm64-5856d6" alt="arch">
  <img src="https://img.shields.io/badge/sing--box-1.14.4-ff9500" alt="sing-box">
  <a href="CHANGELOG.md"><img src="https://img.shields.io/badge/changelog-更新记录-ff6b35" alt="changelog"></a>
</p>

<p align="center">
  <a href="#为小内存而设计">低内存设计</a> ·
  <a href="#核心功能">核心功能</a> ·
  <a href="#稳定性安全与更新">稳定与安全</a> ·
  <a href="#安装与首次启动">安装</a> ·
  <a href="#常用命令">常用命令</a> ·
  <a href="#已知局限">已知局限</a> ·
  <a href="#自行编译与可复现构建">自行编译</a> ·
  <a href="CHANGELOG.md">更新记录</a>
</p>

<p align="center"><img src="docs/screenshots/preview-1.png" width="720" alt="概览 · 节点 · 设备"></p>

<details>
<summary>更多截图（订阅 · 规则 · 设置）</summary>
<p align="center"><img src="docs/screenshots/preview-2.png" width="720" alt="订阅 · 规则 · 设置"></p>
</details>

<p align="center"><sub>截图为演示数据</sub></p>

> **适用场景**：路由器只有 128–256 MB 内存，跑大型代理套件太吃力；希望家里所有设备（电视、游戏机、手机、访客设备）免客户端自动分流，并能随时在手机上查看线路健康、设备状态和每一条连接的去向。

---

## 为小内存而设计

作者在 **小米 AX3000T（OpenWrt 25.12，256 MB RAM）** 上长期日常自用并持续迭代。家庭日常负载下观测到的常驻内存约为：**代理内核 ~35 MB、守护进程与面板 20–28 MB，路由器剩余可用内存 77–93 MB**（单机实测观测值，尚未做大并发满载峰值测试，也未与 OpenClash 做同机对比）。

为了在有限内存和闪存里跑稳，TinyLane 在架构上做了几项克制取舍：

| 维度 | 实现方式 |
|---|---|
| **精简内核** | 静态链接 sing-box 1.14.4，仅通过 [`src/include/registry.go`](src/include/registry.go) 注册实际用到的协议，减小体积与常驻开销 |
| **国内 IP 内核直连** | 规则模式下用 `geoip-cn.srs` 生成 nftables `@cn4` 集合，国内流量在防火墙层直接转发，不进代理内核，省 CPU 与内存 |
| **双进程 + 内存软上限** | 代理内核与守护进程拆分运行；内核默认 `GOMEMLIMIT` 软上限 40 MB（面板可热调 30–120 MB，不重启），守护进程限制 24 MB；通过 `oom_score_adj`（内核 `-800` / 守护进程 `-500`）在内存紧张时优先保住网络 |
| **轻量无外链面板** | iOS 风格移动端优先界面，压缩后约 52 KB 直接内嵌在二进制中，不依赖外部前端资源 |
| **零闪存磨损日志** | 实时连接、24 小时历史、设备流量统计与 48 小时内存/延迟曲线全部放内存（tmpfs / 环形缓冲），不反复写闪存；可用内存低于 40 MB 时拒绝高耗内存测速 |

---

## 核心功能

### 1. 分流模式与规则引擎

- **三种运行模式**：面板顶部一键切换 **规则分流（默认）** / **全局代理** / **全局直连**；关闭「启用代理」总开关后全家瞬间回到直连，路由器与面板照常工作。
- **自定义规则**：支持按域名、域名后缀、关键词、正则、IP 段、端口、来源 IP 匹配，去向可选任意分组、节点、直连或拦截；手机端长按拖动即可调整优先级；标为「📌 固定」的规则在全局代理和设备全局模式下依然优先生效。
- **内置与远程规则集**：内置 `geosite-cn.srs` / `geoip-cn.srs` 自动更新，并支持添加第三方 `.srs` 或 sing-box 源格式 `.json` 远程规则集（下载后用内核同一套解析器校验，凌晨 04:00–06:00 按计划更新）。
- **快捷规则与导入**：在连接列表里点一下域名即可添加「以后直连 / 以后走某组」；支持直接导入 Clash 规则行、纯域名列表或整份配置，先预览再决定去向。

### 2. 订阅、节点与快速故障切换

- **多格式订阅**：支持 Clash / mihomo YAML、sing-box JSON、Base64 / 明文分享链接；支持 **Hysteria2（含自动 MTU 修正）、VLESS（含 Reality / WS / gRPC / HTTPUpgrade）、VMess、Trojan、Shadowsocks（含 obfs / v2ray-plugin）、TUIC、AnyTLS**。更新前先展示新增 / 移除 / 变更差异，自动按关键词过滤「剩余流量 / 到期时间」类信息假节点；手动添加的节点永久保留。
- **自动出口识别**：新节点导入后自动串行探测一次实际出口 IP / 国家地区 / 运营商，结果按节点参数指纹缓存。
- **动态分组**：每个组 = **手选成员（决定优先级）+「名称包含自动加入」−「名称包含排除」**，订阅变动后自动重算，不用每次重勾。
- **看门狗 + 快速切换**：
  - 常规轮询同时监测延迟与小包下载/上传吞吐，高优先级节点恢复且测速达标后自动切回；手动选节点后暂停自动切换（默认 60 分钟）。
  - **快速切换**：当前节点单次失败即进入快速复测（默认每 15 秒，30 秒内过半失败立即切走）；代理内核 20 秒内成批报 QUIC / 握手超时也会立刻触发复测；顺带探测备用节点延迟，并在快速切走后设 5 分钟防抖冷却。
  - **上游断网识别**：所有探测节点同时失败时会直连探测国内目标，确认是自家宽带断网时暂停切换、不累计失败次数。
- **断网保护（Kill Switch）**：分组开启后，组内节点全部不可用时宁可断开也不回落直连，避免特定站点串地区。

### 3. 设备管理与精细分流

- **设备三态与清理**：结合 `hostapd`、`ip neigh`、DHCP 租约和出站计数区分 **在线 / 休眠 / 离线**，准确识别合盖休眠的笔记本（如 Mac Power Nap）并自动清理离线超过 2 分钟设备的残留连接；展示 Wi‑Fi 频段、信号强度与含内核直连在内的今日流量。
- **按设备指定模式**（建议配 DHCP 静态租约）：
  - `跟随全局` / `全局代理` / `全局直连`；
  - **国内直连，国外走某组**：国内网站与国内 IP 照常内核直连，海外流量走指定分组（如手机走美国组、电脑走日本组）；
  - **全部走组（含国内）**：该设备全部流量走指定分组。
  - 自定义规则始终优先于设备模式。
- **访客与管控**：支持按 MAC 标为访客（仅直连）、开启「新设备默认算访客」、一键拉黑（防火墙层丢弃全部数据包）或 Wi‑Fi 踢下线（单次断开或禁止重连 5 分钟 / 1 小时 / 24 小时），并防止误操作踢掉/拉黑当前管理设备。

### 4. 连接观测、历史与首页曲线

- **实时连接与 24 小时历史**：按设备或全局查看实时连接，支持搜索、暂停滚动和按常见应用自动归类；即使走防火墙层「内核直连」的国内连接，也会经 DNS 反查补齐域名并标注来源。
- **首页监控曲线**：概览页内置可交互的 **实时流量图** 与 **48 小时内核内存 & 节点延迟曲线**（含备用节点虚线、自动切换标记与探测失败标记），手机按住可查看任一分钟数值且不挡上下滑动。

### 5. 可选网络增强

- **国内直连整形（cake-autorate）**：在 WAN 口启用 CAKE 队列 + [cake-autorate](https://github.com/lynxthecat/cake-autorate) 动态调速，缓解满载下载时的游戏与通话卡顿；面板提供低内存安全测速并自动填入建议值（共享/剧烈波动宽带建议保持关闭）。
- **访客 Wi‑Fi**：一键创建独立 SSID、独立网桥 `br-tlguest` 与独立防火墙区（仅放行访问外网及 DHCP/DNS，隔离 LAN 与访客间互访，天然不进代理）。应用后自动自检主 Wi‑Fi 与远程运维链路，任一项异常自动撤回。

---

## 稳定性、安全与更新

- **崩溃自保**：代理内核 2 分钟内崩溃 3 次自动撤销透明代理与 DNS 接管，让全家先恢复直连上网；内核重新稳定运行 60 秒后自动切回。
- **运维链路永久直连**：路由器本机流量永远不经 TProxy；WireGuard 等远程运维网段可在编译时通过 `TL_BUILTIN_BYPASS` 写死进二进制，配置里删不掉。
- **安全试运行**：首次启用或大改配置可用 `tinylane-safe-apply 5` 启动——5 分钟内不执行 `tinylane-safe-apply confirm` 自动回退普通路由；试运行期间自动临时关闭开机自启（确认后恢复），断电重启同样安全退回。
- **高级模式双保险**：面板支持直接编辑原始 JSON（自动掩码密钥、校验定位报错行号、保护固定规则与运维链路），应用后 90 秒内未确认自动回滚。
- **零额外密码的安全面板**：
  - 仅允许绑定局域网 IP（禁止 `0.0.0.0`），通过 `http://<路由器 IP>:9999` 或 LuCI「**服务 → TinyLane**」访问；
  - 已登录 LuCI 时自动单点登录（通过 `ubus` 实时校验 LuCI 会话权限），独立访问时直接校验路由器 `/etc/shadow` 的 `root` 密码（内置纯 Go `crypt(3)` 实现，不另存密码文件）；
  - 内置登录限速、HttpOnly + `SameSite=Strict` 会话 Cookie、写接口强制 `X-TL` 头与同源 `Origin` 校验。
- **签名验证 + 自检回退的一键更新**（0.4.5+）：
  - 每天自动检查 GitHub 正式版，可选「立即更新 / 今晚 4:00 更新 / 稍后 / 跳过此版本」；自动更新默认关闭，开启后也仅在凌晨 4:00 更新正式版；
  - 更新前校验可用闪存与内存（下载前可用内存需 ≥ 更新包 + 40 MB），使用内置 Ed25519 公钥验签 `SHA256SUMS-arm64.txt.sig` 并核对解压后的二进制哈希与 ELF 架构；
  - 换版前自动备份旧版与配置（优先放闪存 `/etc/tinylane/prev`，不足时暂放内存且跳过自动更新），更新脚本脱离 procd cgroup 独立运行，重启后执行 **3 分钟 5 项自检**（内核、面板、国内网站、国外代理、wg0 握手），任一项未过或新版起不来自动退回旧版与旧配置；重启前暂存会话，面板无需重新登录。

---

## 安装与首次启动

> 目前预编译版仅提供 `linux/arm64`（在 AX3000T / OpenWrt 25.12 上测试）。其他架构请按文末步骤自行编译。

### 1. 安装依赖

```sh
apk add kmod-nft-tproxy dnsmasq-full curl ca-bundle
# 可选（启用智能限速 cake-autorate 时需要）：
apk add kmod-sched-cake kmod-ifb tc-tiny fping
```

### 2. 部署程序与配套文件

1. 从 [Releases](../../releases) 下载 `tinylane-<版本>-linux-arm64`（或 `.gz` 解压），放到 `/usr/bin/tinylane` 并加执行权限：
   ```sh
   chmod +x /usr/bin/tinylane
   ```
2. 将仓库 `files/` 目录下的文件按原路径复制到路由器（包含启动脚本 `/etc/init.d/tinylane`、`/usr/libexec/tinylane/*`、`/usr/sbin/tinylane-safe-apply`、LuCI 菜单及 `cake-autorate`）。

### 3. 准备初始配置

两种方式任选其一，写入 `/etc/tinylane/tinylane.json`：

- **方式 A（推荐，直接进面板添加订阅）**：写入下面这份最小空白配置（主线路自带 `"filter": "/.*/"`，启动后在面板里添加订阅，节点会自动生效）：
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
- **方式 B（基于完整示例）**：复制 `files/etc/tinylane/tinylane.json.example` 为 `/etc/tinylane/tinylane.json`，替换其中的占位节点（或先保留占位节点启动，进面板添加订阅后再清理示例节点）。

> 请确保 `lan.cidr` 与你路由器的局域网网段一致；如有 WireGuard 等远程管理链路，建议填入 `always_bypass.cidr`。

### 4. 安全试运行

```sh
/etc/init.d/tinylane enable
tinylane-safe-apply 5        # 启动并挂载 5 分钟自动回滚（期间临时关自启）
```

在浏览器打开 `http://<路由器 IP>:9999`（或从 LuCI「服务 → TinyLane」进入，用路由器 `root` 密码登录），确认上网和面板均正常后执行确认：

```sh
tinylane-safe-apply confirm  # 取消回滚并恢复开机自启
```

### 5. 后续更新与卸载

- **后续更新（0.4.5+）**：进入面板「规则与设置 → 设置 → 更新」，点击「检查更新 → 立即更新」即可（从 0.4.4 或更早版本升级到 0.4.5+ 需手动替换一次 `/usr/bin/tinylane`）。
- **彻底卸载**：
  ```sh
  /etc/init.d/tinylane disable && /etc/init.d/tinylane stop
  rm -rf /usr/bin/tinylane /etc/tinylane /usr/libexec/tinylane /usr/sbin/tinylane-safe-apply \
         /etc/init.d/tinylane /etc/init.d/cake-autorate /usr/share/cake-autorate \
         /usr/share/luci/menu.d/luci-app-tinylane.json \
         /usr/share/rpcd/acl.d/luci-app-tinylane.json \
         /www/luci-static/resources/view/tinylane.js
  ```
  卸载后路由器自动恢复普通路由与默认 DNS。

---

## 常用命令

```sh
tinylane mode [rule|global|direct]                                    # 查看或热切换模式
tinylane select <组名> [节点名]                                         # 查看或切换分组当前节点
tinylane conns [关键词]                                                 # 查看当前连接及命中规则
tinylane members                                                      # 查看各组经筛选/排除后的实际成员
tinylane check -c /var/run/tinylane/config.json                       # 校验生成的内核配置
tinylane gen -i /etc/tinylane/tinylane.json -o sb.json --nft t.nft    # 仅生成配置与 nft 规则，不启动
tinylane update-rules --force                                         # 强制更新内置国内规则集
tinylane version                                                      # 查看版本与内嵌 sing-box 版本
```

---

## 已知局限

- **暂不支持 IPv6 代理**：IPv6 流量不经 TinyLane，DNS 对 `AAAA` 查询直接返回空应答。
- **运行记录仅存内存**：连接历史、设备活跃记录、48 小时内存与延迟曲线重启后清空（换取零闪存写入）。
- **实测范围有限**：文首内存数字为作者单机日常负载观测值，尚未覆盖高并发大连接数压力测试，也未做与 OpenClash 的同机对比基准。
- **预编译架构与语言**：Release 预编译包目前仅提供 `linux/arm64`，面板界面目前仅提供简体中文。
- **安全试运行边界**：`tinylane-safe-apply` 计时器为普通后台进程，若路由器死机且未自动重启，无法保证按时回滚。

---

## 自行编译与可复现构建

需要 **Go 1.25+**（官方发布版固定使用 **Go 1.27.4**）和 **sing-box `v1.14.4`** 源码。编译标签为 `with_quic,with_clash_api,with_gvisor,with_utls`。

### 普通编译

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
SB=/tmp/sing-box OUT=out/tinylane-linux-arm64 GOARCH=arm64 sh build.sh

# 可选：把远程运维网段编译期写死进二进制（逗号分隔，任何配置都删不掉）
TL_BUILTIN_BYPASS=203.0.113.10/32,10.0.0.0/24 SB=/tmp/sing-box GOARCH=arm64 sh build.sh
```

### 可复现构建校验

官方发布版使用 Go `1.27.4`、`CGO_ENABLED=0 -trimpath -buildvcs=false` 与固定 `-ldflags` 构建，依赖由 sing-box 的 `go.sum` 锁定。任何人都可以编出逐字节一致的产物并对照仓库内的预签名清单校验：

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
V=0.4.6; mkdir -p dist
TL_RELEASE=1 SB=/tmp/sing-box OUT=dist/tinylane-$V-linux-arm64 GOARCH=arm64 sh build.sh
gzip -9 -n -k dist/tinylane-$V-linux-arm64
(cd dist && sha256sum tinylane-* | diff - ../release-sigs/v$V/SHA256SUMS-arm64.txt && echo 一致)
```

`release-sigs/v<版本>/` 保存作者本地离线签名的 `SHA256SUMS` 与 `.sig`（私钥不进仓库也不放 Actions Secret）。发布 Release 时 [`.github/workflows/release.yml`](.github/workflows/release.yml) 会按同样流程构建，产物 SHA256 与签名清单完全一致且通过公钥验签后才会上传附件，否则工作流直接失败。

---

## 目录结构

| 路径 | 说明 |
|---|---|
| `src/cmd/tinylane/` | 主程序源码（编译时同步进 sing-box 源码树的 `cmd/tinylane`） |
| `src/include/` | 精简协议注册表（仅注册必要协议，控制二进制体积与内存） |
| `src/patch/` | 对 sing-box 的一行只读补丁（DNS 应答旁路，用于内核直连域名反查） |
| `web/` | 移动端面板源码，`assemble.py` 拼装后经 gzip 内嵌进程序 |
| `files/` | 路由器配套文件：init 脚本、nftables / SQM / 访客 Wi‑Fi 脚本、安全试运行、LuCI 菜单、示例配置 |
| `release-sigs/` | 各正式版离线预签名的 `SHA256SUMS` 与 Ed25519 签名 |
| `test/` | 集成与截图测试脚本 |
| `docs/` | Logo 与演示截图 |

---

## 致谢与许可

- [sing-box](https://github.com/SagerNet/sing-box)（GPL-3.0-or-later）：代理内核。TinyLane 与其静态链接，整体按 **GPL-3.0-or-later** 开源（见 [`LICENSE`](LICENSE)）。
- [cake-autorate](https://github.com/lynxthecat/cake-autorate)（GPL-2.0，见 `files/usr/share/cake-autorate/LICENCE.md`）。
- 面板视觉规范与系统色值参考 [gotired/apple-design-skills](https://github.com/gotired/apple-design-skills)（未复制代码），与 Apple Inc. 无关。
- TinyLane 为独立开源项目，与 sing-box 官方无隶属或认可关系。
