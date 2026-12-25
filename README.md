<div align="center">

<img src="docs/logo.png" alt="TinyLane Logo" width="120" />

# TinyLane

**小路由器的全家透明代理，一个二进制装上就分流**

一款面向 **128–256 MB 内存 OpenWrt 路由器**、**单二进制交付**、**最小内存优先**的家庭透明代理与路由管理工具——将精简 sing-box 内核、守护进程、看门狗与 ~90 KB 中英双语移动端面板全部收进一个文件里。

[![OpenWrt 25.12](https://img.shields.io/badge/OpenWrt-25.12-00B5E2?logo=openwrt&logoColor=white)](https://github.com/sprigly/tinylane/releases)
[![sing-box 1.14.4](https://img.shields.io/badge/sing--box-1.14.4-F05138)](src/include/registry.go)
[![Arch arm64](https://img.shields.io/badge/Arch-linux%2Farm64-5856D6)](#三快速安装与构建)
[![CI](https://img.shields.io/github/actions/workflow/status/sprigly/tinylane/ci.yml?branch=main&label=CI)](https://github.com/sprigly/tinylane/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-16A34A)](LICENSE)
[![GitHub Release](https://img.shields.io/github/v/release/sprigly/tinylane?color=6366F1)](https://github.com/sprigly/tinylane/releases)

**中文** | [English](README.en.md) | 🤖 [**让 AI 帮你部署（AI 自动部署指南）**](docs/AI-DEPLOY.md)

<br />

<img src="docs/screenshots/preview-1.png" alt="TinyLane 概览、节点与设备管理界面" width="860" />

</div>

> [!TIP]
> **想让 AI 帮你自动部署到路由器？**  
> 直接把 **[AI 自动部署指南（`docs/AI-DEPLOY.md`）](docs/AI-DEPLOY.md)** 链接发给 Claude Code、Codex、Cursor、Antigravity、OpenClaw 或 ChatGPT 等具备终端/SSH 能力的 AI 助手即可。文档内置完整的**防锁死安全红线、只读环境体检、官方 Ed25519 验签、最小配置预校验与 5 分钟自动回滚试运行流程**，AI 照着一步步做完并验收交付。

---

## 目录

- [界面预览](#界面预览)
- [一、我们解决什么痛点？](#一我们解决什么痛点)
- [二、核心优势：为什么选择 TinyLane？](#二核心优势为什么选择-tinylane)
- [三、快速安装与构建](#三快速安装与构建)
- [四、全功能导览](#四全功能导览)
  - [4.1 三种上网模式与总开关](#41-三种上网模式与总开关)
  - [4.2 订阅、节点、自动出口识别与动态分组](#42-订阅节点自动出口识别与动态分组)
  - [4.3 看门狗双层探测、快速切换与断网保护](#43-看门狗双层探测快速切换与断网保护)
  - [4.4 自定义规则、远程规则集与国内 IP 核内直连](#44-自定义规则远程规则集与国内-ip-核内直连)
  - [4.5 设备三态管理、按设备分流与访客管控](#45-设备三态管理按设备分流与访客管控)
  - [4.6 实时连接、24 小时历史、广告拦截日志与 48 小时曲线](#46-实时连接24-小时历史广告拦截日志与-48-小时曲线)
  - [4.7 可选增强：cake-autorate 智能限速与访客 Wi-Fi](#47-可选增强cake-autorate-智能限速与访客-wi-fi)
  - [4.8 GitHub 版本检测、离线验签与自检回退更新](#48-github-版本检测离线验签与自检回退更新)
- [五、系统架构、目录分层与安全设计](#五系统架构目录分层与安全设计)
- [六、常用命令与卸载速查表](#六常用命令与卸载速查表)
- [七、常见问题（FAQ）与已知局限](#七常见问题faq与已知局限)
- [八、项目目录与开源协议](#八项目目录与开源协议)

---

## 界面预览

> 以下全部为移动端实机界面拼图（演示数据）：

<table>
  <tr>
    <td align="center">
      <img src="docs/screenshots/preview-1.png" alt="概览、节点与设备管理" width="840" /><br />
      <sub><b>概览（实时流量与 4 项指标胶囊） · 节点搜索、链式标记与按延迟重排 · 设备三态与按设备广告拦截</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/preview-2.png" alt="订阅、规则集与日志拦截管理" width="840" /><br />
      <sub><b>订阅实时流量与后台校准 · 规则集 ↑↓ 调序、开关与在线源 · 按设备 DNS 广告拦截日志</b></sub>
    </td>
  </tr>
  <tr>
    <td align="center">
      <img src="docs/screenshots/preview-3.png" alt="SOCKS5 链式落地、DNS Hosts 与一键网络体检" width="840" /><br />
      <sub><b>SOCKS5 / HTTP 链式落地与快捷拆分 · DNS 乐观缓存与自定义 Hosts · 一键 5 项并发网络体检</b></sub>
    </td>
  </tr>
</table>

---

## 一、我们解决什么痛点？

在 128–256 MB 内存的家用小路由器上跑全家透明代理，几乎所有人都会踩到这 **6 个高频痛点**：

| 常见痛点 | 传统方案为什么搞不定 | TinyLane 的解法 |
| :--- | :--- | :--- |
| **1. 小内存路由器动不动 OOM 死机** | 大型代理套件动辄吃掉上百 MB 内存，加上前端面板、Ruby/Python/Node 依赖与大量全量协议，256 MB 路由器跑几天就卡死或反复重启。 | **单二进制静态链接精简 sing-box 内核**（只注册必要协议），国内 IP 在 nftables 层直接绕过内核；配合 `GOMEMLIMIT` 软上限（默认内核 40 MB、守护进程 24 MB）与 `oom_score_adj` 优先保护网络。 |
| **2. 节点时好时坏，看网页一直转圈** | 传统延迟测速要连续失败好几分钟才切换，遇到 QUIC 间歇丢包或假通节点干脆不切；或者宽带波动一下就把全组节点乱切一通。 | 内置**延迟 + 吞吐双层看门狗**与 **15 秒快速复测**；监听内核批量超时日志立刻触发复测；同时直连检测国内目标，确认是自家宽带断网时暂停切换、不累计失败。 |
| **3. 改错配置把自己锁在门外** | 远程折腾路由器规则、防火墙或访客 Wi‑Fi，一旦配错断网，回家前连 SSH 和 WireGuard 都连不上。 | 路由器本机流量永远不经 TProxy，远程运维网段可编译期写死直连；提供 **`tinylane-safe-apply` 5 分钟安全试运行**（期间自动关自启，断电重启亦回退）、高级模式 **90 秒未确认自动回滚**与内核崩溃自保直连。 |
| **4. 国内直连加速后变成“黑盒”** | 为了省 CPU 在防火墙层绕过代理内核后，面板里的实时连接、24 小时日志和设备今日流量全都看不到国内流量了。 | 对 sing-box 仅加**一行只读 DNS 应答旁路补丁**，配合守护进程定时零分配扫描 `nf_conntrack` 与独立 `inet tinylane_acct` 计数表，内核直连照样能标出域名和完整流量。 |
| **5. 休眠设备误判在线、全家需求难统一** | Mac 合盖 Power Nap 挂着一堆残留连接导致永远显示在线；手机想走美国、电脑想走日本、访客手机只想直连，配置起来非常繁琐。 | 综合 `hostapd`、`ip neigh`、租约与出站流量区分 **在线 / 休眠 / 离线**并自动清理离线残留连接；支持按设备配置 **「国内直连，国外走某组」** 与访客隔离。 |
| **6. 路由器升级怕变砖、怕被篡改** | 手动下载覆盖二进制麻烦且容易空间不足，一旦新版起不来或依赖异常，全家直接断网。 | **可复现构建 + 离线 Ed25519 验签**；面板一键更新前精算闪存与内存余量，备份旧版与配置，换版后执行 **3 分钟 5 项自检（含 `wg0`）**，任一项不通过或新版起不来自动退回旧版。 |

---

## 二、核心优势：为什么选择 TinyLane？

1. **围绕最小内存打磨的嵌入式工程**
   - 作者在 **小米 AX3000T（OpenWrt 25.12，256 MB RAM）** 上长期日常自用并持续迭代；家庭日常负载下实测观测值约为 **内核 ~35 MB、守护进程与面板 20–28 MB，路由器剩余可用内存 77–93 MB**（单机观测数据，详见[已知局限](#七常见问题faq与已知局限)）。
   - 代理内核与守护进程虽出自同一个可执行文件，但以**双进程隔离**运行（`tinylane daemon` 看护 `tinylane run`）：内核异常不会带走面板；内存紧张时通过 `oom_score_adj`（内核 `-800` / 守护进程 `-500`）优先保住核心转发；可用内存低于 40 MB 时自动拒绝高开销测速。
   - 面板前端压缩后仅约 **90 KB**（含图标内联与原生中英双语一键切换，零外部 CDN、零额外路由器内存），直接内嵌进二进制；所有连接历史、DNS 拦截记录、设备活跃记录、48 小时内存与延迟曲线只存在内存中（tmpfs / 固定上限环形缓冲），**不反复写闪存**。
2. **国内 IP 核内直连，性能与可观测性兼得**
   - 规则模式下自动解析 `geoip-cn.srs` 生成 nftables `@cn4` 集合，国内流量在内核态直接转发，不经过 TProxy 和代理核心，延迟更稳、CPU 更省；同时对全局代理设备与自定义代理 IP 段自动放行进 TProxy。
   - 守护进程结合 DNS 旁路反查表与 `/proc/net/nf_conntrack` 将绕过代理的国内连接标上域名，并入实时连接、24 小时历史与设备统计，真正做到“既省资源又看得清”。
3. **快速、克制、不乱跳的故障切换看门狗**
   - 不仅测延迟（`generate_204`），还通过独立隐藏入口 `tl-probe` 周期性做小包下载/上传吞吐探测，避免节点“能 ping 通但拉不动流量”。
   - 当前节点单次探测失败即进入快速复测（默认 15 秒一次，30 秒内过半失败即切走）；内核 20 秒内成批报 QUIC / 握手超时也会立刻触发复测；顺带监测备用节点延迟，切走后设 5 分钟冷却防止来回震荡。
   - 每个组支持单独开启 **断网保护（Kill Switch）**：组内无可用节点时直接阻断而不回落直连，适合对出口地区有严格要求的网站。
4. **全链路“防锁死”安全网**
   - **崩溃自保**：内核 2 分钟内崩 3 次自动撤销透明代理和 DNS 接管，让全家先恢复直连；内核重新稳定 60 秒后自动切回。
   - **运维直连写死**：通过编译参数 `TL_BUILTIN_BYPASS` 将 WireGuard 等远程运维网段硬编码进二进制，任何配置文件改动都删不掉。
   - **试运行与回滚**：命令行提供 `tinylane-safe-apply`（试运行期自动停开机自启，断电重启也能回普通路由）；面板高级模式编辑原始 JSON 前完整校验并标出错误行号，应用后 90 秒内未确认自动回滚。
5. **零额外密码的安全面板与单点登录**
   - 面板仅允许绑定局域网 IP（配置 `0.0.0.0` 直接拒绝），可通过 `http://<路由器 IP>:9999` 或 LuCI「**服务 → TinyLane**」访问。
   - 已登录 LuCI 时自动通过 `ubus session access` 完成单点登录，LuCI 退出后面板会话同步失效；独立访问时使用纯 Go 实现的 `crypt(3)` 直接校验 `/etc/shadow` 的 `root` 密码，无需维护第二套密码。
   - 全部写接口强制校验 `X-TL` 自定义头、`Origin` 同源检查、HttpOnly + `SameSite=Strict` Cookie 与每 IP + 全局双层登录限速。
6. **可复现构建与 Ed25519 离线验签自更新**
   - 发布版锁定 Go `1.27.4` 与 `sing-box v1.14.4`，任何人都能编出逐字节一致的二进制；作者私钥仅在本地离线签名，不进仓库也不存 Actions Secret，CI 验签和哈希逐字节一致后才附到 Release。
   - 路由器一键更新先验签、算空间、备份旧版与配置、脱离 procd cgroup 替换重启（重启前暂存会话免重新登录），再执行 3 分钟 5 项自检，失败或换版中途断电均可自动补回旧版。

---

## 三、快速安装与构建

- **系统要求**：OpenWrt 25.12（使用 `apk` 包管理，支持 nftables TProxy）
- **预编译架构**：目前 Release 仅提供 `linux/arm64`（在小米 AX3000T 上测试），其他架构请按方式二自行编译
- **🤖 AI 代劳部署**：不想手动敲命令？直接把 **[`docs/AI-DEPLOY.md`](docs/AI-DEPLOY.md)** 发给你的 AI 助手，按内置防断网流程全自动体检、验签、部署并验收。

### 方式一：下载预编译二进制安装（推荐）

#### 1. 安装依赖

```sh
apk add kmod-nft-tproxy dnsmasq-full curl ca-bundle

# 可选（仅启用 cake-autorate 智能限速时需要）：
apk add kmod-sched-cake kmod-ifb tc-tiny fping
```

#### 2. 放入程序与配套文件

1. 前往 [GitHub Releases](https://github.com/sprigly/tinylane/releases) 下载最新版 `tinylane-<版本>-linux-arm64`（或 `.gz` 解压），放置到 `/usr/bin/tinylane` 并加执行权限：
   ```sh
   chmod +x /usr/bin/tinylane
   ```
2. 将本仓库 `files/` 目录下的文件按原路径复制到路由器（包含 `/etc/init.d/tinylane`、`/usr/libexec/tinylane/*`、`/usr/sbin/tinylane-safe-apply`、LuCI 菜单及 `cake-autorate`）。

#### 3. 写入初始配置

将以下**最小空白配置**保存为 `/etc/tinylane/tinylane.json`（请确保 `lan.cidr` 与你的局域网一致；主线路自带 `"filter": "/.*/"`，启动进面板添加订阅后节点会自动生效）：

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

> 也可以直接复制 [`files/etc/tinylane/tinylane.json.example`](files/etc/tinylane/tinylane.json.example) 为 `/etc/tinylane/tinylane.json` 并按需修改；如有 WireGuard 等远程管理链路，建议填入 `always_bypass.cidr`。

#### 4. 安全试运行并确认

```sh
/etc/init.d/tinylane enable
tinylane-safe-apply 5        # 启动并挂 5 分钟自动回滚（期间临时关闭开机自启）
```

打开浏览器访问 `http://<路由器 IP>:9999`（或从 LuCI「**服务 → TinyLane**」免密进入，独立登录使用路由器 `root` 密码）。确认面板与上网均正常后执行确认：

```sh
tinylane-safe-apply confirm  # 取消回滚并恢复开机自启
```

> **后续更新说明（0.4.5+）**：装好后无需再手动换文件，直接在面板 **设置 → 系统与更新 → 检查更新** 一键升级即可（从 0.4.4 或更早版本升级到 0.4.5+ 需手动替换一次 `/usr/bin/tinylane`）。

### 方式二：从源码本地编译与可复现构建

编译需要 **Go 1.25+**（官方发布版固定使用 **Go 1.27.4**）与 **sing-box `v1.14.4`** 源码。编译标签：`with_quic,with_clash_api,with_gvisor,with_utls`。

```sh
# 1. 拉取 sing-box v1.14.4 源码
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box

# 2. 编译 linux/arm64（其他架构改 GOARCH 即可）
SB=/tmp/sing-box OUT=out/tinylane-linux-arm64 GOARCH=arm64 sh build.sh

# 3. 可选：把远程运维网段编译期写死进二进制（逗号分隔，任何配置都无法删除）
TL_BUILTIN_BYPASS=203.0.113.10/32,10.0.0.0/24 SB=/tmp/sing-box GOARCH=arm64 sh build.sh

# 4. 可复现构建校验（对比仓库内离线签名清单 release-sigs/v<版本>/）
V=0.6.0; mkdir -p dist
TL_RELEASE=1 SB=/tmp/sing-box OUT=dist/tinylane-$V-linux-arm64 GOARCH=arm64 sh build.sh
gzip -9 -n -k dist/tinylane-$V-linux-arm64
(cd dist && sha256sum tinylane-* | diff - ../release-sigs/v$V/SHA256SUMS-arm64.txt && echo 一致)
```

---

## 四、全功能导览

### 4.1 三种上网模式与总开关
- **规则分流（默认）**：国内网站与国内 IP 直连，其余按规则走代理。
- **全局代理**：除标为「📌 固定」的规则外，全部走主线路。
- **全局直连**：代理内核待命，路由器表现等同普通路由器。
- **总开关**：面板顶部一键关闭「启用代理」后立刻撤销透明代理与 DNS 接管，全家直连上网，面板照常可访问。

### 4.2 订阅、节点、自动出口识别与动态分组
- **多格式订阅、协议与链式落地（0.6.0+）**：支持 Clash / mihomo YAML（含 `dialer-proxy`）、sing-box JSON、Base64 / 明文分享链接与表单添加（内置 `IP:端口:用户:密码` 一键拆分）；支持 **Hysteria2（含自动 MTU 修正）、VLESS（Reality / WS / gRPC / HTTPUpgrade）、VMess、Trojan、Shadowsocks（obfs / v2ray-plugin）、TUIC、AnyTLS、SOCKS5、HTTP(S)**；支持任意节点设置前置链式代理（`detour`，自动拦截循环引用并省略落地域名本地解析防污染）与按需导出全协议标准分享链接（`/state` 零密钥暴露）。
- **安全导入、差异预览与实时流量**：可设每天 / 每周定时更新；更新前展示新增 / 移除 / 变更差异，按关键词自动过滤「剩余流量」「到期时间」等假节点；自动解析 `Subscription-Userinfo` 响应头展示流量进度条与到期预警，并叠加本地代理节点实时流量自动刷新、后台同步机场后自动校准；手动添加的节点与链式配置永久保留不被覆盖；支持 Clash 证书 SHA256 指纹自动转换为 sing-box 公钥固定。
- **自动出口检测、11 项解锁探测与快捷筛选**：新导入或参数变更的节点自动串行探测一次实际出口 IP、国家地区与运营商，按节点参数指纹缓存；支持按需 4 并发一键探测 11 项 AI 与流媒体解锁（ChatGPT / Claude / Gemini / Google 搜索 + Netflix / Disney+ / YouTube / TikTok / Spotify / Bilibili / 动画疯），以及节点搜索、隐藏超时、顶部快捷「＋ 添加」、「优先级 / 按延迟」切换与一键「按延迟重排」固化故障切换顺序。
- **动态分组**：每个组 = **手选成员（拖拽排优先级）+ 名称包含自动加入 − 名称包含排除**，订阅更新或删节点后自动重算成员。

### 4.3 看门狗双层探测、快速切换与断网保护
- **延迟 + 吞吐双检测**：常规轮询测 `generate_204` 延迟，并按间隔经专用隐藏组 `tl-probe` 做小包下载 + 上传吞吐测试；高优先级节点连续恢复且测速达标后自动切回；手动锁定节点后暂停自动切换（默认 60 分钟）。
- **快速切换（0.4.5+）**：当前节点单次探测失败即进入快速复测（默认 15 秒一次，30 秒内过半失败立即切走）；代理内核 20 秒内成批输出 QUIC / 握手超时日志时立即触发提前复测；顺带探测备用节点延迟，快速切走后 5 分钟内不切回防止抖动。
- **上游断网判定与断网保护**：所有节点探测失败时会直连测试国内目标，宽带中断时不切不计数；开启分组「断网保护」后，组内节点全挂时宁可断开也不泄露到直连或其他线路。

### 4.4 自定义规则、远程规则集与国内 IP 核内直连
- **自定义规则**：支持按完整域名、域名后缀、关键词、正则、IP 段、端口、来源 IP 匹配，去向可选任意分组、节点、直连或拒绝；手机端长按拖动调整优先级；标为「📌 固定」的规则在全局代理和设备全局模式下也生效。
- **远程规则集、在线预设库、后台进度下载与按设备去广告日志**：内置 `geosite-cn.srs` / `geoip-cn.srs` 支持自定义在线镜像源与更新周期；「添加规则集」按需拉取在线预设清单（[`presets/rulesets.json`](presets/rulesets.json)，4 大分类 22 项活跃轻量源，零路由器常驻内存）；规则集支持 `↑↓` 调序、独立启停开关、真实百分比平滑进度条与后台下载；拦截类规则集自动同步下发 DNS 层 `NXDOMAIN` 拦截并按设备统计今日拦截次数与明细（约 16 KB 固定内存，自动剥离私网 ECS 不外泄，支持误杀一键放行）。
- **域名路由诊断（真实 `.srs`/`.json` 匹配）、快捷规则与规则导入**：支持输入任意域名（可选指定局域网设备）秒查本地 DNS、按真实内核顺序匹配自定义规则/远程规则集/`geosite-cn` 并给出最终出站；在连接列表里点 `⋯` 一键加直连或分组规则；支持粘贴或上传 Clash 规则行、域名列表或整份配置，预览确认后再导入。
- **DNS 乐观缓存、自定义 Hosts、国内 IP 核内直连与屏蔽 QUIC**：「设置 → 网络优化 → DNS」开放 `optimistic` 乐观缓存（默认开，TTL 过期先 0ms 返回再后台刷新）、`cache_capacity` 缓存条目上限（默认 2048）与多行自定义静态 Hosts；规则模式下国内 IP 在防火墙层直接放行，支持一键屏蔽 QUIC（UDP 443）缓解海外流媒体断流与限速。

### 4.5 设备三态管理、按设备分流与访客管控
- **自动发现与三态展示**：结合 `hostapd`、`ip neigh`、DHCP 租约与出站流量区分 **在线 / 休眠 / 离线**，自动清理离线超过 2 分钟设备的残留连接；实时展示设备类型、Wi‑Fi 频段与信号强度、含内核直连在内的今日流量。
- **按设备指定模式**（自动绑定并按 MAC 追踪变化的 DHCP IP，自定义规则始终优先）：
  - `跟随全局` / `全局代理` / `全局直连`；
  - **国内直连，国外走某组**：国内站点与国内 IP 照常核内直连，海外走指定分组（如手机走美国组、Mac 走日本组）；
  - **全部走组（含国内）**：该设备全部流量走指定分组。
- **访客、拉黑与踢下线**：按 MAC 标为访客（仅直连）、可选「新设备默认算访客」；支持防火墙层拉黑、Wi‑Fi 踢下线（单次断开或禁止重连 5 分钟 / 1 小时 / 24 小时），并拦截对当前登录设备自身的误操作。

### 4.6 实时连接、24 小时历史、广告拦截日志与 48 小时曲线
- **5 标签日志中心、一键网络体检与断流**：日志页采用 `设备 · 连接 · 24h · 拦截 · 事件` 5 等分标签与右上角「网络体检」「诊断域名」入口（支持一键 5 项并发实测国内直连、海外代理、本地 DNS、主线路出口与系统内存）；支持按设备或全部查看、关键词搜索、暂停滚动、单条 / 按设备 / 一键全部断开连接、按常见应用归类，以及按设备筛选今日 DNS 广告拦截记录并一键放行误杀域名；防火墙层放行的国内连接标注为「内核直连」并经 DNS 反查补齐域名。
- **可交互监控曲线**：概览页提供 **实时流量图** 与 **48 小时内核内存 & 节点延迟曲线**（含 Go 堆内存细线、备用节点虚线、橙色切换标记与红色失败标记），手机按住可查看任一分钟数值且不干扰页面上下滑动。

### 4.7 可选增强：cake-autorate 智能限速与访客 Wi-Fi
- **国内直连优化（cake-autorate）**：WAN 口启用 CAKE 队列并配合 [cake-autorate](https://github.com/lynxthecat/cake-autorate) 按延迟动态调速，缓解满载下载时的卡顿；面板内置受低内存保护的测速功能并自动填入建议值（共享/剧烈波动宽带建议保持关闭）；支持调整直连 TCP 拨号超时。
- **独立访客 Wi‑Fi**：一键创建独立 SSID、网桥 `br-tlguest` 与隔离防火墙区（仅放行外网及 DHCP/DNS，隔离 LAN 与访客间互访，天然仅直连）。开启时自动校验主 Wi‑Fi `hostapd` 状态与远程运维链路 ping，任一项异常自动撤回。
- **零 SDK Webhook 异常推送**：填入链接即可自动适配 Bark / 飞书 / 企业微信 / 钉钉 / Telegram / ntfy / 通用 JSON，按需推送系统异常、订阅更新失败与自动升级消息，内置 30 秒去重与每小时限流。

### 4.8 GitHub 版本检测、离线验签与自检回退更新
- **自动与手动检查（SemVer 发行规范）**：支持自定义检查频率（默认每小时，可选 1 / 6 / 12 / 24 小时，接入 GitHub `ETag` 条件缓存免消耗限额），遵循 [`docs/RELEASING.md`](docs/RELEASING.md) 规范（正式版与滚动 `Prerelease-Alpha` 测试入口双公钥严格隔离，按版本号原子校验清单）；有新版时弹窗展示更新说明，支持「立即更新 / 今晚 4:00 更新 / 稍后 / 跳过这个版本」。
- **全流程安全换版**：下载前核对闪存与可用内存（可用内存需 ≥ 更新包 + 40 MB）→ 用内置 Ed25519 公钥验签 `SHA256SUMS-arm64.txt.sig` → 校验解压后 SHA256 与 ELF 架构 → 备份旧版与配置（闪存优先，不足暂放内存且跳过自动更新）→ 独立会话换版重启（保留登录会话）→ 3 分钟 5 项自检（内核、面板、国内、国外、`wg0`）→ 失败或超时自动退回旧版与旧配置；也可随时在设置页手动「退回上一版」。

---

## 五、系统架构、目录分层与安全设计

### 系统架构总览

```mermaid
flowchart TD
    LAN["局域网设备（手机 / 电脑 / 电视 / 访客）"] --> NFT["nftables（table inet tinylane · prerouting）"]
    LAN --> ACCT["nftables（table inet tinylane_acct · 纯流量计数）"]

    NFT -->|"国内 IP (@cn4) / 运维绕过 / 访客 / IPv6"| DIRECT["Linux 内核直连转发（不经代理内核）"]
    NFT -->|"其余 TCP / UDP 流量（TProxy :7893）"| CORE["tinylane run（精简 sing-box 1.14.4 内核 · OOM -800）"]

    DNS["dnsmasq（LAN DNS）"] -->|"上游 127.0.0.1#1053"| CORE
    CORE -->|"只读 DNS 应答旁路（rdns.sock）"| DAEMON["tinylane daemon（守护进程 · OOM -500）"]
    CORE <-->|"clash_api（仅 127.0.0.1:9090）"| DAEMON
    DIRECT -.->|"/proc/net/nf_conntrack 5s 采样"| DAEMON
    ACCT -.->|"每设备今日流量统计"| DAEMON

    DAEMON --> PANEL["移动端 Web 面板（~90 KB 中英双语内嵌 · LAN IP:9999 · LuCI SSO）"]
    DAEMON --> WD["看门狗（延迟 + 吞吐 + 15s 快速复测 + 上游断网判定）"]
    DAEMON --> OTA["OTA 自更新（Ed25519 验签 · 独立辅助脚本 · 3 分钟自检回滚）"]
```

### 路由器目录分层（闪存 vs 内存）

TinyLane 严格区分持久配置与运行时数据，避免小路由器闪存反复擦写：

```text
/usr/bin/tinylane                     # 唯一主程序（内核 + 守护进程 + 内嵌 ~90 KB 双语面板）
/etc/tinylane/                        # 【闪存】仅存低频持久文件
├── tinylane.json                     # 主配置文件
├── egress.json                       # 节点出口地区缓存（按参数指纹失效）
├── ruleset/                          # geosite-cn.srs / geoip-cn.srs 及自定义规则集
├── update.json                       # 更新检查状态与跳过版本记录
└── prev/                             # 上一版压缩备份与旧配置（闪存足够时使用）

/var/run/tinylane/                    # 【内存 tmpfs】运行时生成文件
├── config.json                       # 自动生成的 sing-box 配置
├── tinylane.nft / acct.nft           # 自动生成的透明代理与计数 nftables 规则
├── memlimit                          # 动态热调内核 GOMEMLIMIT 控制文件
└── env / sqm.env / guest.env         # Shell 辅助脚本环境变量

/tmp/tinylane/                        # 【内存 tmpfs】日志与缓存（重启自动清空，零闪存磨损）
├── history.log / history.log.1       # 24 小时连接历史（环形上限约 2 MB）
├── events.log                        # 最近 300 条系统与切换事件（上限 128 KB）
├── acct.json                         # 当日按设备流量统计
├── rdns.sock                         # 内核 DNS 反查、广告拦截统计与出站流量 Unix Socket
└── cache.db                          # sing-box 手动节点选择缓存
```

- **最小暴露面**：`clash_api`、测试代理与看门狗探测入站强制仅监听 `127.0.0.1`；Web 面板禁止监听 `0.0.0.0`，只监听局域网 IP。
- **不存额外密码**：面板登录直接复用 LuCI 会话（`ubus` 校验 `luci-app-tinylane` 写权限）或 `/etc/shadow` 的 `root` 密码，不在配置文件里保存登录口令或哈希。

---

## 六、常用命令与卸载速查表

### 常用 CLI 命令

| 命令 | 功能 |
| :--- | :--- |
| `tinylane mode [rule\|global\|direct]` | 查看或热切换运行模式（不重启内核） |
| `tinylane select <组名> [节点名]` | 查看分组候选或切换当前节点 |
| `tinylane conns [关键词]` | 查看当前活动连接、出站链与命中规则 |
| `tinylane members` | 打印各组经手选、筛选与排除后的实际成员 |
| `tinylane check -c /var/run/tinylane/config.json` | 调用内核完整校验生成的 sing-box 配置 |
| `tinylane gen -i /etc/tinylane/tinylane.json -o sb.json --nft t.nft` | 仅生成配置与 nftables 规则，不启动服务 |
| `tinylane update-rules --force` | 强制重新下载 `geosite-cn.srs` / `geoip-cn.srs` |
| `tinylane-safe-apply 5` / `confirm` / `rollback` | 启动 5 分钟安全试运行 / 确认保留 / 立即回滚 |
| `tinylane version` | 查看 TinyLane 与内嵌 sing-box 版本号 |

### 彻底卸载

```sh
/etc/init.d/tinylane disable && /etc/init.d/tinylane stop
rm -rf /usr/bin/tinylane /etc/tinylane /usr/libexec/tinylane /usr/sbin/tinylane-safe-apply \
       /etc/init.d/tinylane /etc/init.d/cake-autorate /usr/share/cake-autorate \
       /usr/share/luci/menu.d/luci-app-tinylane.json \
       /usr/share/rpcd/acl.d/luci-app-tinylane.json \
       /www/luci-static/resources/view/tinylane.js
```

卸载后路由器自动恢复普通路由与默认国内 DNS。

---

## 七、常见问题（FAQ）与已知局限

### 常见问题

**Q：刚安装完还没有节点，怎么直接打开面板添加订阅？**  
A：按[第三节 · 最小空白配置](#3-写入初始配置)写入配置即可启动。默认主线路带有 `"filter": "/.*/"`，空节点时会自动以直连方式合法启动；进入面板添加订阅并应用后，所有节点会自动加入主线路立即生效。

**Q：从 0.4.4 或更早版本升级到 0.4.5+ 为什么不能在面板点更新？**  
A：自更新模块是在 0.4.5 才加入的，旧版本没有该接口。手动替换一次 `/usr/bin/tinylane` 到 0.4.5+ 后，之后的所有正式版都可以在面板「设置 → 系统与更新」里一键升级。

**Q：路由器闪存只剩几 MB，还能在面板里一键更新吗？**  
A：更新前程序会自动测算闪存和可用内存。如果闪存只够放新版、放不下旧版备份，会把上一版临时存在内存（`/tmp/tinylane-prev`，自检通过后保留 24 小时，低内存时提前释放），此时**禁止 4:00 自动更新**，但仍允许你手动确认更新；若可用内存低于「更新包 + 40 MB」，则会直接拒绝并提示还差多少 MB。

**Q：面板提示要输密码，密码是什么？**  
A：与你登录路由器 SSH / LuCI 的 `root` 密码完全相同（没有独立面板密码）。如果你已经登录了 LuCI，直接点左侧「服务 → TinyLane」会自动单点登录。

**Q：为什么内存占用可以调低到 30 MB，会断网吗？**  
A：「内核内存上限」调节的是 Go 运行时的软上限 `GOMEMLIMIT`（不含约 23 MB 静态程序本身）。到达上限只会让 GC 更积极回收并归还系统，不会杀进程也不会断网，只是在大流量场景下 CPU 占用会略高一点。

### 已知局限

- **暂不支持 IPv6 代理**：IPv6 流量不经过 TinyLane，DNS 对 `AAAA` 记录直接回空。
- **运行记录仅存内存**：连接历史、设备活动记录与 48 小时曲线在路由器重启后清空。
- **内存实测范围有限**：文首内存数据为作者在小米 AX3000T 家庭日常负载下的观测值，尚未覆盖高并发大连接数长时间压测，也未与 OpenClash 做同机对比基准。
- **预编译架构**：预编译 Release 目前仅提供 `linux/arm64`，其他架构请按第三节自行编译。
- **安全试运行边界**：`tinylane-safe-apply` 计时器是普通后台进程，如果路由器彻底卡死但未重启，无法保证按时回滚。

---

## 八、项目目录与开源协议

```text
tinylane/
├── src/
│   ├── cmd/tinylane/         # 主程序源码（编译时同步进 sing-box 源码树的 cmd/tinylane）
│   ├── include/              # 精简协议注册表（减小二进制体积与常驻内存）
│   └── patch/                # 对 sing-box 的只读 DNS 应答与拦截日志旁路补丁
├── web/                      # 移动端面板源码，assemble.py 拼装后经 gzip 内嵌
├── presets/                  # 在线规则集预设清单（rulesets.json，面板按需拉取、零路由器常驻内存）
├── docs/                     # AI 自动部署指南（AI-DEPLOY.md）、发行规范（RELEASING.md）、图标与双语截图
├── files/                    # 路由器配套文件（init / nft / SQM / 访客 Wi‑Fi / safe-apply / LuCI）
├── release-sigs/             # 各正式版离线预签名的 SHA256SUMS 与 Ed25519 签名
├── test/                     # 集成测试与界面截图脚本
├── build.sh                  # 可复现构建脚本
└── .github/workflows/        # CI 单元测试、滚动 Prerelease-Alpha 与正式版离线签名发布（ci.yml / release.yml）
```

### 致谢与许可

- [sing-box](https://github.com/SagerNet/sing-box)（GPL-3.0-or-later）：代理内核。TinyLane 与其静态链接，因此整体按 **[GPL-3.0-or-later](LICENSE)** 开源。
- [cake-autorate](https://github.com/lynxthecat/cake-autorate)（GPL-2.0，见 [`files/usr/share/cake-autorate/LICENCE.md`](files/usr/share/cake-autorate/LICENCE.md)）。
- 面板外观设计规范与系统色值参考 [gotired/apple-design-skills](https://github.com/gotired/apple-design-skills)（未复制其代码），与 Apple Inc. 无关。
- TinyLane 是独立开源项目，与 sing-box 官方无隶属或认可关系。
