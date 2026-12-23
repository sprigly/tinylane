<div align="right">
  <b>简体中文</b> &nbsp;|&nbsp; <a href="README.en.md">English</a>
</div>

<br />

<div align="center">
  <img src="docs/logo.png" width="116" alt="TinyLane Logo" />
  <h1>TinyLane</h1>
  <p><b>专为 128–256 MB 小内存路由器打造的 OpenWrt 全家透明代理</b></p>
  <p>一个二进制文件 = 精简 sing-box 内核 + 守护进程 + 52 KB 移动端面板</p>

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
    <a href="#核心亮点">核心亮点</a> &nbsp;·&nbsp;
    <a href="#架构与低内存设计">架构设计</a> &nbsp;·&nbsp;
    <a href="#功能一览">功能一览</a> &nbsp;·&nbsp;
    <a href="#快速安装">快速安装</a> &nbsp;·&nbsp;
    <a href="#自行编译">自行编译</a> &nbsp;·&nbsp;
    <a href="CHANGELOG.md">更新日志</a>
  </p>
</div>

<br />

<div align="center">
  <img src="docs/screenshots/preview-1.png" width="760" alt="概览 · 节点 · 设备" />
  <br />
  <sub>概览监控曲线 · 节点与故障切换 · 设备管理（演示数据）</sub>
</div>

<br />

<details>
  <summary><b>展开更多界面截图（订阅 · 规则 · 设置）</b></summary>
  <p align="center">
    <br />
    <img src="docs/screenshots/preview-2.png" width="760" alt="订阅 · 规则 · 设置" />
  </p>
</details>

<br />

---

## 核心亮点

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🪶 极致省内存，小路由稳跑</h3>
      精简协议注册表 + 国内 IP 防火墙层直连 + Go <code>GOMEMLIMIT</code> 软上限。<br />
      小米 AX3000T（256 MB）日常实测：内核 <b>~35 MB</b>、面板 <b>20–28 MB</b>、可用余量 <b>77–93 MB</b>。
    </td>
    <td width="50%" valign="top">
      <h3>⚡ 快速故障切换，断网不乱切</h3>
      延迟 + 吞吐双层看门狗，单次失败即进入 <b>15 秒快速复测</b>；内核批量报超时自动触发复测；宽带本身断网时暂停切换；支持分组级 <b>断网保护（Kill Switch）</b>。
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ 防锁死安全网</h3>
      内核与面板双进程隔离，2 分钟崩 3 次自动撤回代理保直连；远程运维网段可编译期写死直连；提供 <b>5 分钟安全试运行</b> 与高级编辑 <b>90 秒自动回滚</b>。
    </td>
    <td width="50%" valign="top">
      <h3>🔄 签名验签 + 自检回退 OTA</h3>
      可复现构建 + 离线 Ed25519 预签名；面板内一键更新并备份旧版与配置，重启后执行 <b>3 分钟 5 项自检</b>（含 <code>wg0</code>），不通过自动回退。
    </td>
  </tr>
</table>

> [!NOTE]
> 以上内存读数为作者在小米 AX3000T（OpenWrt 25.12，256 MB）家庭日常负载下的单机实测观测值，尚未开展高并发满载压测及与 OpenClash 的同机对比测试。

---

## 架构与低内存设计

```mermaid
flowchart LR
  LAN["局域网设备<br/>手机 / 电脑 / 电视 / 访客"] --> NFT["nftables (prerouting)"]
  NFT -- "国内 IP (@cn4) / 运维链路 / 访客" --> DIRECT["内核直连转发<br/>不经代理核心"]
  NFT -- "其余流量 (TProxy)" --> CORE["sing-box 精简内核<br/>GOMEMLIMIT 40 MB · OOM -800"]
  CORE -. "DNS 旁路反查 / clash_api" .-> DAEMON["TinyLane 守护进程<br/>52 KB 面板 · 看门狗 · conntrack 统计 · OTA<br/>GOMEMLIMIT 24 MB · OOM -500"]
  DIRECT -. "nf_conntrack 采样" .-> DAEMON
```

| 优化策略 | 具体做法 |
| :--- | :--- |
| **最小化内核体积** | [`src/include/registry.go`](src/include/registry.go) 只注册必要协议，剔除未用入站/出站组件 |
| **国内流量零代理开销** | 规则模式下 `geoip-cn.srs` 编译为 nftables `@cn4` 集合直接放行，省 CPU 且不占内核连接内存 |
| **双进程 + 内存软控** | 内核 `GOMEMLIMIT` 默认 40 MB（面板可热调 30–120 MB，不重启），守护进程 24 MB；低内存（<40 MB）自动拒绝测速 |
| **零闪存磨损遥测** | 实时连接、24 小时历史、设备流量与 48 小时内存/延迟曲线全部常驻内存/tmpfs 环形缓冲，不写闪存 |
| **单文件无外链 UI** | 面板 HTML/CSS/JS 与图标合并压缩约 **52 KB** 内嵌进二进制，不拉取任何外部 CDN |

---

## 功能一览

### 1. 运行模式与按设备策略

**全局运行模式**（面板顶部一键热切换）：

| 模式 | 行为 |
| :--- | :--- |
| **规则分流**（默认） | 国内站点与国内 IP 内核直连，其余按规则走代理 |
| **全局代理** | 除标为 `📌 固定` 的规则外，全部走主线路 |
| **全局直连** | 代理待命，行为等同普通路由器 |
| **关闭代理开关** | 撤掉透明代理与 DNS 接管，全家直连，面板照常访问 |

**按设备策略**（建议配 DHCP 静态租约，自定义规则始终优先）：

| 设备模式 | 行为 |
| :--- | :--- |
| **跟随全局** | 沿用上方全局模式 |
| **国内直连 · 国外走某组** | 国内照常核内直连，海外走指定分组（如手机走美组、电脑走日组） |
| **全部走组（含国内）** | 该设备全部流量走指定分组 |
| **全局代理 / 全局直连** | 强制走主线路或强制直连 |
| **访客** | 仅允许直连，可选「新设备默认算访客」 |

### 2. 完整能力矩阵

<table>
  <tr>
    <td width="50%" valign="top">
      <h4>🌐 订阅、节点与分组</h4>
      <ul>
        <li><b>协议支持</b>：<code>Hysteria2</code>（自动 MTU 修正）<code>VLESS</code>（Reality / WS / gRPC / HTTPUpgrade）<code>VMess</code> <code>Trojan</code> <code>Shadowsocks</code> <code>TUIC</code> <code>AnyTLS</code></li>
        <li><b>多格式订阅</b>：Clash / mihomo YAML、sing-box JSON、Base64 / 明文分享链接；更新前预览增删改差异，自动过滤流量/到期类假节点，永久保留手动节点</li>
        <li><b>动态分组</b>：手选成员（拖拽定优先级）+ 名称包含自动加入 − 名称排除，订阅变动自动重算</li>
        <li><b>出口自动识别</b>：新节点自动探测一次真实出口 IP、地区与运营商</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🧭 规则分流与可视化观测</h4>
      <ul>
        <li><b>自定义规则</b>：按域名 / 后缀 / 关键词 / 正则 / IP 段 / 端口 / 来源 IP 匹配，支持长按排序与 <code>📌 固定</code></li>
        <li><b>远程规则集</b>：支持 <code>.srs</code> 与 sing-box <code>.json</code>，内核同源解析校验，凌晨 04:00–06:00 按计划更新</li>
        <li><b>快捷加规则 & 导入</b>：连接列表点一下直加规则；支持导入 Clash 规则行、域名列表或整份配置</li>
        <li><b>全量连接与曲线</b>：实时连接、24h 历史、按应用归类、内核直连 DNS 反查域名、首页 <b>48h 内存与节点延迟曲线</b></li>
      </ul>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h4>📱 设备管控与网络增强</h4>
      <ul>
        <li><b>设备三态</b>：结合 <code>hostapd</code>、<code>ip neigh</code>、租约与出站流量区分 <b>在线 / 休眠 / 离线</b>，解决合盖休眠误判并自动清理残留连接</li>
        <li><b>便捷管控</b>：显示 Wi‑Fi 频段/信号与含直连在内的今日流量；支持一键拉黑、Wi‑Fi 踢下线（可禁重连 5m / 1h / 24h），防止误踢当前管理设备</li>
        <li><b>智能限速（可选）</b>：WAN 口 CAKE + <a href="https://github.com/lynxthecat/cake-autorate">cake-autorate</a> 动态调速，内置低内存安全测速并填入建议值</li>
        <li><b>访客 Wi‑Fi（可选）</b>：独立 SSID / 独立网桥 / 隔离 LAN 且天然直连，应用后自检主 Wi‑Fi 与运维链路，失败自动撤回</li>
      </ul>
    </td>
    <td width="50%" valign="top">
      <h4>🔐 安全认证与运维保障</h4>
      <ul>
        <li><b>无额外密码</b>：仅绑局域网 IP（禁 <code>0.0.0.0</code>），支持 LuCI「服务 → TinyLane」自动单点登录，独立访问直验 <code>/etc/shadow</code> <code>root</code> 密码</li>
        <li><b>Web 防护</b>：登录限速、HttpOnly + <code>SameSite=Strict</code>、写接口强制 <code>X-TL</code> 头与同源校验</li>
        <li><b>安全试运行</b>：<code>tinylane-safe-apply</code> 试运行期间自动关自启，超时或断电重启均安全回退普通路由</li>
        <li><b>OTA 自更新</b>：仅升级正式版（自动更新默认关），换版前精算闪存与内存余量，重启保留面板登录会话</li>
      </ul>
    </td>
  </tr>
</table>

---

## 快速安装

> [!IMPORTANT]
> 目前预编译包仅提供 `linux/arm64`（在小米 AX3000T / OpenWrt 25.12 上测试）。其他架构请参见 [自行编译](#自行编译)。

### 第一步：安装系统依赖

```sh
apk add kmod-nft-tproxy dnsmasq-full curl ca-bundle

# 可选：仅在需要开启「智能限速 cake-autorate」时安装
apk add kmod-sched-cake kmod-ifb tc-tiny fping
```

### 第二步：部署程序与配套文件

1. 从 [Releases](https://github.com/sprigly/tinylane/releases) 下载 `tinylane-<版本>-linux-arm64`（或解压 `.gz`），放置到 `/usr/bin/tinylane` 并赋权：
   ```sh
   chmod +x /usr/bin/tinylane
   ```
2. 将仓库 [`files/`](files) 下的配套文件按原路径复制到路由器（init 脚本、防火墙/整形/访客 Wi‑Fi 脚本、`tinylane-safe-apply`、LuCI 菜单等）。

### 第三步：写入初始配置

将下方**最小空白配置**保存为 `/etc/tinylane/tinylane.json`（请按实际修改 `lan.cidr`；主线路自带 `"filter": "/.*/"`，进面板添加订阅后节点会自动生效）：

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

> 也可以直接复制 [`files/etc/tinylane/tinylane.json.example`](files/etc/tinylane/tinylane.json.example) 按需修改；如有 WireGuard 等远程运维链路，建议配置 `always_bypass.cidr`。

### 第四步：安全试运行并确认

```sh
/etc/init.d/tinylane enable
tinylane-safe-apply 5        # 启动并挂载 5 分钟超时回滚（试运行期间暂停开机自启）
```

浏览器访问 `http://<路由器 IP>:9999`（或从 LuCI「**服务 → TinyLane**」进入，使用路由器 `root` 密码登录），确认上网和面板均正常后执行确认：

```sh
tinylane-safe-apply confirm  # 取消回滚并恢复开机自启
```

> [!TIP]
> **后续更新（0.4.5+）**：打开面板 **规则与设置 → 设置 → 更新 → 检查更新**，点击「立即更新」即可自动验签并完成 3 分钟自检（从 0.4.4 或更早版本升级需手动替换一次 `/usr/bin/tinylane`）。

<details>
<summary><b>📦 常用命令与彻底卸载</b></summary>

#### 常用命令

```sh
tinylane mode [rule|global|direct]                                    # 查看 / 热切换运行模式
tinylane select <组名> [节点名]                                         # 查看 / 切换分组当前节点
tinylane conns [关键词]                                                 # 查看当前连接及命中规则
tinylane members                                                      # 查看各组经筛选后的实际成员
tinylane check -c /var/run/tinylane/config.json                       # 校验生成的内核配置
tinylane gen -i /etc/tinylane/tinylane.json -o sb.json --nft t.nft    # 仅生成配置与 nft，不启动
tinylane update-rules --force                                         # 强制更新内置国内规则集
tinylane version                                                      # 查看版本号
```

#### 彻底卸载

```sh
/etc/init.d/tinylane disable && /etc/init.d/tinylane stop
rm -rf /usr/bin/tinylane /etc/tinylane /usr/libexec/tinylane /usr/sbin/tinylane-safe-apply \
       /etc/init.d/tinylane /etc/init.d/cake-autorate /usr/share/cake-autorate \
       /usr/share/luci/menu.d/luci-app-tinylane.json \
       /usr/share/rpcd/acl.d/luci-app-tinylane.json \
       /www/luci-static/resources/view/tinylane.js
```

卸载后路由器自动恢复普通路由与默认 DNS。

</details>

---

## 自行编译

需要 **Go 1.25+**（官方发布版钉死 **Go 1.27.4**）与 **sing-box `v1.14.4`** 源码，编译标签为 `with_quic,with_clash_api,with_gvisor,with_utls`。

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
SB=/tmp/sing-box OUT=out/tinylane-linux-arm64 GOARCH=arm64 sh build.sh

# 可选：将远程运维网段编译期写死进二进制（逗号分隔，任何配置都无法删除）
TL_BUILTIN_BYPASS=203.0.113.10/32,10.0.0.0/24 SB=/tmp/sing-box GOARCH=arm64 sh build.sh
```

<details>
<summary><b>🔍 可复现构建校验 & 仓库目录结构</b></summary>

#### 可复现构建验证

官方发布版使用 Go `1.27.4`、`CGO_ENABLED=0 -trimpath -buildvcs=false` 与固定 `-ldflags`，任何人均可复现逐字节一致的二进制并核对 [`release-sigs/`](release-sigs) 内的离线签名清单（私钥仅在作者本地，不存仓库也不存 Actions Secret）：

```sh
git clone --depth 1 --branch v1.14.4 https://github.com/SagerNet/sing-box.git /tmp/sing-box
V=0.4.6; mkdir -p dist
TL_RELEASE=1 SB=/tmp/sing-box OUT=dist/tinylane-$V-linux-arm64 GOARCH=arm64 sh build.sh
gzip -9 -n -k dist/tinylane-$V-linux-arm64
(cd dist && sha256sum tinylane-* | diff - ../release-sigs/v$V/SHA256SUMS-arm64.txt && echo 一致)
```

#### 目录结构

| 路径 | 说明 |
| :--- | :--- |
| `src/cmd/tinylane/` | 主程序源码（编译时同步进 sing-box 的 `cmd/tinylane`） |
| `src/include/` | 精简协议注册表（按需注册，控制二进制体积与内存） |
| `src/patch/` | 对 sing-box 的一行只读 DNS 应答旁路补丁 |
| `web/` | 移动端面板源码，`assemble.py` 拼装并 gzip 内嵌 |
| `files/` | OpenWrt 配套脚本、LuCI 菜单与示例配置 |
| `release-sigs/` | 各正式版离线预签名的 `SHA256SUMS` 与 Ed25519 `.sig` |
| `test/` | API 集成与界面截图测试脚本 |
| `docs/` | Logo 与界面截图 |

</details>

---

## 已知局限

- **暂不支持 IPv6 代理**：IPv6 流量不经 TinyLane，DNS 对 `AAAA` 查询直接回空。
- **运行记录仅存内存**：连接历史、设备活跃记录、48 小时内存与延迟曲线重启后清空（换取零闪存写入）。
- **预编译与语言范围**：Release 预编译包目前仅提供 `linux/arm64`，面板界面目前仅提供简体中文。
- **试运行计时边界**：`tinylane-safe-apply` 依赖后台计时进程，若路由器死机且未自动重启，无法保证按时回滚。

---

## 致谢与许可

- [sing-box](https://github.com/SagerNet/sing-box)（GPL-3.0-or-later）：代理内核。TinyLane 与其静态链接，整体按 **[GPL-3.0-or-later](LICENSE)** 发布。
- [cake-autorate](https://github.com/lynxthecat/cake-autorate)（GPL-2.0，见 [`files/usr/share/cake-autorate/LICENCE.md`](files/usr/share/cake-autorate/LICENCE.md)）。
- 面板视觉与系统色值参考 [gotired/apple-design-skills](https://github.com/gotired/apple-design-skills)（未复制代码），与 Apple Inc. 无关。
- TinyLane 为独立开源项目，与 sing-box 官方无隶属或认可关系。
