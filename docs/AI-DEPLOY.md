# TinyLane AI 自动部署指南（AI Agent Deployment Runbook）

> **本文档专门写给 AI 编程/运维助手（Claude Code、Codex、Cursor、Antigravity、OpenClaw、ChatGPT 等）阅读与执行。**  
> 它定义了将 **TinyLane** 安全、可验证、防锁死地部署到 **OpenWrt 25.12 路由器** 上的标准步骤。

---

## 给用户：直接复制给你的 AI

把下面这段话发给具备 SSH/终端执行能力的 AI 助手即可（替换成你自己的路由器地址）：

```text
请先完整阅读 https://github.com/sprigly/tinylane/blob/main/docs/AI-DEPLOY.md，
严格按照文档里的安全红线和分阶段步骤，帮我把最新版 TinyLane 部署到我的 OpenWrt 路由器（SSH：root@192.168.1.1）。
先做只读环境体检并向我汇报，确认无冲突后再开始安装，全程必须使用 tinylane-safe-apply 防断网试运行。
```

---

## 0. AI 执行红线（Hard Safety Rules — MUST FOLLOW）

AI 在操作目标路由器时**必须无条件遵守以下 7 条红线**：

1. **先体检，后动手**：在写入任何文件或修改任何配置前，必须先完成「阶段 1：只读环境体检」并核对架构、闪存、内存、局域网网段与冲突代理服务。
2. **严禁破坏远程管理链路**：不要修改 `/etc/config/network`、WAN 配置、`dropbear`/SSH 或 `wg0`（WireGuard）接口。若当前通过远程/跳板/WireGuard 连接路由器，**必须**把管理端来源网段写入 `always_bypass.cidr`。
3. **首次启动必须挂回滚**：**禁止**直接运行 `/etc/init.d/tinylane start` 或 `restart`；必须使用 `tinylane-safe-apply 5`（若原路由器启用了 OpenClash，改用 `tinylane-safe-apply 5 --openclash`），确认 5 项验收全部通过后再执行 `tinylane-safe-apply confirm`。
4. **必须校验 SHA256 与官方 Ed25519 签名**：只下载 GitHub Releases 的最新**正式版**（`releases/latest`，`vX.Y.Z`），严禁跳过哈希或签名核验；正式版唯一官方公钥（32 字节 raw Base64）：
   ```text
   vhFLnHxnQ4g3mnGRf8Yjw/mB7myftoeGWXyyasc2eKI=
   ```
5. **严禁面板暴露公网**：`panel.listen` 留空（程序会自动只监听 LAN IP `:9999`）或仅填局域网 IP，严禁填 `0.0.0.0` / `::`。
6. **最小配置优先，绝不编造节点**：如果用户没有提供订阅链接，直接用「最小空白配置」启动即可，让用户进入 Web 面板自行粘贴订阅。
7. **保护用户隐私**：不要在回复、提交或日志里打印用户的订阅 URL、节点密码、Token 或路由器密码。

---

## 1. 部署前向用户确认（Preflight Questions）

如果用户初始消息未说明以下信息，先一次性问清再动手：

- **SSH 连接方式**：路由器 IP/端口（如 `root@192.168.1.1`）以及是直连局域网还是通过 WireGuard / 跳板机远程操作。
- **现有代理服务**：路由器上是否正在运行 OpenClash / PassWall / Nikki / HomeProxy / Mihomo / ShellCrash（TinyLane 接管 TProxy 与 dnsmasq 上游，**不能**与同类透明代理同时启用）。
- **需永久直连的管理网段（可选）**：如远程运维 IP 或 WireGuard 网段（如 `10.66.66.0/24`），用于写入 `always_bypass.cidr`。
- **是否需要可选组件**：默认不装 `cake-autorate`（智能限速）；仅当用户明确要求时再装。

---

## 2. 阶段 1：只读环境体检（Read-Only Inspection）

在目标路由器上执行以下**纯只读**命令，收集系统事实：

```sh
echo "=== ARCH & RELEASE ==="
uname -a
cat /etc/openwrt_release 2>/dev/null || true

echo "=== MEMORY & FLASH ==="
grep -E 'MemTotal|MemAvailable' /proc/meminfo
df -h /overlay /tmp / 2>/dev/null

echo "=== LAN INTERFACE & SUBNET ==="
ip -4 -o addr show br-lan 2>/dev/null || ip -4 -o addr show
ip link show wg0 2>/dev/null || echo "no wg0"

echo "=== PACKAGE MANAGER & TOOLS ==="
for c in apk opkg nft dnsmasq curl openssl tar gzip; do
  printf "%-10s %s\n" "$c" "$(command -v "$c" 2>/dev/null || echo MISSING)"
done
dnsmasq --version 2>/dev/null | head -n 1 || true

echo "=== EXISTING PROXY SERVICES ==="
for s in tinylane openclash passwall passwall2 nikki mihomo homeproxy shadowsocksr sing-box clash; do
  [ -x "/etc/init.d/$s" ] && echo "FOUND init: $s (enabled=$("/etc/init.d/$s" enabled && echo yes || echo no))"
done
ps w | grep -iE 'tinylane|sing-box|clash|mihomo|xray|v2ray' | grep -v grep || echo "no proxy process running"
```

### AI 必须执行的准入判定（Gate Check）

| 检查项 | 合格条件 | 不满足时的处理 |
|---|---|---|
| **CPU 架构** | `aarch64`（对应预编译 `linux/arm64`） | 其他架构（`x86_64` / `armv7l` / `mips` 等）无法使用预编译包，必须告知用户并转去本机/构建机按 `README.md` 的 `build.sh` 交叉编译（改 `GOARCH`）。 |
| **系统版本** | OpenWrt 25.12（`apk` + `nftables`） | 若为旧版 `opkg`（如 OpenWrt 23.05/24.10），依赖安装命令需改为 `opkg update && opkg install ...`，且先告知用户官方主要在 25.12 测试。 |
| **闪存余量** | `/overlay` 可用 ≥ **30 MB**（解压后主程序约 26.7 MB） | 余量不足时**立即停止**，告知用户清理旧包或说明空间差额，切勿强行写满 `/overlay`。 |
| **内存余量** | `MemTotal` ≥ 128 MB，`MemAvailable` ≥ 55 MB | 低于 55 MB 时提示用户先关闭非必要插件；TinyLane 默认软上限内核 40 MB + 守护进程 24 MB。 |
| **冲突代理** | 无其他透明代理在运行 | 若发现 OpenClash / PassWall 等在运行，**必须先征得用户同意**再停止并禁用旧服务（如果原用 OpenClash，后续试运行加 `--openclash` 参数）。 |
| **局域网网段** | 记录实际 `br-lan` 的 IP 与掩码（例如 `192.168.1.1/24` → `192.168.1.0/24`） | 切勿写死 `192.168.1.0/24`！必须按路由器真实网段写入配置。 |

> **汇报检查点**：若发现任何不合格项或冲突服务，先向用户汇报体检结果并征得确认，再进入阶段 2。

---

## 3. 阶段 2：安装依赖（Install Dependencies）

在 OpenWrt 25.12（`apk`）上执行：

```sh
apk update
apk add kmod-nft-tproxy curl ca-bundle
```

安装 `dnsmasq-full`（TinyLane 需要 `dnsmasq-full` 支持 ipset/nftset 与 `addsubnet`；如果系统预装了精简版 `dnsmasq` 导致冲突，先替换再确保服务正常）：

```sh
if ! apk info -e dnsmasq-full >/dev/null 2>&1; then
  apk del dnsmasq 2>/dev/null || true
  apk add dnsmasq-full
  /etc/init.d/dnsmasq enable
  /etc/init.d/dnsmasq restart
fi
```

验证关键内核模块与命令就绪：

```sh
modprobe nft_tproxy 2>/dev/null || true
lsmod | grep -i tproxy || echo "WARN: tproxy module check"
nft --version
```

*(仅当用户明确要求智能限速 SQM 时，才额外安装：`apk add kmod-sched-cake kmod-ifb tc-tiny fping`)*

---

## 4. 阶段 3：下载最新正式版并验证官方签名（Download & Verify）

### 方式 A：路由器可直接访问 GitHub（或海外网络畅通）

```sh
mkdir -p /tmp/tl-install && cd /tmp/tl-install

# 1. 查询最新正式版版本号（只取 Formal Latest，不含 Pre-release）
VER=$(curl -fsSL https://api.github.com/repos/sprigly/tinylane/releases/latest \
  | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p' | head -n 1)
[ -n "$VER" ] || { echo "ERROR: 无法获取最新版本"; exit 1; }
echo "Target formal version: v${VER}"

BASE="https://github.com/sprigly/tinylane/releases/download/v${VER}"
curl -fsSL -o "tinylane-${VER}-linux-arm64.gz" "${BASE}/tinylane-${VER}-linux-arm64.gz"
curl -fsSL -o "SHA256SUMS-arm64.txt" "${BASE}/SHA256SUMS-arm64.txt"
curl -fsSL -o "SHA256SUMS-arm64.txt.sig" "${BASE}/SHA256SUMS-arm64.txt.sig"
```

### 方式 B：路由器在中国大陆直连 GitHub 较慢或超时（推荐 AI 用本地中转！）

如果 AI 自己所在的机器能顺畅访问 GitHub，**直接先在 AI 本机下载以下文件并校验签名，再通过 `scp` 传到路由器的 `/tmp/tl-install/`**：
- `tinylane-${VER}-linux-arm64.gz`
- `SHA256SUMS-arm64.txt`
- `SHA256SUMS-arm64.txt.sig`
- 仓库 `files/` 目录（可通过 `git clone --depth 1 --branch v${VER} https://github.com/sprigly/tinylane.git` 或 tarball 获取）

### 强制校验签名与 SHA256（可在路由器或 AI 本机执行，二选一必做！）

```sh
cd /tmp/tl-install

# 1. 验证官方 Ed25519 签名（公钥硬编码：vhFLnHxnQ4g3mnGRf8Yjw/mB7myftoeGWXyyasc2eKI=）
if command -v openssl >/dev/null 2>&1; then
  PUB_B64="vhFLnHxnQ4g3mnGRf8Yjw/mB7myftoeGWXyyasc2eKI="
  { printf '\060\052\060\005\006\003\053\145\160\003\041\000'; printf '%s' "$PUB_B64" | base64 -d; } > pub.der
  openssl pkey -pubin -inform DER -in pub.der -out pub.pem
  base64 -d SHA256SUMS-arm64.txt.sig > sig.bin
  openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in SHA256SUMS-arm64.txt -sigfile sig.bin
  rm -f pub.der pub.pem sig.bin
else
  echo "ERROR: 当前环境缺少 openssl，请在 AI 本机完成 Ed25519 验签后再传给路由器"
  exit 1
fi

# 2. 校验 .gz 哈希，解压后校验可执行文件哈希
grep "\.gz$" SHA256SUMS-arm64.txt | sha256sum -c -
gzip -dc "tinylane-${VER}-linux-arm64.gz" > "tinylane-${VER}-linux-arm64"
grep -v "\.gz$" SHA256SUMS-arm64.txt | sha256sum -c -

# 3. 安装二进制并确认可执行与版本一致
mv "tinylane-${VER}-linux-arm64" /usr/bin/tinylane
chmod 755 /usr/bin/tinylane
/usr/bin/tinylane version
```

> 预期输出：`tinylane <VER>, sing-box 1.14.4`

---

## 5. 阶段 4：安装配套脚本与 LuCI 入口（Install `files/`）

将对应正式版 Tag（`v${VER}`）仓库中 `files/` 目录下的文件按原路径复制到路由器。完整清单如下：

| 仓库内路径 | 路由器目标路径 | 权限 | 说明 |
|---|---|---|---|
| `files/etc/init.d/tinylane` | `/etc/init.d/tinylane` | `755` | procd 服务脚本 |
| `files/usr/libexec/tinylane/tinylane-nft.sh` | `/usr/libexec/tinylane/tinylane-nft.sh` | `755` | nftables TProxy / 流量计数 / dnsmasq 切换 |
| `files/usr/libexec/tinylane/tinylane-update.sh` | `/usr/libexec/tinylane/tinylane-update.sh` | `755` | OTA 独立换版与自检回滚脚本 |
| `files/usr/libexec/tinylane/tinylane-guest.sh` | `/usr/libexec/tinylane/tinylane-guest.sh` | `755` | 访客 Wi-Fi 隔离脚本 |
| `files/usr/libexec/tinylane/tinylane-sqm.sh` | `/usr/libexec/tinylane/tinylane-sqm.sh` | `755` | SQM 智能限速脚本 |
| `files/usr/libexec/tinylane/tinylane-speedtest.sh` | `/usr/libexec/tinylane/tinylane-speedtest.sh` | `755` | 低内存测速辅助脚本 |
| `files/usr/sbin/tinylane-safe-apply` | `/usr/sbin/tinylane-safe-apply` | `755` | 防锁死 5 分钟安全试运行脚本 |
| `files/usr/share/luci/menu.d/luci-app-tinylane.json` | `/usr/share/luci/menu.d/luci-app-tinylane.json` | `644` | LuCI「服务 → TinyLane」菜单 |
| `files/usr/share/rpcd/acl.d/luci-app-tinylane.json` | `/usr/share/rpcd/acl.d/luci-app-tinylane.json` | `644` | LuCI ACL 权限声明 |
| `files/www/luci-static/resources/view/tinylane.js` | `/www/luci-static/resources/view/tinylane.js` | `644` | LuCI 单点登录嵌入视图 |
| `files/etc/init.d/cake-autorate` & `files/usr/share/cake-autorate/*` | 原路径（可选） | `755`/`644` | 仅在启用 SQM 时需要，一并复制无副作用 |

复制完成后统一修正权限并刷新 LuCI 菜单缓存：

```sh
mkdir -p /etc/tinylane/ruleset /usr/libexec/tinylane /usr/sbin \
         /usr/share/luci/menu.d /usr/share/rpcd/acl.d /www/luci-static/resources/view
chmod 755 /etc/init.d/tinylane /usr/sbin/tinylane-safe-apply /usr/libexec/tinylane/*.sh
[ -f /etc/init.d/cake-autorate ] && chmod 755 /etc/init.d/cake-autorate
[ -d /usr/share/cake-autorate ] && chmod 755 /usr/share/cake-autorate/*.sh 2>/dev/null || true

# 刷新 LuCI 菜单缓存（不中断网络）
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache
/etc/init.d/rpcd restart 2>/dev/null || true
```

---

## 6. 阶段 5：写入初始配置并离线预校验（Generate & Dry-Run Check）

> **注意**：若路由器已存在 `/etc/tinylane/tinylane.json`，先备份再询问用户是保留还是覆盖，切勿直接覆盖已有配置！

将以下**最小空白配置**写入 `/etc/tinylane/tinylane.json`（务必把 `lan.iface`、`lan.cidr` 替换成阶段 1 实测值；如果是远程运维，把管理网段加进 `always_bypass.cidr`）：

```sh
cat > /etc/tinylane/tinylane.json <<'EOF'
{
  "enabled": true,
  "mode": "rule",
  "main_group": "主线路",
  "lan": {
    "iface": "br-lan",
    "cidr": ["192.168.1.0/24"]
  },
  "always_bypass": {
    "cidr": []
  },
  "nodes": [],
  "groups": [
    {
      "name": "主线路",
      "type": "failover",
      "members": [],
      "filter": "/.*/"
    }
  ]
}
EOF
chmod 600 /etc/tinylane/tinylane.json
```

*(提示：`main_group` 带 `"filter": "/.*/"`，空节点时会自动合法启动并直连；进入面板添加订阅后所有节点会自动加入「主线路」立即生效。)*

### 启动前离线预校验（不碰防火墙、不断网）

```sh
mkdir -p /var/run/tinylane && chmod 700 /var/run/tinylane

# 1. 下载内置国内分流规则集（geosite-cn.srs / geoip-cn.srs）
/usr/bin/tinylane update-rules -i /etc/tinylane/tinylane.json

# 2. 生成 sing-box 配置与 nftables 脚本
/usr/bin/tinylane gen -i /etc/tinylane/tinylane.json \
  -o /var/run/tinylane/config.json \
  --nft /var/run/tinylane/tinylane.nft \
  --env /var/run/tinylane/env

# 3. 用 sing-box 内核校验生成的配置（任何字段错误会在这里立刻暴露）
/usr/bin/tinylane check -c /var/run/tinylane/config.json
```

> **如果 `update-rules` 因直连 GitHub 失败**：可先用 `testingcf.jsdelivr.net` 手动下好 `geosite-cn.srs` 和 `geoip-cn.srs` 放到 `/etc/tinylane/ruleset/`：
> ```sh
> curl -fsSL -o /etc/tinylane/ruleset/geosite-cn.srs https://testingcf.jsdelivr.net/gh/SagerNet/sing-geosite@rule-set/geosite-cn.srs
> curl -fsSL -o /etc/tinylane/ruleset/geoip-cn.srs   https://testingcf.jsdelivr.net/gh/SagerNet/sing-geoip@rule-set/geoip-cn.srs
> ```
> 再重新执行 `gen` 与 `check`。

---

## 7. 阶段 6：5 分钟防锁死试运行、5 项验收与确认（Safe Apply & Verify）

**严禁跳过 `tinylane-safe-apply`！** 按以下顺序执行：

```sh
# 1. 若用户同意停用旧代理，先在此停用旧服务（以 OpenClash 为例，否则跳过）
# /etc/init.d/openclash stop && /etc/init.d/openclash disable

# 2. 注册开机自启并启动 5 分钟自动回滚试运行（期间自动暂关自启，断电重启即回退）
/etc/init.d/tinylane enable
tinylane-safe-apply 5
```

等待 3–5 秒后，执行 **5 项强制验收**（把 `<LAN_IP>` 换成阶段 1 查到的 `br-lan` IP，如 `192.168.1.1`）：

```sh
LAN_IP=$(ip -4 -o addr show br-lan | awk '{print $4}' | cut -d/ -f1 | head -n 1)

echo "=== [1/5] 进程检查（应看到 daemon 与 run 两个进程）==="
ps w | grep '/usr/bin/tinylane' | grep -v grep

echo "=== [2/5] 防火墙与 TProxy 状态 ==="
/usr/libexec/tinylane/tinylane-nft.sh status

echo "=== [3/5] Web 面板接口响应 ==="
curl -fsS -m 5 "http://${LAN_IP}:9999/api/session" && echo ""

echo "=== [4/5] 本地 DNS 解析验证 ==="
nslookup www.baidu.com 127.0.0.1 2>&1 | head -n 12

echo "=== [5/5] 内存余量与最近日志 ==="
grep -E 'MemTotal|MemAvailable' /proc/meminfo
logread -e tinylane | tail -n 15
```

### 判定与收尾

- **全部 5 项均正常**（2 个 `tinylane` 进程存活、nft 规则激活、面板返回 JSON、DNS 正常解析、日志无致命报错、SSH 与外网畅通）：
  ```sh
  tinylane-safe-apply confirm
  rm -rf /tmp/tl-install
  ```
- **任意一项失败**：**立刻执行回滚**并把 `/var/run/tinylane/gen.err`、`/var/run/tinylane/check.err` 与 `logread -e tinylane` 汇报给用户：
  ```sh
  tinylane-safe-apply rollback
  ```

---

## 8. 阶段 7：向用户交付（Handoff Checklist）

部署确认完成后，向用户清晰回报以下信息：

1. **已安装版本与校验结果**：`TinyLane v<VER>`（已通过官方 Ed25519 签名与 SHA256 校验）。
2. **面板访问入口**：
   - 独立地址：`http://<LAN_IP>:9999`（登录密码即路由器 `root` 密码）
   - LuCI 入口：OpenWrt 后台 **服务 → TinyLane**（已登录 LuCI 时自动免密单点登录）
3. **资源观测值**：当前 `MemAvailable` 与 `tinylane` 进程内存占用。
4. **用户下一步操作引导**：
   - 打开面板 → **「订阅 → ＋ 添加订阅」** 粘贴订阅链接并应用（节点会自动加入「主线路」）。
   - 如需全屋去广告或分流规则，去 **「设置 → 分流规则 → ＋ 添加规则集」** 直接点选在线预设（22 项，零常驻内存）。
   - 如需解锁 AI / 流媒体落地，去 **「节点 → ＋ 添加 → SOCKS5 / HTTP 落地」** 配置链式代理。
   - 去 **「日志 → 网络体检」** 一键 5 项并发确认国内直连、海外代理、本地 DNS、出口 IP 与内存全部绿色。
   - 后续升级无需再用 SSH，直接在 **「设置 → 系统与更新」** 一键完成带验签与自动回滚的 OTA 升级。

---

## 9. 常见故障速查与彻底卸载

### 常见故障速查

| 现象 | 原因 | 解决方式 |
|---|---|---|
| `apk add dnsmasq-full` 报冲突 | 系统已安装精简版 `dnsmasq` | `apk del dnsmasq && apk add dnsmasq-full && /etc/init.d/dnsmasq restart` |
| `update-rules` 下载超时 | 路由器直连 GitHub 被阻断 | 用 `testingcf.jsdelivr.net` 镜像手动下载 `geosite-cn.srs` / `geoip-cn.srs` 到 `/etc/tinylane/ruleset/` |
| `tinylane gen` 报 `panel.listen 不允许 0.0.0.0` | 配置把面板绑定到了全网地址 | 删除 `panel.listen` 字段（默认自动只绑定 LAN IP）或改为 `["<LAN_IP>:9999"]` |
| LuCI 左侧看不到 TinyLane 菜单 | LuCI 菜单缓存未刷新 | `rm -rf /tmp/luci-indexcache /tmp/luci-modulecache && /etc/init.d/rpcd restart` |
| 升级或运行中遇到异常想回到普通路由 | 需快速恢复无代理直连 | 执行 `/etc/init.d/tinylane stop` 即可瞬间撤销 TProxy 并恢复默认 DNS |

### 彻底卸载（恢复普通路由）

```sh
/etc/init.d/tinylane disable 2>/dev/null || true
/etc/init.d/tinylane stop 2>/dev/null || true
rm -rf /usr/bin/tinylane /etc/tinylane /usr/libexec/tinylane /usr/sbin/tinylane-safe-apply \
       /etc/init.d/tinylane /etc/init.d/cake-autorate /usr/share/cake-autorate \
       /usr/share/luci/menu.d/luci-app-tinylane.json \
       /usr/share/rpcd/acl.d/luci-app-tinylane.json \
       /www/luci-static/resources/view/tinylane.js \
       /tmp/tinylane /tmp/tl-install /var/run/tinylane
rm -rf /tmp/luci-indexcache /tmp/luci-modulecache
/etc/init.d/rpcd restart 2>/dev/null || true
```
