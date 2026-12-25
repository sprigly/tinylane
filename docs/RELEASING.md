# TinyLane 发行规范（Release Standard）

本文档定义 TinyLane 的版本编号、分支管理、自动构建、双密钥签名与发布前检查标准，兼顾工程正规性与个人迭代效率。

---

## 一、版本编号（SemVer）

严格遵循 [Semantic Versioning 2.0.0](https://semver.org/)，Tag 统一带 `v` 前缀：

| 版本形态 | 含义 | 适用场景 | 升级顺序 |
|---|---|---|---|
| `v0.6.0-alpha.N` | 开发测试版 | `develop` 分支每日/每次提交自动构建 | 最低 |
| `v0.6.0-beta.N` | 公开测试版 | 核心功能完成，面向测试用户验证 | 高于 `alpha` |
| `v0.6.0-rc.N` | 正式版候选 | 冻结新功能，仅修 Bug 与回归测试 | 高于 `beta` |
| `v0.6.0` | 正式发行版 | 较大功能更新（Minor 递增） | 高于 `rc` |
| `v0.6.1` | 正式补丁版 | 正式版 Bug 修复（Patch 递增） | 高于 `0.6.0` |

> 面板内置更新器（`src/cmd/tinylane/m11.go`）原生按 `alpha.N < beta.N < rc.N < 正式版` 比较版本号，并向下兼容历史 `mN` / `rcN` 标签。

---

## 二、分支管理

- **`main`**：始终保持稳定、可随时发布的代码，只接受经过测试验证的合并与正式离线签名。
- **`develop`**：日常开发与集成测试分支；每次推送都会自动跑全套单元测试、编译独立安装包，并滚动更新 `Prerelease-Alpha`。
- **`feature/<name>`**（可选）：较大的独立功能分支，开发完成后合并进 `develop`。

---

## 三、构建与发行

由 [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) 全自动驱动：

1. **每次代码更新（`main` / `develop` / `feature/**` / PR / Tag）**
   - 校验前端 JS 语法与 `webui.html.gz` 压缩体积。
   - 锁定 `Go 1.27.4` + `sing-box v1.14.4` 交叉编译 `linux/arm64` 独立二进制及 `.gz` 压缩包，生成 `SHA256SUMS-arm64.txt` 与 `BUILD_INFO.txt`（记录版本号、构建编号、完整 commit SHA、分支与时间）。
   - 运行全套 Go 单元测试（含 OOM 优先级、万级连接内存压测、M11 回滚/通道隔离/签名分离、M12 诊断与链式代理测试）。
   - 自动将独立安装包上传到 **GitHub Actions Artifacts**（保留 14 天），产物名包含版本号、构建号与短 SHA。

2. **固定公开测试入口：`Prerelease-Alpha`**
   - 仅由 `develop` 分支的 `-alpha.*` 提交触发；`main.go` 写 `var tlVersion = "X.Y.Z-alpha.0"` 时，CI 自动注入单调递增的 `X.Y.Z-alpha.<run_number>`。
   - 始终只维护一个固定 Pre-release（Tag：`Prerelease-Alpha`），并开启分支级并发锁（`concurrency: ci-refs/heads/develop`）+ 最新提交比对 + 强制要求 `BETA_SIGN_KEY`（缺密钥直接失败、绝不发未签名包）。
   - 每次构建按版本号保存独立的 `SHA256SUMS-<ver>-<arch>.txt` 与 `.sig`，遵循**「本地签名验签 → 上传新包与带版本号清单 → 最后上传 `.sig` 作为原子提交点 → 更新说明并清理旧版本文件」**；`m11.go` 仅在三件套全部就绪后才切到新版本，上传中途零验签失败窗口。
   - 面板开启「接收测试版推送」后，更新器自动识别 `Prerelease-Alpha` 内的 `X.Y.Z-alpha.N`。从 `0.5.0` 免 SSH 接入测试通道的标准路线为 **`0.5.0 → 0.5.1-beta1`（仅更新器过渡包）`→ 0.6.0-alpha.* → 0.6.0`**（避免直接升 `0.6.0-beta1` 导致后续 `0.6.0-alpha.*` 被判为旧版本）。

3. **独立 Beta / RC 预发布与 Stable 正式版（不可变历史）**
   - **Beta / RC**：将 `main.go` 改为 `0.6.0-beta.1` / `0.6.0-rc.1`，打独立 Git Tag `v0.6.0-beta.1` / `v0.6.0-rc.1` 推送；CI 拒绝覆盖已存在的 Tag/Release，保留完整发布历史。
   - **Stable**：合并到 `main`，将 `main.go` 改为 `0.6.0` 并补齐 `CHANGELOG.md`，CI 产出 `reproducible-sha256` Check Run；作者本地用离线主私钥签名提交至 `release-sigs/v0.6.0/` 后，CI 逐字节核对 SHA256 并自动发布正式 `Latest` Release。

---

## 四、发布前检查清单（Pre-Release Checklist）

发布每个 RC / 正式版前逐项核对：

- [ ] **安装、升级与卸载**：全新安装、从上一正式版（如 `0.5.0` → `0.6.0`）升级、卸载与 `/etc/tinylane/tinylane.json` 配置保留。
- [ ] **异常与自愈演练**：路由器断网重连、服务重启、更新 3 分钟自检失败自动回滚到上一版（闪存 / 内存备份均不损坏网络与 WireGuard）。
- [ ] **签名与校验值验证**：`SHA256SUMS-arm64.txt` 逐字节复现一致，`SHA256SUMS-arm64.txt.sig` 通过对应公钥验签，ELF 架构与内置版本号匹配。
- [ ] **通道严格隔离**：确认关闭「接收测试版推送」的稳定版用户**绝对不会**收到 `Prerelease-Alpha` / `beta` / `rc` 推送，且正式版绝不接受测试私钥签名。

---

## 五、签名与安全

- **测试签名与正式签名严格分离**：
  - **测试签名（`updBetaPubKeyB64`）**：私钥存放在仓库 Secret `BETA_SIGN_KEY`，仅用于 `Prerelease-Alpha` 与未离线签名的 `beta`/`rc` 自动构建；更新器代码硬性规定正式版绝不允许使用测试公钥验签。
  - **正式签名（`updPubKeyB64`）**：主私钥始终离线加密保存，**绝不提交到仓库，也绝不放入 GitHub Secrets**；所有正式版必须保持原有主公钥信任链，确保老版本可平滑校验升级。

---

## 六、发行说明模板

每次正式版（与公开 RC）在 [`CHANGELOG.md`](../CHANGELOG.md) 中统一按以下结构编写，由 CI 自动同步至 GitHub Release：

```markdown
## X.Y.Z — YYYY-MM-DD

**OpenWrt 25.12 · linux/arm64 · sing-box v1.14.4 · Ed25519 官方签名**

一句话概括本版本核心变化与兼容性。

### 新增功能
- ...

### 修复与改进
- ...

### 已知问题
- 无（或列出已知限制与规避方式）

### 升级注意事项
- 从 `X.Y.Z` 升级是否兼容现有配置、需注意的迁移或回滚提示。
```
