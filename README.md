# Turst_For_Clash

将 Cloudflare WARP **MASQUE** 设备凭据转换为 Clash (mihomo) 订阅，
通过 GitHub Actions 定时更新并托管在仓库内的固定 URL 上。

- 只生成 **MASQUE (QUIC/HTTP3)** 节点（`type: masque`），不生成 WireGuard 节点；
- 节点默认取**最大值**：MASQUE 边缘服务器 × 注册返回的端口全部组合（当前 14 个）；
- MASQUE 节点需要 mihomo / Clash Meta 较新版本（`type: masque`）。
  部分第三方内核（如 Meow for Android 当前版本）未编译 MASQUE，导入后会
  静默丢弃这些节点。

## 固定订阅地址

推送到 GitHub 后，订阅地址为（把 `<用户名>` 换成你的 GitHub 用户名）：

```
https://raw.githubusercontent.com/<用户名>/Turst_For_Clash/main/output/clash.yaml
```

也可以用 CDN 加速地址：

```
https://cdn.jsdelivr.net/gh/<用户名>/Turst_For_Clash@main/output/clash.yaml
```

> 提示：仓库建议设为 **Private**（订阅里含设备私钥）。Private 仓库的 raw 地址
> 需要带 token 才能访问；如果想让 Clash 直接订阅，可以把 `output/` 通过
> GitHub Pages 分支发布，或配合 Cloudflare Workers 反代 raw 地址。

## 部署步骤

1. 在 GitHub 上新建仓库并推送本目录。
2. 可选：在 **Settings → Secrets and variables → Actions → Variables** 配置：

   | 名称 | 必填 | 说明 |
   |------|------|------|
   | `NUM_MASQUE` | 否 | MASQUE 节点数量上限；不设置时取全部服务器 × 端口组合（当前 14 个，即最大值） |

3. 运行一次 Action（**Actions → Update Clash Config → Run workflow**），
   之后会每 12 小时自动刷新。
4. 在 mihomo / Clash Meta 系客户端中添加上面的订阅地址。

## 工作原理

- `scripts/generate_clash.py` 对 `api.cloudflareclient.com` 做 MASQUE **两步注册**：
  1. POST `/reg`：用一次性 X25519 密钥注册 WireGuard 设备
     （`key_type: curve25519`、`tunnel_type: wireguard`、`warp_enabled: true`，
     `warp_enabled` 必须在 POST 里，否则隧道没有出口流量）；
  2. PATCH `/reg/{id}`：换成 `secp256r1` / `masque`，附上 P-256 SPKI 公钥。
  注册端点链为 `/v0a4471` → `/v0a2158` → `/v0a1922` → `/v0i1909051800`
  （`CF-Client-Version` 与路径一一对应）。
- MASQUE 节点使用注册返回的边缘服务器（IPv4 `162.159.198.2` 与 IPv6）×
  端口列表全部组合；端口取注册返回的 `ports`，`public-key` 为服务端返回的
  边缘 pinning 公钥（PEM 转 base64 DER，缺失时用已知兜底值），
  SNI 固定 `consumer-masque.cloudflareclient.com`，拥塞控制 `bbr`。
- 设备凭据缓存在 `cache/keys.json` 并随仓库提交，避免每次运行都注册新设备；
  需要强制换设备时手动 Run workflow 并勾选 `force_new_keys`
  （或清空 `cache/keys.json`）。
- 生成完整配置写入 `output/clash.yaml`，Action 提交回仓库，形成固定 URL。

## 本地运行

```bash
pip install -r requirements.txt
python scripts/generate_clash.py          # 全部 MASQUE 节点(最大值)
NUM_MASQUE=6 python scripts/generate_clash.py   # 只取前 6 个
```

## 自定义规则/分组

编辑 `config/template.yml`，其中的键会覆盖默认配置（`proxies`、
`proxy-groups` 由脚本自动生成，写在这里会被覆盖，请勿使用）。

## 目录结构

```
.github/workflows/update.yml   # 定时生成并提交配置
scripts/generate_clash.py      # 注册 MASQUE 设备 + 生成 Clash 配置
config/template.yml            # 可选的自定义配置模板
output/clash.yaml              # 生成的订阅（固定 URL 托管点）
cache/keys.json                # MASQUE 设备凭据缓存
```

## 安全提醒

- `cache/keys.json` 与 `output/clash.yaml` 含设备私钥，仓库请设为 Private。
