# Turst_For_Clash

把 Cloudflare **Zero Trust** 的设备凭据转换为 Clash (mihomo) WireGuard 订阅，
由 GitHub Actions 定时更新并托管在仓库的固定 URL 上。

本项目只支持 Zero Trust（团队接入），不提供普通 WARP 模式。

## 固定订阅地址

```
https://raw.githubusercontent.com/Lanliy-Sama/Turst_For_Clash/main/output/clash.yaml
```

CDN 加速：

```
https://cdn.jsdelivr.net/gh/Lanliy-Sama/Turst_For_Clash@main/output/clash.yaml
```

## 需要配置的变量

仓库 **Settings → Secrets and variables → Actions**：

| 名称 | 位置 | 必填 | 说明 |
|------|------|------|------|
| `CF_ORGANIZATION` | Variables 或 Secrets | 是 | 团队名，即 `xxx.cloudflareaccess.com` 中的 `xxx`（也可直接粘贴完整域名） |
| `CF_CLIENT_ID` | Variables 或 Secrets | 是 | Service Token 的 Client ID，形如 `32位十六进制.access` |
| `CF_API_KEY` | Secrets（推荐） | 是 | Service Token 的 Client Secret |
| `NUM_PROXIES` | Variables | 否 | 生成的节点数量上限，默认 16 |

Service Token 在 **Access controls → Service credentials → Service Tokens** 创建，
Client Secret 只在创建成功时显示一次。

## 服务端必须满足的两件事

脚本会自己换 JWT 并注册设备，但下面两条**必须**在 Cloudflare 控制台配好，
否则 Access 会把请求当匿名访问、跳转到身份登录页（表现为“取不到 JWT”）。

### 1. Device enrollment permissions 里有 Service Auth 策略

> 注意路径：策略加在 **Device enrollment permissions** 里，
> **不是** Access applications 的 Policies。加错位置是最常见原因。

1. Zero Trust → **Team & Resources → Devices**，切到 **Management** 标签页
2. **Device enrollment permissions** 区块点 **Manage**
3. **Policies** 标签 → **Create new policy**
4. **Action** 选 `Service Auth`
5. **Selector** 选 `Any Access Service Token`，或 `Service Token` 并选中你的 Token
6. 保存策略
7. 回到 **Device enrollment permissions**，把该策略**加入列表**，再点 **Save**

`Allow` 不能替代 `Service Auth`。注册成功的设备会出现在 Devices 列表，
邮箱为 `non_identity@<团队名>.cloudflareaccess.com`。

### 2. Service Token 与团队属于同一个 Cloudflare 账号

Client ID 必须是该团队所在 Zero Trust 组织里创建的 Token。
若组织绑定了自定义域名，Access 登录域名不是 `<team>.cloudflareaccess.com`，
此时需要改用自定义域名。

## 排障：怎么判断卡在哪一步

勾选 `diagnose` 运行 workflow，或本地运行 `python scripts/diagnose.py`。它会打印：

- 凭据形态（长度、前缀，**不打印内容**）
- 正确凭据与**错误 Secret** 两次请求的 HTTP 状态与跳转路径

判读：

| 现象 | 含义 |
|------|------|
| 正确凭据 HTTP 302 → `com.cloudflare.warp://...token=` | 成功，拿到 JWT |
| 正确凭据 HTTP 403 | Token 无效、被删除或已过期 |
| 正确与错误凭据都 302 → `/cdn-cgi/access/login/` | Access 没在校验该 Token：策略缺失或 Token 不属于该账号 |

## 工作原理

1. 生成 X25519 密钥对（RFC7748 钳位）。
2. `GET https://<team>.cloudflareaccess.com/warp`，带
   `CF-Access-Client-Id` / `CF-Access-Client-Secret`，从 302 跳转的
   `token=` 参数取出 Access JWT（有效期约 60 秒）。
3. 立即 `POST https://api.devices.cloudflare.com/v0/reg`，带
   `Cf-Access-Jwt-Assertion: <JWT>`，请求体 `{"type":"linux","key":"<公钥>"}`。
4. 用响应里的 `config.interface.addresses`（设备内网地址）、
   `config.peers[0].public_key`（对端公钥）、
   `config.peers[0].endpoint`（边缘地址 + 端口列表）生成 Clash WireGuard 节点。
5. 设备凭据缓存到 `cache/keys.json`，后续运行复用，避免重复注册。

## 本地运行

```bash
pip install -r requirements.txt
set CF_ORGANIZATION=xxx
set CF_CLIENT_ID=xxx.access
set CF_API_KEY=xxx
python scripts/generate_clash.py
```

需要系统里有 `curl`（Windows 10 1803+ 自带）。

## 目录结构

```
.github/workflows/update.yml   # 定时生成并提交配置
scripts/generate_clash.py      # Zero Trust 注册 + 生成 Clash 配置
scripts/diagnose.py            # 凭据与策略诊断
config/template.yml            # 可选的自定义配置模板
output/clash.yaml              # 生成的订阅（固定 URL 托管点）
cache/keys.json                # 设备凭据缓存
```

## 安全提醒

- `CF_API_KEY` 放 **Secrets**，不要写进代码。
- `cache/keys.json` 与 `output/clash.yaml` 含设备私钥，仓库建议设为 Private。
