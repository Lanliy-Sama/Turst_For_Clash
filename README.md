# Turst_For_Clash

将 Cloudflare WARP / Zero Trust 设备凭据转换为 Clash (mihomo) WireGuard 订阅，
通过 GitHub Actions 定时更新并托管在仓库内的固定 URL 上。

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
2. 打开仓库 **Settings → Secrets and variables → Actions**：

| 名称 | 位置 | 必填 | 说明 |
|------|------|------|------|
| `CF_ORGANIZATION` | Variables 或 Secrets | 否 | Zero Trust 团队名，即 `xxx.cloudflareaccess.com` 中的 `xxx`；留空则注册普通 WARP |
| `CF_CLIENT_ID` | Variables 或 Secrets | 否 | Zero Trust Service Token 的 Client ID（团队接入时必填） |
| `CF_API_KEY` | Secrets（推荐）或 Variables | 条件 | Zero Trust Service Token 的 Client Secret（团队接入时必填） |
| `NUM_PROXIES` | Variables | 否 | 生成的节点数量，默认 16，上限 53 |

Service Token 在 Zero Trust 控制台 **Access controls → Service credentials → Service Tokens**
创建（创建时无需选择权限）。注意：Client Secret 只在创建成功后显示一次，请立即复制保存。

3. 运行一次 Action（**Actions → Update Clash Config → Run workflow**），
   之后会每 12 小时自动刷新。
4. 在 Clash / mihomo / Clash Verge 中添加上面的订阅地址。

## Zero Trust 前置条件（用团队模式时必读）

只用普通 WARP 可以跳过本节。若设置了 `CF_ORGANIZATION`，则下面两条**必须同时成立**，
否则 Access 会把请求当成普通浏览器访问、302 到身份登录页，日志报“团队接入页中没有找到 JWT”。

**1. 设备注册权限里要有 Service Auth 策略**

打开 **Access controls → Applications**，找到类型为 `WARP` 的应用
（即设备接入 / Device enrollment 应用），在 **Policies** 中确认存在一条：

- **Action** = `Service Auth`
- **Include** 规则包含 `Service Token`，并选中你创建的那个 Token
  （也可用 **Service Token Tag** 选择器匹配带相同 tag 的 Token）

关键点：**`Allow` 策略不能替代 `Service Auth`**。接入成功的设备在
**Team & Resources → Devices** 里会显示邮箱 `non_identity@<团队名>.cloudflareaccess.com`。

**2. 凭据必须完整**

| 项 | 格式 | 易错点 |
|----|------|--------|
| Client ID | `10d236528f8f17da4b63960162e9d102.access` | 末尾 `.access` 属于 ID 本身，**不能删** |
| Client Secret | 64 位十六进制，或新格式 `cfast_` 开头 | 只在创建时显示一次，复制不全最常见 |

**怎么判断卡在哪一步**：脚本失败时会打印
`HTTP 状态` / `Location` / `Set-Cookie 含 CF_Authorization` / `页面特征`。

- `Location` 指向 `/cdn-cgi/access/login/...` → 策略缺失或凭据不对（本节两条）
- `Set-Cookie` 里有 `CF_Authorization` 但仍失败 → 是后续注册终点问题，不是凭据问题

脚本不会打印凭据本身。

## 工作原理

- `scripts/generate_clash.py` 调用 Cloudflare 的设备注册 API：
  - 不设 Zero Trust 变量 → 走消费者版终点
    (`api.cloudflareclient.com`)，注册普通 WARP 设备；
  - 设置 `CF_ORGANIZATION` + Service Token → 先用 Service Token
    （`CF-Access-Client-Id` / `CF-Access-Client-Secret` 请求头）访问
    `https://<团队名>.cloudflareaccess.com/warp`，从 302 响应的
    `Set-Cookie: CF_Authorization=`（或 `Location`）取出约 60 秒有效的短期 JWT，
    再把它放在注册请求的 `CF-Access-Jwt-Assertion` 头中。注册会先尝试
    Zero Trust 专用终点 `zero-trust-client.cloudflareclient.com`，
    失败再回退到消费者版终点。
  - 注册响应中的 `client_id` 转为 WireGuard 的 `reserved` 字段，
    `private_key` / 接口地址来自注册结果，对端公钥为 Cloudflare 固定值。
    Zero Trust 设备可能不返回 `client_id`，此时不带 `reserved`。
- 同一台设备的凭据缓存在 `cache/keys.json` 并随仓库提交，避免每次运行
  都注册新设备；需要强制换设备时手动 Run workflow 并勾选/追加参数
  `--force-new-keys`（或清空 `cache/keys.json`）。
- 每台设备生成多个节点：不同 WARP 边缘 IP（IPv4/IPv6）× 已知可用端口，
  第一个节点固定为官方域名 `engage.cloudflareclient.com:2408`。
- 生成完整配置写入 `output/clash.yaml`，Action 提交回仓库，形成固定 URL。

## 本地运行

```bash
pip install -r requirements.txt
python scripts/generate_clash.py            # 普通 WARP
CF_ORGANIZATION=xxx CF_CLIENT_ID=... CF_API_KEY=... python scripts/generate_clash.py
```

## 自定义规则/分组

编辑 `config/template.yml`，其中的键会覆盖默认配置（`proxies`、
`proxy-groups` 由脚本自动生成，写在这里会被覆盖，请勿使用）。

## 目录结构

```
.github/workflows/update.yml   # 定时生成并提交配置
scripts/generate_clash.py      # 注册设备 + 生成 Clash 配置
config/template.yml            # 可选的自定义配置模板
output/clash.yaml              # 生成的订阅（固定 URL 托管点）
cache/keys.json                # 设备凭据缓存
```

## 安全提醒

- `CF_API_KEY` 建议放在 **Secrets** 中（放在 Variables 也可用，但会以明文显示），不要写进代码或缓存。
- `cache/keys.json` 与 `output/clash.yaml` 含设备私钥，仓库请设为 Private。
