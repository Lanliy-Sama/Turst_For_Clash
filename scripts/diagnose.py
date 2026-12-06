# -*- coding: utf-8 -*-
"""诊断 Cloudflare Zero Trust 的 Service Token 能否用于 WARP 设备接入。

只读取并打印“凭据形态”和端点的探测结果, 绝不打印凭据内容。

用法:
  set CF_ORGANIZATION=xxx & set CF_CLIENT_ID=... & set CF_API_KEY=...
  python scripts/diagnose.py

关键判据: 真凭据 / 错凭据 / 无凭据 三者的 GET /warp 响应是否完全相同
  完全相同 → Access 根本没在检查这个 Token, 说明 Token 未挂到设备注册策略上
  有差异   → 凭据已被识别, 问题在策略动作或后续注册步骤
"""

import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

ACCESS_DOMAIN_SUFFIX = ".cloudflareaccess.com"


def describe_secret(value):
    """描述 Client Secret 的形态(绝不打印内容)。"""
    v = (value or "").strip()
    if not v:
        return "空"
    info = [f"长度 {len(v)}"]
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        info.append("64 位十六进制 → 像 Service Token Secret(旧格式)")
    elif v.startswith("cfast_"):
        info.append("cfast_ 前缀 → 像 Service Token Secret(新格式)")
    elif v.startswith("v1.0-"):
        info.append("v1.0- 前缀 → 是 Cloudflare API Token, 不是 Service Token Secret")
    elif re.fullmatch(r"[A-Za-z0-9_-]{40}", v):
        info.append("40 位 → 可能是 Cloudflare API Token, 不是 Service Token Secret")
    else:
        info.append("形态未知, 请核对是否从 Service Tokens 页面复制")
    if any(c.isspace() for c in (value or "")):
        info.append("含空白字符(可能复制时带了换行)")
    return ", ".join(info)


def describe_client_id(value):
    """描述 Client ID 形态。"""
    v = (value or "").strip()
    if not v:
        return "空"
    parts = [f"长度 {len(v)}"]
    if v.lower().endswith(".access"):
        parts.append("含 .access 后缀(正确)")
    elif "." in v:
        parts.append("含点号但不是 .access 后缀, 请核对")
    else:
        parts.append("缺少 .access 后缀, 可能复制不完整")
    return ", ".join(parts)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """不跟随重定向, 直接把 302 暴露出来。"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def probe(url, headers=None):
    """GET 一次(不跟随重定向), 返回 (status, headers, body)。"""
    req = urllib.request.Request(url, headers=headers or {})
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=20) as resp:
            return resp.status, resp.headers, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers, exc.read().decode(errors="replace")
    except urllib.error.URLError as exc:
        return 0, {}, str(exc)


def cookie_names(headers):
    try:
        return [c.split("=", 1)[0] for c in (headers.get_all("Set-Cookie") or [])]
    except AttributeError:
        return []


def decode_meta(location):
    """解码登录跳转里的 meta 参数, 其中带有 Access 应用标识。"""
    try:
        query = urllib.parse.urlparse(location).query
        meta = urllib.parse.parse_qs(query).get("meta", [""])[0]
        if not meta:
            return None
        padded = meta + "=" * (-len(meta) % 4)
        return base64.urlsafe_b64decode(padded).decode(errors="replace")
    except (ValueError, TypeError, UnicodeError):
        return None


def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    raw_org = os.environ.get("CF_ORGANIZATION", "").strip()
    org = raw_org
    if "//" in org:
        org = org.split("//", 1)[1]
    org = org.split("/", 1)[0].strip().rstrip(".")
    while org.lower().endswith(ACCESS_DOMAIN_SUFFIX):
        org = org[: -len(ACCESS_DOMAIN_SUFFIX)].strip().rstrip(".")

    client_id = os.environ.get("CF_CLIENT_ID", "").strip().strip("'\"").strip()
    secret = os.environ.get("CF_API_KEY", "").strip()

    print("=== 凭据形态(不打印凭据内容) ===")
    print(f"  CF_ORGANIZATION : {org or '(空)'}" +
          (f"  [原始值已规范化为 {org}]" if org and org != raw_org else ""))
    print(f"  CF_CLIENT_ID    : {describe_client_id(client_id)}")
    print(f"  CF_API_KEY      : {describe_secret(secret)}")

    if not org:
        print("\n未设置 CF_ORGANIZATION, 当前是普通 WARP 模式, 不需要 Service Token。")
        print("如果只想用普通 WARP, 请把 CF_CLIENT_ID / CF_API_KEY 也留空。")
        return 0
    if not (client_id and secret):
        print("\n缺少 CF_CLIENT_ID 或 CF_API_KEY, 无法探测 Zero Trust 接入页。")
        return 1

    base = f"https://{org}.cloudflareaccess.com"
    token_headers = {
        "CF-Access-Client-Id": client_id,
        "CF-Access-Client-Secret": secret,
        "User-Agent": "okhttp/3.12.1",
    }
    # 关键判据: 带凭据 / 带错误凭据 / 不带凭据, 三者响应是否相同。
    # 全部相同 → Access 完全没在检查 Service Token, 说明该 Token 未挂到任何策略上。
    bad_headers = {
        "CF-Access-Client-Id": client_id,
        "CF-Access-Client-Secret": "x" * len(secret),
        "User-Agent": "okhttp/3.12.1",
    }
    probes = [
        ("GET /warp (带 Service Token)", f"{base}/warp", token_headers),
        ("GET /warp (带错误 Secret, 作对照)", f"{base}/warp", bad_headers),
        ("GET /warp (不带凭据, 对照组)", f"{base}/warp", {}),
    ]

    seen = {}
    for label, url, headers in probes:
        status, hdrs, body = probe(url, headers)
        location = (hdrs.get("Location") or "") if hdrs else ""
        print(f"\n--- {label} ---")
        print(f"  status  : {status}")
        print(f"  location: {location[:180] or '(无)'}")
        print(f"  cookies : {cookie_names(hdrs) or '(无)'}")
        if location:
            meta = decode_meta(location)
            if meta:
                print(f"  meta    : {meta[:400]}")
            kid = urllib.parse.parse_qs(urllib.parse.urlparse(location).query).get("kid")
            if kid:
                print(f"  kid     : {kid[0][:24]}...")
        if hdrs:
            for name in ("CF-Ray", "CF-Access-Aud", "Server"):
                if hdrs.get(name):
                    print(f"  {name}: {hdrs.get(name)}")
        print(f"  body    : {(body[:300].strip() or '(空)')}")
        seen[label] = (status, location)

    with_token = seen["GET /warp (带 Service Token)"]
    with_bad = seen["GET /warp (带错误 Secret, 作对照)"]
    without_token = seen["GET /warp (不带凭据, 对照组)"]
    identical = with_token == with_bad == without_token

    print("\n=== 结论 ===")
    if identical:
        print("  真凭据 / 错凭据 / 无凭据 三者响应完全相同 → Access 根本没在检查这个 Token。")
        print("  也就是说这个 Service Token 没有关联到 /warp 对应的设备注册策略。")
        print("")
        print("  请在控制台按以下顺序确认(缺任一步都不生效):")
        print("  1) Zero Trust → Team & Resources → Devices → Management 标签页")
        print("  2) Device enrollment permissions 区块点 Manage")
        print("  3) Policies 标签 → Create new policy")
        print("  4) Action 选 Service Auth")
        print("  5) Selector 选 Any Access Service Token (或 Service Token → 选中你的 Token)")
        print("  6) 保存策略")
        print("  7) 回到 Device enrollment permissions, 把该策略加入列表, 再点 Save")
        print("")
        print("  如果 1~7 都已确认做过, 请检查:")
        print("  - 该 Service Token 是否已过期或被删除(Service Tokens 有有效期)")
        print(f"  - 团队名是否正确(当前 {org})")
        print("  - 策略刚改完可能需要几十秒到几分钟生效, 可稍后重试")
    else:
        print("  三者响应不完全相同 → Access 确实在检查凭据。")
        print("  若真凭据仍拿不到 JWT, 问题在策略动作或 Token 状态,")
        print("  请把上面的 status / location / meta 发出来继续排查。")
    return 0 if not identical else 1


if __name__ == "__main__":
    sys.exit(main())
