# -*- coding: utf-8 -*-
"""诊断 Cloudflare Zero Trust 的 Service Token 能否用于 WARP 设备接入。

只读取并打印“凭据形态”和几个端点的探测结果, 绝不打印凭据内容。

用法:
  set CF_ORGANIZATION=xxx & set CF_CLIENT_ID=... & set CF_API_KEY=...
  python scripts/diagnose.py

判读:
  get-identity 返回 200 且邮箱是 non_identity@<团队>.cloudflareaccess.com
      → Service Token 有效, 问题在 WARP 应用的设备注册权限(需 Service Auth 策略并覆盖该 Token)
  get-identity 也 302 到 /cdn-cgi/access/login/
      → 凭据无效: Client ID 不完整、Client Secret 不完整/已失效, 或填成了 API Token
"""

import json
import os
import re
import sys
import urllib.error
import urllib.request

ACCESS_DOMAIN_SUFFIX = ".cloudflareaccess.com"


def describe_secret(value):
    """描述 Client Secret 的形态(绝不打印内容), 用于判断是否填错了密钥类型。"""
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
    probes = [
        ("GET /cdn-cgi/access/get-identity (带 Service Token)",
         f"{base}/cdn-cgi/access/get-identity", token_headers),
        ("GET /warp (带 Service Token)", f"{base}/warp", token_headers),
        ("GET /warp (不带凭据, 对照组)", f"{base}/warp", {}),
    ]

    identity_ok = False
    for label, url, headers in probes:
        status, hdrs, body = probe(url, headers)
        location = (hdrs.get("Location") or "") if hdrs else ""
        print(f"\n--- {label} ---")
        print(f"  status  : {status}")
        print(f"  location: {location[:180] or '(无)'}")
        print(f"  cookies : {cookie_names(hdrs) or '(无)'}")
        print(f"  body    : {(body[:300].strip() or '(空)')}")

        if "get-identity" in label and status == 200:
            try:
                data = json.loads(body)
            except json.JSONDecodeError:
                data = {}
            email = (data.get("identity") or {}).get("email") or data.get("email") or ""
            print(f"  identity email: {email or '(未取到)'}")
            identity_ok = True

    print("\n=== 结论 ===")
    if identity_ok:
        print("  Service Token 本身有效(能换取身份)。")
        print("  失败原因在 WARP 应用的设备注册权限: 需要一条 Action = Service Auth 的策略,")
        print("  且 Include 规则覆盖这个 Service Token。仅 Allow 策略无效。")
        print("  位置: Access controls → Applications → 类型为 WARP 的应用 → Policies。")
    else:
        print("  Service Token 未被 Access 接受(连 get-identity 都跳登录页)。")
        print("  按可能性排查:")
        print("   1) CF_API_KEY 是否填成了 Cloudflare API Token(应为 Service Token 的 Client Secret)")
        print("   2) Client Secret 是否复制完整(只在创建时显示一次, 建议重建一个)")
        print("   3) CF_CLIENT_ID 是否完整(含末尾 .access)")
        print("   4) 该 Service Token 是否已被删除或过期(Service Tokens 有有效期)")
    return 0 if identity_ok else 1


if __name__ == "__main__":
    sys.exit(main())
