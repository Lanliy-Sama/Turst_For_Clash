#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
将 Cloudflare WARP / Zero Trust 设备转换为 Clash (mihomo) WireGuard 订阅配置。

工作方式:
1. 读取缓存 (cache/keys.json) 复用已注册的设备; 未命中或指定 --force-new-keys
   时调用 Cloudflare 注册 API 注册新设备。
2. 若设置了 Zero Trust 相关变量 (CF_ORGANIZATION / CF_CLIENT_ID / CF_API_KEY),
   先用 Service Token 向团队接入页换取短期 JWT, 再带在注册请求头中,
   设备即加入对应 Zero Trust 团队; 否则注册普通 WARP 设备。
3. 用设备凭据生成一批 WireGuard 节点(不同 WARP 边缘 IP / 端口),
   写入 output/clash.yaml 并提交回仓库, 形成固定订阅地址。

环境变量:
CF_ORGANIZATION Zero Trust 团队名 (即 xxx.cloudflareaccess.com 中的 xxx), 可选
CF_CLIENT_ID Zero Trust Service Token 的 Client ID (含 .access), 团队接入时必填
CF_API_KEY Zero Trust Service Token 的 Client Secret, 团队接入时必填
NUM_PROXIES 生成的节点数量, 默认 16
CF_API_BASE 消费者版注册 API 地址
CF_ZT_API_BASE Zero Trust 设备注册 API 地址
"""

import base64
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
CACHE_FILE = ROOT / "cache" / "keys.json"
OUTPUT_FILE = ROOT / "output" / "clash.yaml"
TEMPLATE_FILE = ROOT / "config" / "template.yml"

API_BASE = os.environ.get(
    "CF_API_BASE", "https://api.cloudflareclient.com/v0a4005/reg"
).rstrip("/")
# Zero Trust 设备使用专用注册终点(消费者版终点不接受 CF-Access-Jwt-Assertion)
ZT_API_BASE = os.environ.get(
    "CF_ZT_API_BASE", "https://zero-trust-client.cloudflareclient.com/v0a5721/reg"
).rstrip("/")
# Zero Trust 团队接入页: 用 Service Token 访问后, 302 响应的 Set-Cookie/Location 中带短期 JWT
ACCESS_AUTH_URL = "https://{organization}.cloudflareaccess.com/warp"
JWT_PATTERN = re.compile(r"token=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")
JWT_ONLY_PATTERN = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
ACCESS_DOMAIN_SUFFIX = ".cloudflareaccess.com"

# Cloudflare WARP 服务端固定公钥(API 返回 peers 时以返回值优先)
CF_PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

MAX_RETRIES = 6
MAX_CACHE_PER_ORG = 5

# WARP 边缘节点已知的 IPv4 网段与端口
V4_PREFIXES = [
    "162.159.192.", "162.159.193.", "162.159.195.", "162.159.204.",
    "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.",
]
V6_PREFIX = "2606:4700:d%d:"
PORTS = [
    500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939,
    942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070,
    1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854,
    4177, 4198, 4233, 4500, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
]

GROUP_MAIN = "🚀 节点选择"
GROUP_AUTO = "♻️ 自动选择"

DEFAULT_CONFIG = {
    "mixed-port": 7890,
    "allow-lan": False,
    "mode": "rule",
    "log-level": "info",
    "ipv6": True,
    "unified-delay": True,
    "tcp-concurrent": True,
    "external-controller": "127.0.0.1:9090",
    "dns": {
        "enable": True,
        "ipv6": True,
        "enhanced-mode": "fake-ip",
        "fake-ip-range": "198.18.0.1/16",
        "default-nameserver": ["223.5.5.5", "119.29.29.29"],
        "nameserver": ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"],
        "fallback": ["tls://1.1.1.1", "tls://8.8.8.8"],
    },
    "rules": ["GEOIP,CN,DIRECT", f"MATCH,{GROUP_MAIN}"],
}


# ---------------------------------------------------------------- 设备注册 ----

def normalize_organization(value):
    """把 CF_ORGANIZATION 统一成团队名。

    允许用户直接粘贴完整域名 (xxx.cloudflareaccess.com) 或带协议/路径的 URL,
    避免拼出 xxx.cloudflareaccess.com.cloudflareaccess.com。
    """
    text = (value or "").strip()
    if not text:
        return ""
    if "//" in text:
        text = text.split("//", 1)[1]
    text = text.split("/", 1)[0].strip().rstrip(".")
    lowered = text.lower()
    # 用户可能重复粘贴了后缀, 循环剥离
    while lowered.endswith(ACCESS_DOMAIN_SUFFIX):
        text = text[: -len(ACCESS_DOMAIN_SUFFIX)].strip().rstrip(".")
        lowered = text.lower()
    return text


def normalize_client_id(value):
    """清洗 Service Token 的 Client ID。

    Client ID 形如 88bf3b6d86161464f6509f7219099e57.access, 末尾的 .access 是它
    自身的一部分, 必须原样发送; 去掉后 Cloudflare 会认为凭据无效并返回登录页。
    这里只去掉空白和粘贴时可能带上的引号。
    """
    text = (value or "").strip().strip("'\"").strip()
    return text


def generate_keypair():
    """生成 X25519 密钥对并做 RFC7748 私钥钳位, 返回 base64 字符串。"""
    raw = bytearray(X25519PrivateKey.generate().private_bytes_raw())
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    private = bytes(raw)
    public = X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()
    return (
        base64.b64encode(private).decode(),
        base64.b64encode(public).decode(),
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """禁止自动跟随重定向。

    Service Token 通过认证后, 团队接入页会 302 到 com.cloudflare.warp://...?token=JWT,
    这不是 http(s) URL, 自动跟随会失败或绕到登录页, 所以这里手动处理 302 响应。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _jwt_from_set_cookie(headers):
    """从 Set-Cookie 里取 CF_Authorization 的 JWT。"""
    try:
        cookies = headers.get_all("Set-Cookie") or []
    except AttributeError:
        return None
    for raw in cookies:
        for part in raw.split(";"):
            entry = part.strip()
            if entry.startswith("CF_Authorization="):
                value = entry.split("=", 1)[1].strip()
                if looks_like_jwt(value):
                    return value
    return None


def looks_like_jwt(token):
    """粗判是否为三段式 base64url JWT。"""
    token = (token or "").strip()
    return len(token) >= 32 and JWT_ONLY_PATTERN.fullmatch(token) is not None


def fetch_team_jwt(organization, client_id, client_secret):
    """用 Service Token 换取设备注册用的短期 JWT (即 CF-Access-Jwt-Assertion)。

    Client ID 必须原样发送(含 .access 后缀)。认证通过时 Cloudflare 在 302 响应的
    Set-Cookie 里下发 CF_Authorization=<JWT>; 若被拒绝则返回登录页, 页面中没有 token。
    """
    req = urllib.request.Request(
        ACCESS_AUTH_URL.format(organization=organization),
        headers={
            "CF-Access-Client-Id": client_id,
            "CF-Access-Client-Secret": client_secret,
            "User-Agent": "okhttp/3.12.1",
        },
    )
    hint = ("请检查 CF_ORGANIZATION / CF_CLIENT_ID / CF_API_KEY 是否正确; Client ID 必须"
            "原样填写(含末尾的 .access), Client Secret 需完整(旧格式 64 位十六进制, "
            "新格式 cfast_ 开头); 并确认该 Access 应用策略中包含 Action 为 Service Auth "
            "的规则且覆盖了这个 Service Token")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(req, timeout=30) as resp:
            headers, body = resp.headers, resp.read().decode(errors="replace")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:200]
        if exc.code not in (301, 302, 303, 307, 308):
            raise SystemExit(f"访问团队接入页失败 HTTP {exc.code}: {detail}\n{hint}") from None
        headers, body = exc.headers, detail
    except urllib.error.URLError as exc:
        raise SystemExit(f"访问团队接入页失败: {exc}\n{hint}") from None

    token = _jwt_from_set_cookie(headers)
    if not token:
        match = JWT_PATTERN.search(body) or JWT_PATTERN.search(headers.get("Location") or "")
        if match:
            token = match.group(1)
    if not token:
        # 输出足够定位问题的信息, 但不打印凭据本身
        status = getattr(headers, "status", None) or "?"
        location = headers.get("Location") or "(无)"
        has_auth_cookie = "CF_Authorization" in (str(headers.get_all("Set-Cookie") or ""))
        page = "登录页(Access 拒绝了该 Service Token)" if (
            "/cdn-cgi/access/" in body or "sign in" in body.lower()
        ) else (body[:160].replace("\n", " ") or "(空)")
        raise SystemExit(
            "团队接入页中没有找到 JWT。\n"
            f"  HTTP 状态: {status}\n"
            f"  Location: {location[:120]}\n"
            f"  Set-Cookie 含 CF_Authorization: {has_auth_cookie}\n"
            f"  页面特征: {page}\n"
            f"{hint}"
        )
    return token


class RegisterError(Exception):
    """注册请求失败(携带 HTTP 状态, 便于决定是否回退到另一个终点)。"""

    def __init__(self, code, detail):
        super().__init__(f"HTTP {code}: {detail}")
        self.code = code
        self.detail = detail


def _post_json(url, body, headers):
    """POST JSON, 对 429/5xx 按 Retry-After 重试。

    成功返回解析后的响应; 4xx 抛 RegisterError(不重试), 重试耗尽也抛 RegisterError。
    """
    data = json.dumps(body).encode()
    last = RegisterError(0, "未知错误")
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=30) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            last = RegisterError(exc.code, detail)
            if exc.code == 429 or exc.code >= 500:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    delay = max(5, int(retry_after))
                except (TypeError, ValueError):
                    delay = min(60, 5 * attempt)
                print(f"  注册被限流/服务端错误, {delay}s 后重试 ({attempt}/{MAX_RETRIES})")
                time.sleep(delay)
                continue
            raise last
        except urllib.error.URLError as exc:
            last = RegisterError(0, str(exc))
            print(f"  网络错误, {5 * attempt}s 后重试 ({attempt}/{MAX_RETRIES})")
            time.sleep(5 * attempt)
    raise last


def _register_zero_trust(public_key, tos, jwt):
    """Zero Trust 注册: 先试专用终点, 失败再回退到消费者版终点(均带 JWT 头)。

    两种终点在社区实现中都存在, 依次尝试可避免单一终点变更导致整体失败。
    """
    zt_body = {
        "key": public_key,
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "install_id": "",
        "fcm_token": "",
        "model": "PC",
        "type": "PC",
        "serial_number": os.urandom(8).hex(),
        "locale": "en_US",
        "tos": tos,
    }
    consumer_body = {
        "key": public_key,
        "install_id": base64.b64encode(os.urandom(12)).decode(),
        "fcm_token": "",
        "tos": tos,
        "model": "PC",
        "type": "PC",
        "locale": "en_US",
        "warp_enabled": True,
    }

    attempts = [
        ("zero-trust-client 专用终点", ZT_API_BASE, zt_body,
         {"CF-Client-Version": "a-2.5.8-5721"}),
        ("消费者版终点", API_BASE, consumer_body, {}),
    ]
    errors = []
    for label, url, body, extra in attempts:
        headers = {
            "Content-Type": "application/json; charset=UTF-8",
            "User-Agent": "okhttp/3.12.1",
            "Connection": "Keep-Alive",
            "Accept": "application/json",
            "CF-Access-Jwt-Assertion": jwt,
            **extra,
        }
        try:
            result = _post_json(url, body, headers)
        except RegisterError as exc:
            errors.append(f"{label}: {exc}")
            print(f"  {label} 注册失败 ({exc.code or '网络'}), 尝试下一个终点")
            continue
        print(f"  已通过{label}完成注册")
        return result, url

    raise SystemExit(
        "Zero Trust 设备注册失败, 两个终点均未成功:\n  "
        + "\n  ".join(errors)
        + "\n常见原因: 该 Service Token 未被允许注册设备(需在 Zero Trust 控制台把 "
          "Service Token 加入 Access 应用的 Service Auth 策略), 或团队名 / 客户端 ID 有误。"
    )


def register_device(organization, client_id, client_secret):
    """注册设备并返回凭据字典。

    普通 WARP 走消费者版注册终点; Zero Trust 设备把 Service Token 换取的
    JWT 放在 CF-Access-Jwt-Assertion 请求头中注册。
    """
    private_key, public_key = generate_keypair()
    tos = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    if organization:
        jwt = fetch_team_jwt(organization, client_id, client_secret)
        result, _ = _register_zero_trust(public_key, tos, jwt)
    else:
        install_id = base64.b64encode(os.urandom(12)).decode()
        body = {
            "key": public_key,
            "install_id": install_id,
            "fcm_token": f"{install_id}:APA91b{base64.b64encode(os.urandom(110)).decode()}",
            "tos": tos,
            "model": "PC",
            "type": "Android",
            "locale": "en_US",
            "warp_enabled": True,
        }
        headers = {
            "Content-Type": "application/json; charset=UTF-8",
            "User-Agent": "okhttp/3.12.1",
            "Connection": "Keep-Alive",
            "Accept": "application/json",
        }
        try:
            result = _post_json(API_BASE, body, headers)
        except RegisterError as exc:
            raise SystemExit(f"注册失败 {exc}") from None

    config = result.get("config") or {}

    # 部分注册响应不带 config(常见于 Zero Trust), 需用设备 token 再 GET 一次
    if not (config.get("peers") and (config.get("interface") or {}).get("addresses")):
        device_id, device_token = result.get("id"), result.get("token")
        if device_id and device_token:
            fetch_base = (ZT_API_BASE if organization else API_BASE).rsplit("/reg", 1)[0]
            try:
                req = urllib.request.Request(
                    f"{fetch_base}/reg/{device_id}",
                    headers={
                        "Accept": "application/json",
                        "Authorization": f"Bearer {device_token}",
                        "User-Agent": "okhttp/3.12.1",
                    },
                )
                with urllib.request.urlopen(req, timeout=30) as resp:
                    fetched = json.loads(resp.read().decode())
                if fetched.get("config"):
                    result = fetched
                    config = fetched["config"]
                    print("  注册响应不含配置, 已通过设备 token 取回")
            except (urllib.error.HTTPError, urllib.error.URLError,
                    json.JSONDecodeError) as exc:
                print(f"  取回设备配置失败(继续使用注册响应): {exc}")

    # 消费者版设备必须带 reserved(由 config.client_id 解码);
    # Zero Trust 设备可能不返回 client_id, 此时不带 reserved 也能连接。
    reserved_b64 = config.get("client_id")
    if reserved_b64:
        reserved = list(base64.b64decode(reserved_b64))
    elif organization:
        reserved = []
    else:
        raise SystemExit("注册响应缺少 client_id, 无法构造 reserved 字段")

    interface = config.get("interface") or {}
    addresses = interface.get("addresses") or {}
    v4 = addresses.get("v4") or "172.16.0.2"
    v6 = addresses.get("v6") or "2606:4700:110:" + ":".join(
        f"{random.randint(0, 0xFFFF):x}" for _ in range(5)
    )

    peers = config.get("peers") or []
    peer_key = (peers[0].get("public_key") if peers else None) or CF_PEER_PUBLIC_KEY

    return {
        "organization": organization or "",
        "device_id": result.get("id", ""),
        "private_key": private_key,
        "peer_public_key": peer_key,
        "reserved": reserved,
        "interface_v4": v4 if "/" in v4 else f"{v4}/32",
        "interface_v6": v6 if "/" in v6 else f"{v6}/128",
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


# ------------------------------------------------------------------- 缓存 ----

def load_cache():
    if not CACHE_FILE.exists():
        return []
    try:
        data = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        print("  缓存文件损坏, 忽略并重新注册")
        return []


def save_cache(entries):
    by_org = {}
    for entry in entries:
        by_org.setdefault(entry.get("organization", ""), []).append(entry)
    trimmed = []
    for org_entries in by_org.values():
        trimmed.extend(org_entries[-MAX_CACHE_PER_ORG:])
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    CACHE_FILE.write_text(json.dumps(trimmed, indent=2, ensure_ascii=False), encoding="utf-8")


def pick_device(force_new, organization, client_id, client_secret):
    """优先复用缓存设备, 否则注册新设备。"""
    if not force_new:
        candidates = [
            e for e in load_cache()
            if e.get("organization") == (organization or "")
            and e.get("private_key") and "reserved" in e
        ]
        if candidates:
            entry = random.choice(candidates)
            print(f"  复用缓存设备 {entry.get('device_id') or '(无 ID)'} "
                  f"(注册于 {entry.get('created_at')})")
            return entry, False

    print("  正在注册新设备 ...")
    entry = register_device(organization, client_id, client_secret)
    print(f"  注册成功, 设备 ID: {entry['device_id']}")
    entries = load_cache()
    entries.append(entry)
    save_cache(entries)
    return entry, True


# -------------------------------------------------------------- 节点构建 ----

def build_proxies(entry, count):
    """用一台设备凭据生成多个不同边缘 IP/端口的 WireGuard 节点。"""
    combos = set()

    def pick_endpoint():
        while True:
            if random.random() < 0.75:
                server = random.choice(V4_PREFIXES) + str(random.randint(1, 254))
            else:
                server = V6_PREFIX % random.randint(0, 1) + ":".join(
                    f"{random.randint(0, 0xFFFF):x}" for _ in range(5)
                )
            port = random.choice(PORTS)
            if (server, port) not in combos:
                combos.add((server, port))
                return server, port

    # 首个节点使用官方域名, 由客户端解析
    endpoints = [("engage.cloudflareclient.com", 2408)]
    endpoints += [pick_endpoint() for _ in range(max(0, count - 1))]

    proxies = []
    for index, (server, port) in enumerate(endpoints):
        if server == "engage.cloudflareclient.com":
            name = "WARP-官方域名-2408"
        elif ":" in server:
            name = f"WARP-IPv6-{index:02d}-{port}"
        else:
            name = f"WARP-{server}-{port}"
        proxies.append({
            "name": name,
            "type": "wireguard",
            "server": server,
            "port": port,
            "ip": entry["interface_v4"],
            "ipv6": entry["interface_v6"],
            "private-key": entry["private_key"],
            "public-key": entry["peer_public_key"],
            "allowed-ips": ["0.0.0.0/0", "::/0"],
            # 每个节点独立副本, 避免 YAML 锚点/别名; Zero Trust 设备无 reserved 时省略
            **({"reserved": list(entry["reserved"])} if entry.get("reserved") else {}),
            "mtu": 1280,
            "udp": True,
        })
    return proxies


def build_config(proxies):
    """生成完整 Clash 配置; 存在 config/template.yml 时以它为基底覆盖默认项。"""
    config = json.loads(json.dumps(DEFAULT_CONFIG))  # 深拷贝
    if TEMPLATE_FILE.exists():
        overrides = yaml.safe_load(TEMPLATE_FILE.read_text(encoding="utf-8")) or {}
        config.update(overrides)

    names = [p["name"] for p in proxies]
    config["proxies"] = proxies
    config["proxy-groups"] = [
        {"name": GROUP_MAIN, "type": "select",
         "proxies": [GROUP_AUTO, *names, "DIRECT"]},
        {"name": GROUP_AUTO, "type": "url-test", "proxies": names,
         "url": "https://www.gstatic.com/generate_204",
         "interval": 300, "tolerance": 50, "lazy": True},
    ]
    return config


# ------------------------------------------------------------------- 主流程 ----

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    force_new = "--force-new-keys" in sys.argv[1:]
    raw_organization = os.environ.get("CF_ORGANIZATION", "").strip()
    organization = normalize_organization(raw_organization)
    client_id = normalize_client_id(os.environ.get("CF_CLIENT_ID", ""))
    client_secret = os.environ.get("CF_API_KEY", "").strip()

    if raw_organization and not organization:
        raise SystemExit("CF_ORGANIZATION 无法解析出团队名, 请填写 xxx.cloudflareaccess.com "
                         "中的 xxx (也可以直接粘贴完整域名)")
    if organization and not (client_id and client_secret):
        raise SystemExit("设置了 CF_ORGANIZATION 时, 必须同时提供 CF_CLIENT_ID 和 CF_API_KEY "
                         "(Zero Trust Service Token)")
    if not organization and (client_id or client_secret):
        raise SystemExit("提供了 CF_CLIENT_ID / CF_API_KEY 时, 必须同时设置 CF_ORGANIZATION "
                         "(Zero Trust 团队名)")
    if organization and organization != raw_organization:
        print(f"  已从 CF_ORGANIZATION 中提取团队名: {organization}")

    try:
        num_proxies = int(os.environ.get("NUM_PROXIES", "16"))
    except ValueError:
        num_proxies = 16
    num_proxies = max(1, min(num_proxies, 53))

    mode = f"Zero Trust 团队 {organization}" if organization else "普通 WARP"
    print(f"[1/3] 获取设备凭据 ({mode}, force_new={force_new})")
    entry, _ = pick_device(force_new, organization, client_id, client_secret)

    print(f"[2/3] 生成 {num_proxies} 个 WireGuard 节点")
    proxies = build_proxies(entry, num_proxies)

    print("[3/3] 写出 Clash 配置")
    config = build_config(proxies)
    header = (
        f"# Cloudflare WARP/Zero Trust -> Clash (mihomo) 订阅\n"
        f"# 更新时间: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"# 模式: {mode}\n"
        f"# 设备 ID: {entry['device_id']}\n\n"
    )
    body = yaml.safe_dump(config, allow_unicode=True, sort_keys=False,
                          default_flow_style=False, width=4096)
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(header + body, encoding="utf-8")

    print(f"完成: {OUTPUT_FILE} ({len(proxies)} 个节点, "
          f"设备 ID {entry['device_id']})")


if __name__ == "__main__":
    main()
