#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
将 Cloudflare WARP / Zero Trust 设备转换为 Clash (mihomo) WireGuard 订阅配置。

工作方式:
1. 读取缓存 (cache/keys.json) 复用已注册的设备; 未命中或指定 --force-new-keys
   时调用 Cloudflare 注册 API 注册新设备。
2. 若设置了 Zero Trust 相关变量 (CF_ORGANIZATION / CF_CLIENT_ID / CF_API_KEY),
   先用 Service Token 向团队接入页换取短期 JWT 并带在注册请求头中,
   设备即加入对应 Zero Trust 团队; 否则注册普通 WARP 设备。
3. 用设备凭据生成一批 WireGuard 节点(不同 WARP 边缘 IP / 端口),
   写入 output/clash.yaml 并提交回仓库, 形成固定订阅地址。

环境变量:
CF_ORGANIZATION Zero Trust 团队名 (即 xxx.cloudflareaccess.com 中的 xxx), 可选
CF_CLIENT_ID Zero Trust Service Token 的 Client ID, 团队接入时必填
CF_API_KEY Zero Trust Service Token 的 Client Secret, 团队接入时必填
NUM_PROXIES 生成的节点数量, 默认 16
CF_API_BASE 注册 API 地址, 默认 https://api.cloudflareclient.com/v0a4005/reg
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
# Zero Trust 团队接入页: 用 Service Token 访问后, 页面中带有短期 JWT
ACCESS_AUTH_URL = "https://{organization}.cloudflareaccess.com/warp"
JWT_PATTERN = re.compile(r"token=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")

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


def fetch_team_jwt(organization, client_id, client_secret):
    """用 Service Token 访问团队接入页, 从中取出短期 JWT (即 CF-Access-Jwt-Assertion)。"""
    req = urllib.request.Request(
        ACCESS_AUTH_URL.format(organization=organization),
        headers={
            "CF-Access-Client-Id": client_id,
            "CF-Access-Client-Secret": client_secret,
            "User-Agent": "okhttp/3.12.1",
        },
    )
    hint = ("请检查 CF_ORGANIZATION / CF_CLIENT_ID / CF_API_KEY 是否正确, 并确认该 Service "
            "Token 已被允许注册 WARP (见 README 的 Zero Trust 配置步骤)")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode(errors="replace")
            final_url = resp.geturl()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:200]
        raise SystemExit(f"访问团队接入页失败 HTTP {exc.code}: {detail}\n{hint}") from None
    except urllib.error.URLError as exc:
        raise SystemExit(f"访问团队接入页失败: {exc}\n{hint}") from None

    match = JWT_PATTERN.search(body) or JWT_PATTERN.search(final_url)
    if not match:
        raise SystemExit(f"团队接入页中没有找到 JWT。\n{hint}")
    return match.group(1)


def register_device(organization, client_id, client_secret):
    """调用 Cloudflare 注册 API, 返回设备凭据字典。"""
    private_key, public_key = generate_keypair()
    install_id = base64.b64encode(os.urandom(12)).decode()
    body = {
        "key": public_key,
        "install_id": install_id,
        "fcm_token": f"{install_id}:APA91b{base64.b64encode(os.urandom(110)).decode()}",
        "tos": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "model": "PC",
        "type": "Android",
        "locale": "en_US",
        "warp_enabled": True,
    }
    data = json.dumps(body).encode()
    headers = {
        "Content-Type": "application/json; charset=UTF-8",
        "User-Agent": "okhttp/3.12.1",
        "Connection": "Keep-Alive",
    }
    # Zero Trust (Team) 接入: Service Token 换取的 JWT 放在请求头中
    if organization:
        headers["CF-Access-Jwt-Assertion"] = fetch_team_jwt(
            organization, client_id, client_secret
        )

    last_error = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            req = urllib.request.Request(API_BASE, data=data, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=30) as resp:
                result = json.loads(resp.read().decode())
                break
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode(errors="replace")[:300]
            if exc.code == 429 or exc.code >= 500:
                retry_after = exc.headers.get("Retry-After") if exc.headers else None
                try:
                    delay = max(5, int(retry_after))
                except (TypeError, ValueError):
                    delay = min(60, 5 * attempt)
                last_error = f"HTTP {exc.code}: {detail}"
                print(f" 注册被限流/服务端错误, {delay}s 后重试 ({attempt}/{MAX_RETRIES})")
                time.sleep(delay)
                continue
            raise SystemExit(f"注册失败 HTTP {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            last_error = str(exc)
            print(f" 网络错误, {5 * attempt}s 后重试 ({attempt}/{MAX_RETRIES})")
            time.sleep(5 * attempt)
    else:
        raise SystemExit(f"注册失败(已重试 {MAX_RETRIES} 次): {last_error}")

    config = result.get("config") or {}
    reserved_b64 = config.get("client_id")
    if not reserved_b64:
        raise SystemExit("注册响应缺少 client_id, 无法构造 reserved 字段")
    reserved = list(base64.b64decode(reserved_b64))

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
        print(" 缓存文件损坏, 忽略并重新注册")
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
            and e.get("private_key") and e.get("reserved")
        ]
        if candidates:
            entry = random.choice(candidates)
            print(f" 复用缓存设备 {entry.get('device_id') or '(无 ID)'} "
                  f"(注册于 {entry.get('created_at')})")
            return entry, False

    print(" 正在注册新设备 ...")
    entry = register_device(organization, client_id, client_secret)
    print(f" 注册成功, 设备 ID: {entry['device_id']}")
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
            "reserved": list(entry["reserved"]),  # 每个节点独立副本, 避免 YAML 锚点/别名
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
    organization = os.environ.get("CF_ORGANIZATION", "").strip()
    client_id = os.environ.get("CF_CLIENT_ID", "").strip()
    client_secret = os.environ.get("CF_API_KEY", "").strip()

    if organization and not (client_id and client_secret):
        raise SystemExit("设置了 CF_ORGANIZATION 时, 必须同时提供 CF_CLIENT_ID 和 CF_API_KEY "
                         "(Zero Trust Service Token)")
    if not organization and (client_id or client_secret):
        raise SystemExit("提供了 CF_CLIENT_ID / CF_API_KEY 时, 必须同时设置 CF_ORGANIZATION "
                         "(Zero Trust 团队名)")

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
