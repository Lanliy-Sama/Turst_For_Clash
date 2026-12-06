#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cloudflare Zero Trust -> Clash (mihomo) 订阅生成器。

流程(与 warp-cli 的行为一致):
  1. 用 Access Service Token 请求 https://<team>.cloudflareaccess.com/warp,
     拿到 302 跳转 com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=<JWT>。
     该 JWT 有效期约 60 秒。
  2. 带 Cf-Access-Jwt-Assertion: <JWT> 向 api.devices.cloudflare.com/v0/reg
     注册一台无头客户端设备, 请求体只需 {type, key}。
  3. 用返回的 config(接口地址 / 对端公钥 / 边缘端点与端口)生成 Clash 节点。

环境变量:
  CF_ORGANIZATION  Zero Trust 团队名 (xxx.cloudflareaccess.com 中的 xxx), 必填
  CF_CLIENT_ID     Access Service Token 的 Client ID (形如 32位hex.access), 必填
  CF_API_KEY       Access Service Token 的 Client Secret, 必填
  NUM_PROXIES      生成的节点数量上限, 默认 16
  CF_ZT_API_BASE   注册 API 地址, 默认 https://api.devices.cloudflare.com
"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parents[1]
CACHE_FILE = ROOT / "cache" / "keys.json"
OUTPUT_FILE = ROOT / "output" / "clash.yaml"
TEMPLATE_FILE = ROOT / "config" / "template.yml"

ZT_API_BASE = os.environ.get(
    "CF_ZT_API_BASE", "https://api.devices.cloudflare.com"
).rstrip("/")
ACCESS_AUTH_URL = "https://{team}.cloudflareaccess.com/warp"
ACCESS_DOMAIN_SUFFIX = ".cloudflareaccess.com"

TOKEN_IN_URL = re.compile(r"[?&]token=([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)")
JWT_ONLY = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")

CF_PEER_PUBLIC_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
MAX_CACHE_ENTRIES = 5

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

# 换取 JWT 时依次尝试的请求变体: Cloudflare 可能按 UA 区分客户端
JWT_ATTEMPTS = [
    ("curl", []),
    ("okhttp UA", ["-A", "okhttp/3.12.1"]),
    ("warp-cli UA", ["-A", "Warp/1.0"]),
]


class ZeroTrustError(Exception):
    """接入或注册失败, 携带可供排查的说明。"""


# ------------------------------------------------------------------ 工具 ----

def normalize_team(value):
    """把 CF_ORGANIZATION 规范成团队名, 允许粘贴完整域名或 URL。"""
    text = (value or "").strip()
    if "//" in text:
        text = text.split("//", 1)[1]
    text = text.split("/", 1)[0].strip().rstrip(".")
    lowered = text.lower()
    while lowered.endswith(ACCESS_DOMAIN_SUFFIX):
        text = text[: -len(ACCESS_DOMAIN_SUFFIX)].strip().rstrip(".")
        lowered = text.lower()
    return text


def normalize_client_id(value):
    """Client ID 原样保留(末尾 .access 属于 ID 本身), 只去掉空白与引号。

    也兼容把整行 "CF-Access-Client-Id: xxx" 粘进来的情况。
    """
    text = (value or "").strip().strip("'\"").strip()
    lowered = text.lower()
    if lowered.startswith("cf-access-client-id:"):
        text = text.split(":", 1)[1].strip()
    return text


def normalize_client_secret(value):
    """Client Secret 原样保留, 去掉空白与引号/整行 header 前缀。"""
    text = (value or "").strip().strip("'\"").strip()
    if text.lower().startswith("cf-access-client-secret:"):
        text = text.split(":", 1)[1].strip()
    return text


def _curl_binary():
    exe = shutil.which("curl")
    if not exe:
        raise ZeroTrustError(
            "未找到 curl。Windows 10 1803+ 自带 curl；Linux/macOS 一般已安装, "
            "否则请先安装 curl。"
        )
    return exe


def curl(args, stdin_text=None, timeout=90):
    """调用 curl, 返回 (stdout, stderr)。失败时抛 ZeroTrustError。"""
    exe = _curl_binary()
    cmd = [exe, "-sS", "--max-time", "30", *args]
    try:
        proc = subprocess.run(
            cmd, input=stdin_text, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        raise ZeroTrustError(f"curl 超时: {' '.join(args[-1:])}") from None
    if proc.returncode != 0:
        detail = (proc.stderr or "").strip()[:300]
        raise ZeroTrustError(f"curl 失败({proc.returncode}): {detail}")
    return proc.stdout, proc.stderr


def http_with_headers(url, header_lines, extra_args=None, want_body=True):
    """GET 一次, 返回 (status, redirect_url, body)。

    用临时文件承接 body: 既不污染 stdout, 也能在 Location 没有 token 时兜底查找。
    """
    fd, body_path = tempfile.mkstemp(prefix="cfwarp-", suffix=".body")
    os.close(fd)
    try:
        args = ["-o", body_path, "-w", "%{http_code} %{redirect_url}",
                "-H", "@-", *(extra_args or []), url]
        out, _ = curl(args, stdin_text="\n".join(header_lines) + "\n")
        status_s, _, redirect = out.strip().partition(" ")
        status = int(status_s) if status_s.isdigit() else 0
        body = ""
        if want_body:
            try:
                body = Path(body_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                body = ""
        return status, redirect.strip(), body
    finally:
        try:
            os.unlink(body_path)
        except OSError:
            pass


def post_json(url, header_lines, payload):
    """POST 一个 JSON, 返回 (status, 解析后的 JSON 或 None, 原始文本)。"""
    body_text = json.dumps(payload)
    args = ["-w", "\n%{http_code}", "-X", "POST",
            "-H", "@-", "--data-binary", body_text, url]
    out, _ = curl(args, stdin_text="\n".join(header_lines) + "\n")
    text, sep, status_s = out.rpartition("\n")
    status = int(status_s) if status_s.isdigit() else 0
    if not sep:
        text, status = out, 0
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    return status, data, text


def generate_keypair():
    """生成 X25519 密钥对并做 RFC7748 钳位, 返回 (私钥 b64, 公钥 b64)。"""
    raw = bytearray(X25519PrivateKey.generate().private_bytes_raw())
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    private = bytes(raw)
    public = X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


# --------------------------------------------------------- 1. 换取 JWT ----

def token_from_url(url):
    match = TOKEN_IN_URL.search(url or "")
    return match.group(1) if match else None


def fetch_access_jwt(team, client_id, client_secret):
    """用 Service Token 换 60 秒有效的 Access JWT。

    成功: 302 -> com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=<JWT>
    失败: 403 + Access 错误页
    其它: 说明凭据没被当成 Service Token 处理(未挂到 device enrollment 策略)
    """
    url = ACCESS_AUTH_URL.format(team=team)
    headers = [
        f"CF-Access-Client-Id: {client_id}",
        f"CF-Access-Client-Secret: {client_secret}",
    ]

    notes = []
    for label, extra in JWT_ATTEMPTS:
        status, redirect, body = http_with_headers(url, headers, extra_args=extra)

        token = token_from_url(redirect) or token_from_url(body)
        if token:
            print(f"  {label}: 已取得 Access JWT")
            return token

        path = urllib.parse.urlparse(redirect).path or "(无跳转)"
        if status == 403:
            raise ZeroTrustError(
                "Cloudflare Access 拒绝了该 Service Token (HTTP 403)。\n"
                f"  跳转: {path}\n"
                "  Client ID 或 Client Secret 不正确, 或该 Token 已被删除/过期。"
            )
        notes.append(f"{label}: HTTP {status}, 跳转 {path}")

    raise ZeroTrustError(
        "未能取得 Access JWT, 说明 Access 没有把这个 Service Token 当作凭据处理。\n  "
        + "\n  ".join(notes)
        + "\n  请确认(缺一不可):\n"
        "  1) Zero Trust → Team & Resources → Devices → Management →\n"
        "     Device enrollment permissions → Manage → Policies\n"
        "     存在一条 Action = Service Auth 的策略\n"
        "  2) 该策略的 Include 选中了 Any Access Service Token 或这个具体 Token\n"
        "  3) 该策略已加入 Device enrollment permissions 列表并点了 Save\n"
        "  4) 这个 Service Token 属于团队 " + team + " 所在的 Zero Trust 组织"
    )


# ------------------------------------------------------------ 2. 注册 ----

def register_with_jwt(public_key, jwt):
    """带 JWT 注册无头客户端设备, 返回 result 字典。"""
    payload = {"type": "linux", "key": public_key, "name": "clash-warp"}
    headers = [
        f"Cf-Access-Jwt-Assertion: {jwt}",
        "Content-Type: application/json",
    ]
    status, data, raw = post_json(f"{ZT_API_BASE}/v0/reg", headers, payload)

    if status == 200 and isinstance(data, dict) and data.get("success"):
        return data.get("result") or data

    errors = []
    if isinstance(data, dict):
        for item in data.get("errors") or []:
            code = item.get("code")
            msg = item.get("message")
            errors.append(f"{code}: {msg}" if code is not None else str(msg))
    detail = "; ".join(errors) or (raw or "").strip()[:300]
    hint = ""
    if status == 401 or "unauthorized" in detail.lower():
        hint = "\n  JWT 可能已过期(有效期约 60 秒), 或该设备注册不被允许。"
    raise ZeroTrustError(f"注册失败 HTTP {status}: {detail}{hint}")


def register_device(team, client_id, client_secret):
    """完整注册流程: 换 JWT 后立即注册, 返回设备凭据字典。"""
    private_key, public_key = generate_keypair()

    print("  正在用 Service Token 换取 Access JWT ...")
    jwt = fetch_access_jwt(team, client_id, client_secret)

    # JWT 只有约 60 秒有效期, 立即注册
    print("  正在注册 Zero Trust 设备 ...")
    result = register_with_jwt(public_key, jwt)

    config = result.get("config") or {}
    interface = config.get("interface") or {}
    addresses = interface.get("addresses") or {}
    v4 = (addresses.get("v4") or "").strip()
    v6 = (addresses.get("v6") or "").strip()
    if not v4:
        raise ZeroTrustError(
            "注册响应没有接口 IPv4 地址, 无法生成节点。响应字段: "
            + ", ".join(sorted(result.keys()))[:300]
        )

    peers = config.get("peers") or []
    peer = peers[0] if peers else {}
    peer_key = peer.get("public_key") or CF_PEER_PUBLIC_KEY
    endpoint = peer.get("endpoint") or {}

    # 服务端回显的公钥应与本地一致, 否则说明密钥没被接受
    echoed = result.get("key")
    if echoed and echoed != public_key:
        raise ZeroTrustError("服务端未接受本地生成的公钥(回显不一致)")

    return {
        "team": team,
        "device_id": result.get("id") or "",
        "api_token": result.get("token") or "",
        "private_key": private_key,
        "public_key": public_key,
        "peer_public_key": peer_key,
        "ipv4": v4 if "/" in v4 else f"{v4}/32",
        "ipv6": (v6 if "/" in v6 else f"{v6}/128") if v6 else "",
        "endpoint": endpoint,
        "organization": ((result.get("account") or {}).get("organization") or "").strip(),
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


# ------------------------------------------------------------- 3. 缓存 ----

def load_cache():
    if not CACHE_FILE.exists():
        return []
    try:
        data = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        print("  缓存文件损坏, 重新注册")
        return []


def save_cache(entries):
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    CACHE_FILE.write_text(
        json.dumps(entries[-MAX_CACHE_ENTRIES:], indent=2, ensure_ascii=False),
        encoding="utf-8",
    )


def pick_device(force_new, team, client_id, client_secret):
    """复用缓存中同团队的设备, 否则注册新设备。"""
    if not force_new:
        for entry in reversed(load_cache()):
            if (entry.get("team") == team and entry.get("private_key")
                    and entry.get("ipv4") and entry.get("endpoint")):
                print(f"  复用缓存设备 {entry.get('device_id') or '(无 ID)'} "
                      f"(注册于 {entry.get('created_at')})")
                return entry

    entry = register_device(team, client_id, client_secret)
    print(f"  注册成功, 设备 ID: {entry['device_id']}")
    if entry.get("organization") and entry["organization"].lower() != team.lower():
        print(f"  注意: 设备实际加入的组织是 {entry['organization']}, 与 CF_ORGANIZATION "
              f"({team}) 不一致")
    entries = [e for e in load_cache() if e.get("team") != team]
    entries.append(entry)
    save_cache(entries)
    return entry


# --------------------------------------------------------- 4. 构建配置 ----

def strip_port(address):
    """去掉端点字符串里的端口, IPv6 去掉方括号。"""
    text = str(address or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 0 else text
    if text.count(":") == 1:
        return text.split(":", 1)[0]
    return text


def build_targets(endpoint):
    """把服务端返回的 endpoint 展开成 (server, port) 列表。

    endpoint 形如 {"host": "engage.cloudflareclient.com:2408",
                   "v4": "162.159.193.5:0", "v6": "[2606:4700:100::a29f:c105]:0",
                   "ports": [2408, 500, 1701, 4500]}
    """
    targets = []

    host = str(endpoint.get("host") or "").strip()
    if host:
        name, _, port_text = host.rpartition(":")
        if name and port_text.isdigit():
            targets.append((name, int(port_text)))

    ports = [p for p in (endpoint.get("ports") or []) if isinstance(p, int)]
    v4 = strip_port(endpoint.get("v4"))
    v6 = strip_port(endpoint.get("v6"))
    for port in ports:
        if v4:
            targets.append((v4, port))
        if v6:
            targets.append((v6, port))

    seen = set()
    unique = []
    for item in targets:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def build_proxies(entry, limit):
    """用设备凭据和真实边缘端点生成 WireGuard 节点。"""
    targets = build_targets(entry.get("endpoint") or {})
    if not targets:
        targets = [("engage.cloudflareclient.com", 2408)]
    if limit and limit < len(targets):
        targets = targets[:limit]

    has_v6 = bool(entry.get("ipv6"))
    proxies = []
    for index, (server, port) in enumerate(targets, start=1):
        if server == "engage.cloudflareclient.com":
            name = f"WARP-ZT-{index:02d}-官方域名-{port}"
        elif ":" in server:
            name = f"WARP-ZT-{index:02d}-IPv6-{port}"
        else:
            name = f"WARP-ZT-{index:02d}-{server}-{port}"
        node = {
            "name": name,
            "type": "wireguard",
            "server": server,
            "port": port,
            "ip": entry["ipv4"],
            "private-key": entry["private_key"],
            "public-key": entry["peer_public_key"],
            "allowed-ips": ["0.0.0.0/0", "::/0"],
            "mtu": 1420,
            "udp": True,
        }
        if has_v6:
            node["ipv6"] = entry["ipv6"]
        proxies.append(node)
    return proxies


def build_config(proxies):
    """生成完整 Clash 配置; config/template.yml 中的键会覆盖默认值。"""
    config = json.loads(json.dumps(DEFAULT_CONFIG))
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


# -------------------------------------------------------------- 主流程 ----

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    force_new = "--force-new-keys" in sys.argv[1:]
    raw_team = os.environ.get("CF_ORGANIZATION", "").strip()
    team = normalize_team(raw_team)
    client_id = normalize_client_id(os.environ.get("CF_CLIENT_ID", ""))
    client_secret = normalize_client_secret(os.environ.get("CF_API_KEY", ""))

    if not team:
        raise SystemExit(
            "本项目只支持 Cloudflare Zero Trust, 请设置 CF_ORGANIZATION "
            "(xxx.cloudflareaccess.com 中的 xxx)。"
        )
    if not client_id or not client_secret:
        raise SystemExit(
            "缺少 Zero Trust Service Token: 请同时设置 CF_CLIENT_ID 与 CF_API_KEY。"
        )
    if team != raw_team:
        print(f"  已从 CF_ORGANIZATION 中提取团队名: {team}")

    print(f"  Client ID: {client_id} (长度 {len(client_id)})")
    if len(client_id) == 39 and client_id.lower().endswith(".access"):
        print("  Client ID 形态正确 (32 位十六进制 + .access)")
    else:
        print("  注意: Client ID 常规形态是 32 位十六进制 + .access")

    try:
        num_proxies = int(os.environ.get("NUM_PROXIES", "16"))
    except ValueError:
        num_proxies = 16
    num_proxies = max(1, num_proxies)

    print(f"[1/3] 获取设备凭据 (Zero Trust 团队 {team}, force_new={force_new})")
    entry = pick_device(force_new, team, client_id, client_secret)

    print("[2/3] 生成 WireGuard 节点")
    proxies = build_proxies(entry, num_proxies)
    print(f"  共 {len(proxies)} 个节点 (由服务端返回的端点与端口组合生成)")

    print("[3/3] 写出 Clash 配置")
    config = build_config(proxies)
    header = (
        f"# Cloudflare Zero Trust -> Clash (mihomo) 订阅\n"
        f"# 更新时间: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"# 团队: {team}\n"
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
