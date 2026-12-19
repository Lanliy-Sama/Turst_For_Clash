#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Cloudflare WARP MASQUE -> Clash (mihomo) 订阅生成器。

只注册 MASQUE 设备(两步注册: 先用一次性 X25519 密钥注册 WireGuard 设备,
再 PATCH 成 secp256r1/masque), 生成 type: masque 节点(QUIC/HTTP3)。
不生成 WireGuard 节点, 不支持 Zero Trust 团队接入。

流程:
  1. 读取缓存 (cache/keys.json) 复用已注册的 MASQUE 设备; 未命中或指定
     --force-new-keys 时调用 Cloudflare 注册 API 注册新设备。
  2. 用设备凭据生成 MASQUE 节点: MASQUE 边缘服务器 x 注册返回的端口
     全部组合 (默认取满; NUM_MASQUE 可减少)。
  3. 生成完整配置写入 output/clash.yaml, 由 Action 提交回仓库,
     形成固定订阅地址。

环境变量:
  NUM_MASQUE   生成的 MASQUE 节点数量上限; 不设置时取全部服务器 x 端口
               组合(当前 14 个, 即最大值)。MASQUE 服务器固定, 节点上限
               由注册返回的端口列表决定, 无法更多。
"""

import base64
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import yaml
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import ec as _ec

ROOT = Path(__file__).resolve().parents[1]
CACHE_FILE = ROOT / "cache" / "keys.json"
OUTPUT_FILE = ROOT / "output" / "clash.yaml"
TEMPLATE_FILE = ROOT / "config" / "template.yml"

# MASQUE 两步注册端点链: path 与 CF-Client-Version 必须严格对应
MASQUE_ENDPOINTS = [
    ("/v0a4471", "a-6.35-4471", "WARP for Android"),
    ("/v0a2158", "a-6.11-2223", "okhttp/3.12.1"),
    ("/v0a1922", "a-6.10-1922", "okhttp/3.12.1"),
    ("/v0i1909051800", "a-6.5-1909", "okhttp/3.12.1"),
]
# 边缘 pinning 公钥兜底值(PATCH 响应缺 public_key 时使用)
MASQUE_PEER_FALLBACK = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG7SxI"
    "8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w=="
)
MASQUE_SNI = "consumer-masque.cloudflareclient.com"
MASQUE_SERVER = "162.159.198.2"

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


class MasqueError(Exception):
    """MASQUE 注册单次调用失败(端点级, 可换端点重试)。"""


# ----------------------------------------------------------- 1. 注册 ----

def generate_keypair():
    """生成一次性 X25519 密钥对并做 RFC7748 钳位, 返回 (私钥 b64, 公钥 b64)。

    只用于 MASQUE 两步注册的第一步 (先用 curve25519 注册 WireGuard 设备),
    最终节点使用的是第二步的 P-256 密钥。
    """
    raw = bytearray(X25519PrivateKey.generate().private_bytes_raw())
    raw[0] &= 248
    raw[31] &= 127
    raw[31] |= 64
    private = bytes(raw)
    public = X25519PrivateKey.from_private_bytes(private).public_key().public_bytes_raw()
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


def _pem_to_b64_der(value):
    """把 PEM 公钥转成裸 base64(DER), 已经是裸 base64 时原样返回。"""
    text = (value or "").strip()
    if "-----BEGIN" in text:
        lines = [ln for ln in text.splitlines() if "-----" not in ln]
        return "".join(lines).strip()
    return text.replace("-", "+").replace("_", "/").strip()


def _masque_call(base, method, body, token, ver, ua):
    headers = {
        "Content-Type": "application/json",
        "User-Agent": ua,
        "CF-Client-Version": ver,
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode()
    req = urllib.request.Request(base, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            result = json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")[:200]
        if exc.code == 429 or exc.code >= 500:
            raise MasqueError(f"HTTP {exc.code}: {detail}")
        raise SystemExit(f"MASQUE 注册失败 HTTP {exc.code}: {detail}") from None
    except urllib.error.URLError as exc:
        raise MasqueError(f"网络错误: {exc}") from None
    # 旧版端点把设备包在 {result: {...}} 里, 统一拆平
    if isinstance(result, dict) and isinstance(result.get("result"), dict):
        result = result["result"]
    return result


def register_masque_device():
    """两步注册 MASQUE 设备, 返回设备凭据字典。

    1. POST /reg  用一次性 X25519 密钥注册 WireGuard 设备;
    2. PATCH /reg/{id} 换成 secp256r1 / masque, 附上 P-256 SPKI 公钥。
    warp_enabled 必须写在 POST 里, 否则隧道没有出口流量。
    """
    from cryptography.hazmat.primitives import serialization

    _, wg_public = generate_keypair()
    p256 = _ec.generate_private_key(_ec.SECP256R1())
    sec1_b64 = base64.b64encode(p256.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )).decode()
    spki_b64 = base64.b64encode(p256.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )).decode()

    step1_body = {
        "key": wg_public,
        "install_id": "",
        "fcm_token": "",
        "tos": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
        "model": "PC",
        "serial_number": os.urandom(8).hex(),
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
        "warp_enabled": True,
    }
    patch_body = {"key": spki_b64, "key_type": "secp256r1",
                  "tunnel_type": "masque"}

    last_error = None
    for path, ver, ua in MASQUE_ENDPOINTS:
        base = f"https://api.cloudflareclient.com{path}/reg"
        try:
            step1 = _masque_call(base, "POST", step1_body, None, ver, ua)
            dev_id = (step1.get("id") or "").strip()
            token = (step1.get("token") or "").strip()
            if not (dev_id and token):
                raise MasqueError("注册响应缺少 id/token")
            step2 = _masque_call(f"{base}/{dev_id}", "PATCH", patch_body,
                                 token, ver, ua)
        except MasqueError as exc:
            print(f"  {path} 不可用: {exc}")
            last_error = str(exc)
            continue

        config = step2.get("config") or {}
        peers = config.get("peers") or []
        peer = peers[0] if peers else {}
        interface = config.get("interface") or {}
        addresses = interface.get("addresses") or {}
        endpoint = peer.get("endpoint") or {}
        v4 = (addresses.get("v4") or "172.16.0.2").strip()
        v6 = (addresses.get("v6") or "").strip()

        return {
            "mode": "masque",
            "device_id": step2.get("id") or dev_id,
            "private_key": sec1_b64,
            "peer_public_key": _pem_to_b64_der(peer.get("public_key"))
                               or MASQUE_PEER_FALLBACK,
            "ipv4": v4 if "/" in v4 else f"{v4}/32",
            "ipv6": (v6 if "/" in v6 else f"{v6}/128") if v6 else "",
            "endpoint": endpoint,
            "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }

    raise SystemExit(
        f"MASQUE 注册失败(所有端点均不可用), 最后一次错误: {last_error}"
    )


# ----------------------------------------------------------- 2. 缓存 ----

def entry_usable(entry):
    """缓存条目是否是可用的 MASQUE 设备 (旧 WireGuard 条目一律弃用)。"""
    if (entry.get("mode") or "") != "masque":
        return False
    return bool(entry.get("private_key") and entry.get("ipv4")
                and entry.get("peer_public_key"))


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
        json.dumps(entries, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def pick_device(force_new):
    """复用缓存中的 MASQUE 设备, 否则注册新设备。"""
    if not force_new:
        for entry in reversed(load_cache()):
            if entry_usable(entry):
                print(f"  复用缓存设备 {entry.get('device_id') or '(无 ID)'} "
                      f"(注册于 {entry.get('created_at')})")
                return entry

    print("  正在注册新 MASQUE 设备 ...")
    entry = register_masque_device()
    print(f"  注册成功, 设备 ID: {entry['device_id']}")
    save_cache([entry])
    return entry


# ------------------------------------------------------ 3. 构建配置 ----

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


def build_masque_proxies(entry, count=None):
    """用 MASQUE 设备凭据生成 type: masque (QUIC/HTTP3) 节点。

    服务端返回的 endpoint v4/v6 是 MASQUE 边缘地址(端口为占位 0),
    端口从 endpoint.ports 里选, 缺省 443。
    count 为 None 时生成全部服务器 x 端口组合(默认, 当前 14 个)。
    """
    endpoint = entry.get("endpoint") or {}
    ports = [p for p in (endpoint.get("ports") or [])
             if isinstance(p, int) and 0 < p < 65536]
    if not ports:
        ports = [443]

    v4 = strip_port(endpoint.get("v4")) or MASQUE_SERVER
    v6 = strip_port(endpoint.get("v6"))

    targets = []
    seen = set()
    for server in [s for s in (v4, v6) if s]:
        for port in ports:
            if (server, port) not in seen:
                seen.add((server, port))
                targets.append((server, port))
    if count is not None:
        targets = targets[:count]

    proxies = []
    for index, (server, port) in enumerate(targets, start=1):
        name = (f"WARP-MASQUE-{index:02d}-{port}" if server == v4
                else f"WARP-MASQUE-IPv6-{index:02d}-{port}")
        node = {
            "name": name,
            "type": "masque",
            "server": server,
            "port": port,
            "private-key": entry["private_key"],
            "public-key": entry["peer_public_key"],
            "ip": entry["ipv4"],
            "sni": MASQUE_SNI,
            "congestion-controller": "bbr",
            "handshake-timeout": 5,
            "mtu": 1280,
            "udp": True,
        }
        if entry.get("ipv6"):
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


# ---------------------------------------------------------- 主流程 ----

def main():
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, OSError):
        pass

    force_new = "--force-new-keys" in sys.argv[1:]

    print(f"[1/3] 获取 MASQUE 设备凭据 (force_new={force_new})")
    entry = pick_device(force_new)

    try:
        num_raw = os.environ.get("NUM_MASQUE", "").strip()
        num_masque = int(num_raw) if num_raw else None
    except ValueError:
        num_masque = None
    if num_masque is not None and num_masque <= 0:
        num_masque = None  # 0 / 负数同样取全部

    print("[2/3] 生成 MASQUE 节点")
    proxies = build_masque_proxies(entry, num_masque)
    print(f"  共 {len(proxies)} 个 MASQUE 节点 (设备 ID {entry['device_id']})")

    print("[3/3] 写出 Clash 配置")
    config = build_config(proxies)
    header = (
        "# Cloudflare WARP MASQUE -> Clash (mihomo) 订阅\n"
        f"# 更新时间: {datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}\n"
        f"# MASQUE 设备 ID: {entry['device_id']}\n"
        "\n"
    )
    body = yaml.safe_dump(config, allow_unicode=True, sort_keys=False,
                          default_flow_style=False, width=4096)
    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT_FILE.write_text(header + body, encoding="utf-8")

    print(f"完成: {OUTPUT_FILE} ({len(proxies)} 个节点, "
          f"设备 ID {entry['device_id']})")


if __name__ == "__main__":
    main()
