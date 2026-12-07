
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Oodi VPS Subscription & Cloudflare Scanner (scanner.py)
يعمل داخل GitHub Actions أو Pydroid 3 / Termux بدون أي مكتبات خارجية.
يقوم بفحص استقرار عناوين Cloudflare IP وتحديث ملفي sub.txt (Base64) و sub/plain.txt تلقائياً.
"""

import os
import ssl
import time
import socket
import random
import base64
import statistics
import urllib.parse
import concurrent.futures
from datetime import datetime, timezone

VPS_DOMAIN = os.getenv("VPS_DOMAIN", "vps.h2007-server.ccwu.cc")
UUID = os.getenv("VPS_UUID", "66d46755-983f-491b-87b4-124b88a199a6")
WS_PATH = os.getenv("WS_PATH", "/oodi?ed=2048")
DEFAULT_ADDRESS = os.getenv("DEFAULT_ADDRESS", "adjust-api.food.baly.iq")
GROUP_SIZE = int(os.getenv("GROUP_SIZE", "6"))

GOLDEN_IPS = [
    "104.26.1.111",
    "188.114.98.0",
    "188.114.98.234",
    "188.114.99.86",
    "104.21.91.49",
    "104.18.27.180",
    "172.67.68.216",
    "172.67.84.142",
    "104.17.222.25",
    "104.17.217.84",
    "172.66.159.17",
    "162.159.144.155",
]

CF_PREFIXES = [
    "104.26.0", "104.26.1", "104.21.91", "104.18.27",
    "172.67.68", "172.67.84", "188.114.98", "188.114.99",
    "162.159.135", "162.159.144",
]


def build_vless(address, port=443, use_tls=True, tag="Oodi-Node"):
    params = {
        "encryption": "none",
        "type": "ws",
        "host": VPS_DOMAIN,
        "path": WS_PATH,
    }
    if use_tls:
        params["security"] = "tls"
        params["sni"] = VPS_DOMAIN
        params["alpn"] = "http/1.1"
        params["fp"] = "chrome"
    else:
        params["security"] = "none"

    query = urllib.parse.urlencode(params)
    return f"vless://{UUID}@{address}:{port}?{query}#{urllib.parse.quote(tag)}"


def test_ip_tls(ip, samples=3, timeout=2.5):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    latencies = []
    for _ in range(samples):
        try:
            t0 = time.perf_counter()
            sock = socket.create_connection((ip, 443), timeout=timeout)
            sock.settimeout(timeout)
            ssock = ctx.wrap_socket(sock, server_hostname=VPS_DOMAIN)
            ms = (time.perf_counter() - t0) * 1000.0
            ssock.close()
            latencies.append(ms)
        except Exception:
            pass

    if not latencies:
        return None

    med = round(statistics.median(latencies), 1)
    jitter = round(max(latencies) - min(latencies), 1) if len(latencies) > 1 else 0.0
    score = round(med + jitter * 1.5, 1)
    return {"ip": ip, "ping": med, "jitter": jitter, "score": score}


def main():
    candidates = set(GOLDEN_IPS)
    while len(candidates) < 50:
        candidates.add(f"{random.choice(CF_PREFIXES)}.{random.randint(2, 253)}")

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        for res in ex.map(test_ip_tls, candidates):
            if res is not None:
                results.append(res)

    results.sort(key=lambda x: x["score"])
    selected = results[:GROUP_SIZE]

    if not selected:
        selected = [{"ip": ip, "ping": 0} for ip in GOLDEN_IPS[:GROUP_SIZE]]

    links = [build_vless(DEFAULT_ADDRESS, 443, True, "Oodi-Baly-TLS-443")]
    seen = {DEFAULT_ADDRESS}

    for idx, item in enumerate(selected, 1):
        ip = item["ip"]
        if ip in seen:
            continue
        seen.add(ip)
        png = int(round(item.get("ping", 0)))
        tag = f"Oodi-VIP-{idx}-{png}ms-{ip}" if png > 0 else f"Oodi-VIP-{idx}-{ip}"
        links.append(build_vless(ip, 443, True, tag))

    links.append(build_vless(DEFAULT_ADDRESS, 80, False, "Oodi-Backup-Port80"))

    plain_text = "\n".join(links) + "\n"
    b64_text = base64.b64encode(plain_text.encode("utf-8")).decode("ascii")

    base_dir = os.path.dirname(os.path.abspath(__file__))
    os.makedirs(os.path.join(base_dir, "sub"), exist_ok=True)

    with open(os.path.join(base_dir, "sub.txt"), "w", encoding="utf-8") as f:
        f.write(b64_text)

    with open(os.path.join(base_dir, "sub", "plain.txt"), "w", encoding="utf-8") as f:
        f.write(plain_text)

    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    print(f"[{now_utc}] Updated sub.txt and sub/plain.txt with {len(links)} nodes.")


if __name__ == "__main__":
    main()
