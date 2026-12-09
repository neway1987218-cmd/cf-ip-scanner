#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
update_ranges.py — 从 Cloudflare 官方页面拉取最新 IP 网段并更新 cfscan.py 内置列表。

来源：
  IPv4: https://www.cloudflare.com/ips-v4
  IPv6: https://www.cloudflare.com/ips-v6

用法：
    python3 update_ranges.py

脚本只改写 cfscan.py 中 BEGIN/END CLOUDFLARE RANGES 标记之间的内容，
并更新其中的日期。需要能直接访问互联网。
"""

import re
import sys
import urllib.request
from datetime import date

CFSCAN = "cfscan.py"
URLS = {
    "CF_IPV4_RANGES": "https://www.cloudflare.com/ips-v4",
    "CF_IPV6_RANGES": "https://www.cloudflare.com/ips-v6",
}

START = "# BEGIN CLOUDFLARE RANGES"
END = "# END CLOUDFLARE RANGES"


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "cfscan/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        text = r.read().decode("utf-8")
    ranges = [line.strip() for line in text.splitlines() if line.strip()]
    return ranges


def main():
    lists = {}
    for name, url in URLS.items():
        lists[name] = fetch(url)
        print(f"{name}: {len(lists[name])} 个网段（{url}）")

    with open(CFSCAN, "r", encoding="utf-8") as f:
        src = f.read()

    today = date.today().isoformat()
    block_lines = [
        f"{START} (updated {today}, source "
        "https://www.cloudflare.com/ips-v4 and /ips-v6)",
    ]
    for name in ("CF_IPV4_RANGES", "CF_IPV6_RANGES"):
        block_lines.append(f"{name} = [")
        block_lines.extend(f'    "{c}",' for c in lists[name])
        block_lines.append("]")
        block_lines.append("")
    block_lines[-1] = END
    block = "\n".join(block_lines)

    new_src, n = re.subn(
        re.escape(START) + r".*?" + re.escape(END), block, src,
        count=1, flags=re.S)
    if n != 1:
        print("错误：cfscan.py 中找不到网段标记块。", file=sys.stderr)
        return 1
    with open(CFSCAN, "w", encoding="utf-8") as f:
        f.write(new_src)
    print(f"已更新 cfscan.py（{today}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
