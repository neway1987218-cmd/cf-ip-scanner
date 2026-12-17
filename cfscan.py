#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cfscan — Cloudflare 优选 IP 扫描器 (Cloudflare Preferred-IP Scanner)

从你所在的网络出发，找出访问最快的 Cloudflare 边缘 IP：
  1) 第一阶段：对 Cloudflare 官方网段采样，并发 TCP 建连测延迟，取最快的 N 个；
  2) 第二阶段：对候选 IP 做多线程下载测速（speed.cloudflare.com/__down，
     直连该 IP 并以 SNI speed.cloudflare.com 做 TLS 校验），并查询
     cdn-cgi/trace 得到该 IP 所在的 Cloudflare 机房（colo）与国家。

仅使用 Python 标准库（Python 3.9+），无需安装任何依赖。

用法示例：
    python3 cfscan.py                        # 默认扫描，输出前 10 名
    python3 cfscan.py --count 5 --top 3     # 只测速前 5 个，显示前 3 名
    python3 cfscan.py --threads 200 --timeout 1.5
    python3 cfscan.py --ip-file my-ips.txt   # 使用自定义 IP/网段列表
    python3 cfscan.py --output result.csv --best best.txt --isp telecom
    python3 cfscan.py --ipv6                 # 扫描 IPv6 网段

测速原理与注意事项见 README.md。
"""

import argparse
import concurrent.futures
import csv
import ipaddress
import json
import random
import socket
import ssl
import sys
import time
from datetime import datetime, timezone

__version__ = "1.1.0"

SPEED_HOST = "speed.cloudflare.com"
SPEED_PATH = "/__down"
TRACE_PATH = "/cdn-cgi/trace"
DEFAULT_PORT = 443

# ---------------------------------------------------------------------------
# Cloudflare 官方网段（来源：https://www.cloudflare.com/ips-v4
# 与 https://www.cloudflare.com/ips-v6）。
# 更新方法：python3 update_ranges.py（见同目录脚本），或手动替换下表。
# BEGIN CLOUDFLARE RANGES (updated 2026-12-09, source https://www.cloudflare.com/ips-v4 and /ips-v6)
CF_IPV4_RANGES = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
]

CF_IPV6_RANGES = [
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
]
# END CLOUDFLARE RANGES
# ---------------------------------------------------------------------------


def log(msg):
    """进度信息输出到 stderr，保持 stdout 干净（便于管道处理）。"""
    print(msg, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# 地址采样
# ---------------------------------------------------------------------------

def sample_from_cidr(cidr, count, rng):
    """从一个 CIDR 网段中随机采样 count 个地址（不重复）。"""
    net = ipaddress.ip_network(cidr, strict=False)
    total = net.num_addresses
    if total <= count:
        return [str(ip) for ip in net]
    if net.version == 4:
        base = int(net.network_address)
        picks = rng.sample(range(total), count)
        return [str(ipaddress.IPv4Address(base + p)) for p in picks]
    # IPv6 网段极大，直接在前缀空间内随机取点
    base = int(net.network_address)
    picks = {rng.getrandbits(128) & ((1 << (128 - net.prefixlen)) - 1)
             for _ in range(count * 2)}
    return [str(ipaddress.IPv6Address(base + p)) for p in list(picks)[:count]]


def load_ip_file(path, per_cidr=1024, seed=0):
    """Read a custom IP file: one IP or CIDR per line, ``#`` starts a comment.

    CIDR entries are sampled (at most ``per_cidr`` addresses each) instead of
    expanded in full, so a broad range such as ``104.16.0.0/13`` cannot
    accidentally generate hundreds of thousands of probe targets.
    Invalid lines raise ``ValueError`` with the offending line number.
    """
    if per_cidr < 1:
        raise ValueError("per_cidr must be >= 1")
    rng = random.Random(seed)
    ips = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                if "/" in line:
                    ips.extend(sample_from_cidr(line, per_cidr, rng))
                else:
                    ips.append(str(ipaddress.ip_address(line)))
            except ValueError as exc:
                raise ValueError(f"{path}:{lineno}: invalid IP/CIDR {line!r}") from exc
    return list(dict.fromkeys(ips))


def build_candidate_list(args):
    """按参数拼出待测地址列表（去重并打乱顺序）。"""
    if args.ip_file:
        ips = load_ip_file(args.ip_file, per_cidr=args.ip_file_sample, seed=args.seed)
        log(f"[+] 自定义列表 {args.ip_file}：{len(ips)} 个地址")
        return ips
    ranges = CF_IPV6_RANGES if args.ipv6 else CF_IPV4_RANGES
    rng = random.Random(args.seed)
    per_range = max(1, args.sample // len(ranges))
    ips = []
    for cidr in ranges:
        ips.extend(sample_from_cidr(cidr, per_range, rng))
    ips = list(dict.fromkeys(ips))
    rng.shuffle(ips)
    log(f"[+] 从 {len(ranges)} 个官方网段采样 {len(ips)} 个地址")
    return ips


# ---------------------------------------------------------------------------
# 第一阶段：TCP 建连延迟
# ---------------------------------------------------------------------------

def tcp_latency(ip, port, timeout, attempts):
    """对 ip:port 做 attempts 次 TCP 建连，返回 (最快延迟 ms, 失败次数)。"""
    best = None
    fails = 0
    for _ in range(attempts):
        start = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                pass
            ms = (time.monotonic() - start) * 1000.0
            if best is None or ms < best:
                best = ms
        except (OSError, socket.timeout):
            fails += 1
    return best, fails


def stage1_latency(ips, args):
    """并发测延迟，返回按延迟升序的 [(ip, latency_ms, loss)]。"""
    results = []

    def probe(ip):
        best, fails = tcp_latency(ip, args.port, args.timeout, args.attempts)
        return ip, best, fails

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = {pool.submit(probe, ip): ip for ip in ips}
        done = 0
        for fut in concurrent.futures.as_completed(futures):
            done += 1
            if done % 500 == 0:
                log(f"    延迟探测 {done}/{len(ips)} ...")
            ip, best, fails = fut.result()
            if best is not None:
                results.append((ip, best, fails))
    results.sort(key=lambda r: r[1])
    log(f"[+] 延迟探测完成：{len(results)}/{len(ips)} 个地址可建连")
    return results


# ---------------------------------------------------------------------------
# 第二阶段：TLS 直连下载测速 + 机房查询
# ---------------------------------------------------------------------------

def tls_connect(ip, port, timeout, insecure=False):
    """直连 ip:port 并以 SNI=SPEED_HOST 做 TLS 握手，返回已握手的 socket。"""
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((ip, port), timeout=timeout)
    try:
        return ctx.wrap_socket(raw, server_hostname=SPEED_HOST)
    except Exception:
        raw.close()
        raise


def http_get(sock, path, timeout):
    """在已建立的 TLS 连接上发一次 HTTP/1.1 GET，返回响应体字节数与原始头。

    调用方负责按需读取；本函数读取响应头后返回 socket 与剩余缓冲，
    由调用方继续读 body。
    """
    req = (f"GET {path} HTTP/1.1\r\n"
           f"Host: {SPEED_HOST}\r\n"
           "User-Agent: cfscan/" + __version__ + "\r\n"
           "Accept: */*\r\n"
           "Connection: close\r\n\r\n")
    sock.settimeout(timeout)
    sock.sendall(req.encode("ascii"))
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            break
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    return head.decode("iso-8859-1", "replace"), rest, sock


def fetch_trace(ip, args):
    """查询 https://<ip>/cdn-cgi/trace，返回 (colo, country)，失败返回 ('-', '-')。"""
    try:
        sock = tls_connect(ip, args.port, args.timeout, args.insecure)
        try:
            _, rest, sock = http_get(sock, TRACE_PATH, args.timeout)
            body = rest
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                body += chunk
        finally:
            sock.close()
        fields = {}
        for line in body.decode("utf-8", "replace").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                fields[k.strip()] = v.strip()
        return fields.get("colo", "-"), fields.get("loc", "-")
    except Exception:
        return "-", "-"


def download_stream(ip, args, deadline):
    """一个下载流：持续拉取 /__down 大文件直到 deadline，返回字节数。"""
    total = 0
    try:
        sock = tls_connect(ip, args.port, args.timeout, args.insecure)
        try:
            _, rest, sock = http_get(
                sock, f"{SPEED_PATH}?bytes=25000000", args.timeout)
            total += len(rest)
            sock.settimeout(max(0.1, deadline - time.monotonic()))
            while time.monotonic() < deadline:
                try:
                    chunk = sock.recv(1 << 16)
                except socket.timeout:
                    break
                if not chunk:
                    break
                total += len(chunk)
        finally:
            sock.close()
    except Exception:
        pass
    return total


def speed_test(ip, args):
    """对单个 IP 做多线程下载测速，返回 Mbps（失败返回 0.0）。"""
    deadline = time.monotonic() + args.speed_timeout
    with concurrent.futures.ThreadPoolExecutor(
            max_workers=args.streams) as pool:
        futures = [pool.submit(download_stream, ip, args, deadline)
                   for _ in range(args.streams)]
        total = sum(f.result() for f in futures)
    elapsed = time.monotonic() - (deadline - args.speed_timeout)
    if elapsed <= 0 or total == 0:
        return 0.0
    return total * 8 / elapsed / 1_000_000


def stage2_speed(candidates, args):
    """对候选 IP 逐个测速并查机房，返回完整记录列表。"""
    records = []
    for idx, (ip, latency, fails) in enumerate(candidates, 1):
        log(f"    [{idx}/{len(candidates)}] {ip} 延迟 {latency:.1f} ms，测速中 ...")
        colo, country = fetch_trace(ip, args)
        mbps = speed_test(ip, args)
        loss = fails / args.attempts
        records.append({
            "ip": ip,
            "latency_ms": round(latency, 1),
            "loss": round(loss, 2),
            "speed_mbps": round(mbps, 2),
            "colo": colo,
            "country": country,
        })
    records.sort(key=lambda r: (-r["speed_mbps"], r["latency_ms"]))
    return records


# ---------------------------------------------------------------------------
# 输出
# ---------------------------------------------------------------------------

def print_table(records, top, isp):
    """打印排名表。"""
    shown = records[:top]
    print(f"\n{'#':>3}  {'IP':<39}  {'延迟':>8}  {'速度':>9}  {'机房':<6}  {'丢包':>5}")
    print("-" * 82)
    for i, r in enumerate(shown, 1):
        print(f"{i:>3}  {r['ip']:<39}  {r['latency_ms']:>7.1f}m  "
              f"{r['speed_mbps']:>8.2f}M  {r['colo']:<6}  {r['loss']:>4.0%}")
    print("-" * 82)
    if isp:
        print(f"ISP 标签：{isp}")
    if shown:
        print(f"最优 IP：{shown[0]['ip']}（{shown[0]['speed_mbps']:.2f} Mbps，"
              f"{shown[0]['latency_ms']:.1f} ms，机房 {shown[0]['colo']}）")


def write_outputs(records, args):
    """按 --output 后缀写 CSV/JSON；--best 写纯文本最优 IP 列表。"""
    kept = [r for r in records if r["speed_mbps"] >= args.min_speed]
    if args.output:
        path = args.output
        rows = []
        for rank, r in enumerate(kept, 1):
            row = dict(r)
            row["rank"] = rank
            if args.isp:
                row["isp"] = args.isp
            rows.append(row)
        if path.endswith(".json"):
            payload = {
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "tool": f"cfscan {__version__}",
                "isp": args.isp or "",
                "results": rows,
            }
            with open(path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
        else:
            fields = ["rank", "ip", "latency_ms", "loss", "speed_mbps",
                      "colo", "country"] + (["isp"] if args.isp else [])
            with open(path, "w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=fields)
                w.writeheader()
                for row in rows:
                    w.writerow({k: row.get(k, "") for k in fields})
        log(f"[+] 结果已写入 {path}（{len(rows)} 条，速度 ≥ {args.min_speed} Mbps）")
    if args.best:
        with open(args.best, "w", encoding="utf-8") as f:
            for r in kept[: args.top]:
                f.write(r["ip"] + "\n")
        log(f"[+] 最优 IP 列表已写入 {args.best}（{min(len(kept), args.top)} 个）")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    p = argparse.ArgumentParser(
        prog="cfscan",
        description="Cloudflare 优选 IP 扫描器：先测延迟、再对最快的 IP 测速并查询机房。",
    )
    p.add_argument("--sample", type=int, default=1500,
                   help="从官方网段采样的地址总数（默认 1500）")
    p.add_argument("--count", type=int, default=10,
                   help="进入第二阶段测速的候选 IP 数量（默认 10）")
    p.add_argument("--top", type=int, default=10,
                   help="控制台与 best 列表显示的最优 IP 数量（默认 10）")
    p.add_argument("--threads", type=int, default=100,
                   help="第一阶段并发线程数（默认 100）")
    p.add_argument("--streams", type=int, default=4,
                   help="每个 IP 测速的并行下载流数（默认 4）")
    p.add_argument("--timeout", type=float, default=2.0,
                   help="TCP/TLS 建连超时秒数（默认 2.0）")
    p.add_argument("--speed-timeout", type=float, default=8.0,
                   help="每个 IP 的下载测速时长秒数（默认 8.0）")
    p.add_argument("--attempts", type=int, default=2,
                   help="每个 IP 的延迟探测次数，取最快值（默认 2）")
    p.add_argument("--port", type=int, default=443,
                   help="探测端口（默认 443）")
    p.add_argument("--min-speed", type=float, default=0.0,
                   help="只保留速度 ≥ 该值的 IP（Mbps，默认 0）")
    p.add_argument("--ip-file", default=None,
                   help="自定义 IP/网段文件（每行一个 IP 或 CIDR），优先于内置网段")
    p.add_argument("--ipv6", action="store_true",
                   help="扫描 IPv6 官方网段（默认只扫 IPv4）")
    p.add_argument("--output", default=None,
                   help="结果文件路径，后缀 .csv 或 .json 决定格式")
    p.add_argument("--best", default="best-ips.txt",
                   help="最优 IP 纯文本列表路径（默认 best-ips.txt，设为空字符串则不写）")
    p.add_argument("--isp", default="",
                   help="给结果打 ISP 标签（如 telecom），仅用于记录")
    p.add_argument("--seed", type=int, default=0,
                   help="采样随机种子（默认 0；不同种子采到不同地址）")
    p.add_argument("--ip-file-sample", type=int, default=1024,
                   help="--ip-file 中每个 CIDR 最多采样的地址数（默认 1024）")
    p.add_argument("--colo", default="",
                   help="只保留指定机房的结果，逗号分隔，如 SIN,HKG（默认不过滤）")
    p.add_argument("--json", action="store_true",
                   help="以 JSON 形式把排名摘要打印到 stdout（进度仍走 stderr）")
    p.add_argument("--insecure", action="store_true",
                   help="跳过 TLS 证书校验（仅用于存在 TLS 拦截代理的网络，不建议日常使用）")
    p.add_argument("--version", action="version", version=f"cfscan {__version__}")
    args = p.parse_args(argv)
    for name in ("sample", "count", "top", "threads", "streams", "attempts",
                 "ip_file_sample"):
        if getattr(args, name) < 1:
            p.error(f"--{name.replace('_', '-')} must be >= 1")
    for name in ("timeout", "speed_timeout"):
        if getattr(args, name) <= 0:
            p.error(f"--{name.replace('_', '-')} must be > 0")
    if not 1 <= args.port <= 65535:
        p.error("--port must be between 1 and 65535")
    if args.min_speed < 0:
        p.error("--min-speed must be >= 0")
    return args


def main(argv=None):
    args = parse_args(argv)
    t0 = time.monotonic()

    try:
        ips = build_candidate_list(args)
    except (OSError, ValueError) as exc:
        print(f"读取地址列表失败：{exc}", file=sys.stderr)
        return 2
    if not ips:
        print("没有可测地址。", file=sys.stderr)
        return 1
    stage1 = stage1_latency(ips, args)
    if not stage1:
        print("没有地址能建连，请检查网络。", file=sys.stderr)
        return 1

    candidates = stage1[: args.count]
    log(f"[+] 取延迟最低的 {len(candidates)} 个进入测速")
    records = stage2_speed(candidates, args)
    if args.colo:
        wanted = {c.strip().upper() for c in args.colo.split(",") if c.strip()}
        records = [r for r in records if r["colo"].upper() in wanted]
        log(f"[+] 机房过滤 {sorted(wanted)}：保留 {len(records)} 条")
        if not records:
            print("没有符合机房过滤条件的结果。", file=sys.stderr)
            return 1

    if args.json:
        kept = [r for r in records if r["speed_mbps"] >= args.min_speed]
        print(json.dumps({
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "tool": f"cfscan {__version__}",
            "isp": args.isp or "",
            "results": [dict(r, rank=i) for i, r in enumerate(kept[:args.top], 1)],
        }, indent=2, ensure_ascii=False))
    else:
        print_table(records, args.top, args.isp)
    if args.best == "":
        args.best = None
    write_outputs(records, args)
    log(f"[+] 全程用时 {time.monotonic() - t0:.1f} 秒")
    return 0


if __name__ == "__main__":
    sys.exit(main())
