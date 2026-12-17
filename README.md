# cfscan — Cloudflare 优选 IP 扫描器

从你所在的网络出发，找出访问最快的 Cloudflare 边缘 IP。纯 Python 标准库实现（Python 3.9+），零第三方依赖，任意机器下载即用。

[English README](README.en.md) · [Changelog](CHANGELOG.md)

## 它是干什么的

同一个 Cloudflare 域名在全球有几百个边缘节点，不同运营商、不同地区访问同一批 IP 的速度差别很大。本工具帮你：

1. **延迟初筛**：从 Cloudflare 官方公布的网段中采样地址，并发 TCP 建连测延迟；
2. **下载测速**：对延迟最低的候选 IP 做多线程下载测速，测的是你到该 IP 的真实速度；
3. **机房识别**：查询每个 IP 的 `cdn-cgi/trace`，告诉你它属于哪个机房（如 `SIN` 新加坡、`HKG` 香港）。

测出的最优 IP 可用于把域名解析到该 IP（或配合支持指定 IP 的客户端）获得更快的访问。测速结果只在你当前网络下有效，换网络、换时段请重新测。

## 快速开始

```bash
python3 cfscan.py                        # 默认扫描，显示前 10 名
python3 cfscan.py --count 5 --top 3      # 只对前 5 个测速，显示前 3 名
python3 cfscan.py --threads 200 --timeout 1.5
python3 cfscan.py --output result.csv --best best.txt --isp telecom
```

输出示例（数字为示意）：

```
  #  IP                                     延迟       速度  机房    丢包
--------------------------------------------------------------------------------
  1  104.16.132.229                        32.1m   128.45M  SIN      0%
  2  172.64.146.64                         35.6m   121.30M  SIN      0%
  3  198.41.222.3                          41.2m   115.02M  HKG      0%
--------------------------------------------------------------------------------
最优 IP：104.16.132.229（128.45 Mbps，32.1 ms，机房 SIN）
```

## 参数说明

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--sample` | 1500 | 从官方网段采样的地址总数 |
| `--count` | 10 | 进入第二阶段测速的候选 IP 数量 |
| `--top` | 10 | 控制台与 best 列表显示的最优 IP 数量 |
| `--threads` | 100 | 第一阶段并发线程数 |
| `--streams` | 4 | 每个 IP 测速的并行下载流数 |
| `--timeout` | 2.0 | TCP / TLS 建连超时（秒） |
| `--speed-timeout` | 8.0 | 每个 IP 的下载测速时长（秒） |
| `--attempts` | 2 | 每个 IP 的延迟探测次数，取最快值 |
| `--port` | 443 | 探测端口 |
| `--min-speed` | 0 | 只保留速度 ≥ 该值的 IP（Mbps） |
| `--ip-file` | — | 自定义 IP/网段文件（每行一个 IP 或 CIDR），优先于内置网段 |
| `--ipv6` | — | 扫描 IPv6 官方网段（默认只扫 IPv4） |
| `--output` | — | 结果文件路径，后缀 `.csv` 或 `.json` 决定格式 |
| `--best` | best-ips.txt | 最优 IP 纯文本列表路径（设为空字符串则不写） |
| `--isp` | — | 给结果打 ISP 标签（如 `telecom`），仅用于记录 |
| `--seed` | 0 | 采样随机种子（不同种子采到不同地址） |
| `--colo` | — | 只保留指定机房的结果，逗号分隔（如 `SIN,HKG`） |
| `--json` | — | 以 JSON 形式把排名摘要打印到 stdout |
| `--ip-file-sample` | 1024 | `--ip-file` 中每个 CIDR 最多采样的地址数 |
| `--insecure` | — | 跳过 TLS 证书校验（仅用于存在 TLS 拦截代理的网络） |

自定义 IP 文件示例（`my-ips.txt`）：

```
# 每行一个 IP 或 CIDR，# 开头为注释
104.16.0.0/20
172.64.146.64
198.41.222.3
```

## 测速原理

- **延迟**：TCP 连接到 `IP:443` 的耗时，取多次探测的最快值；建连失败计入丢包率。
- **速度**：与候选 IP 直连 443 端口，以 SNI `speed.cloudflare.com` 完成 TLS 握手（证书正常校验），再以 `Host: speed.cloudflare.com` 请求 `https://speed.cloudflare.com/__down` 大文件，多流并行下载固定时长，用总字节数算 Mbps。直连 IP + 正确 SNI 保证测的是该 IP 本身的线路，而不是 DNS 解析到的其他节点。
- **机房**：请求同 IP 的 `https://<ip>/cdn-cgi/trace`（Host 同样为 `speed.cloudflare.com`），解析其中的 `colo`（机房代码，如 SIN、HKG、NRT）与 `loc`（国家）。

## 更新官方网段

内置网段来自 Cloudflare 官方公布的列表（`https://www.cloudflare.com/ips-v4` 与 `/ips-v6`），更新方法：

```bash
python3 update_ranges.py
```

该脚本拉取官方最新列表并改写 `cfscan.py` 中的网段常量。Cloudflare 很少调整网段，一般几个月检查一次即可。

## 注意事项

- 结果只代表你当前网络、当前时段的实测情况；不同运营商（电信/联通/移动）、不同地区、不同时段的结果可能完全不同。
- 测速会产生真实流量：每个候选 IP 约下载 `测速时长 × 实际速度` 的数据，默认配置下全程约几十 MB，请在流量充足的网络下使用。
- 请勿用本工具对非 Cloudflare 的地址做高频扫描；`--ip-file` 请只放 Cloudflare 网段内的地址。
- 工具本身不收集、不上传任何数据；所有结果只写在你指定的本地文件里。

## English summary

**cfscan** finds the fastest Cloudflare edge IPs from your network. Two stages: (1) concurrent TCP-connect latency probing over sampled addresses from Cloudflare's official IP ranges; (2) multi-threaded download speed tests against `speed.cloudflare.com/__down` by connecting directly to each candidate IP with SNI `speed.cloudflare.com` (so TLS validates), plus a `cdn-cgi/trace` lookup to report each IP's colo and country. Standard library only, Python 3.9+. See the Chinese section above for full usage.

## License

MIT License — see [LICENSE](LICENSE). Copyright (c) 2026 newayfun.
