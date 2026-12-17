# cfscan — Cloudflare Preferred-IP Scanner

Find the fastest Cloudflare edge IPs **from your own network**. Pure Python
standard library (Python 3.9+), zero third-party dependencies — download and run.

[中文说明](README.md)

## Why

The same Cloudflare hostname is served by hundreds of edge locations, and how
fast a given edge IP is varies a lot by ISP, region and time of day. DNS alone
does not always hand you the best one. cfscan measures reality from where you
sit:

1. **Latency screening** — sample addresses from Cloudflare's official IP
   ranges and probe TCP connect latency concurrently.
2. **Download speed test** — for the lowest-latency candidates, run a
   multi-stream download against `speed.cloudflare.com/__down`, connecting
   directly to each candidate IP with SNI `speed.cloudflare.com` so TLS
   validates against the real certificate. You measure that IP's route, not
   whatever DNS would have picked.
3. **Colo identification** — query each IP's `cdn-cgi/trace` and report which
   Cloudflare data center it belongs to (e.g. `SIN` Singapore, `HKG` Hong Kong).

The winning IPs can be used anywhere a client lets you pin a Cloudflare IP.
Results are only valid for your current network and time window — re-run when
either changes.

## Quick start

```bash
python3 cfscan.py                        # default scan, show top 10
python3 cfscan.py --count 5 --top 3      # speed-test 5 candidates, show 3
python3 cfscan.py --colo SIN,HKG         # keep only Singapore / Hong Kong
python3 cfscan.py --json                 # machine-readable summary on stdout
python3 cfscan.py --output result.csv --best best.txt --isp telecom
python3 cfscan.py --ipv6                 # scan the IPv6 ranges instead
```

Example output (numbers illustrative):

```
  #  IP                                     latency      speed  colo    loss
--------------------------------------------------------------------------------
  1  104.16.132.229                            32.1m    128.45M  SIN       0%
  2  172.64.146.64                             35.6m    121.30M  SIN       0%
  3  198.41.222.3                              41.2m    115.02M  HKG       0%
--------------------------------------------------------------------------------
```

Progress logs go to stderr, so `--json` output pipes cleanly into other tools.

## Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--sample` | 1500 | Addresses sampled from the official ranges |
| `--count` | 10 | Candidates that enter the speed-test stage |
| `--top` | 10 | Rows shown / written to the best list |
| `--threads` | 100 | Concurrent latency probes |
| `--streams` | 4 | Parallel download streams per IP |
| `--timeout` | 2.0 | TCP/TLS connect timeout (seconds) |
| `--speed-timeout` | 8.0 | Download test duration per IP (seconds) |
| `--attempts` | 2 | Latency probes per IP (fastest counts) |
| `--port` | 443 | Probe port |
| `--min-speed` | 0 | Keep only IPs at or above this speed (Mbps) |
| `--colo` | — | Keep only these colos, comma-separated (`SIN,HKG`) |
| `--json` | — | Print the ranking summary as JSON to stdout |
| `--ip-file` | — | Custom IP/CIDR list, one per line (`#` = comment) |
| `--ip-file-sample` | 1024 | Max addresses sampled per CIDR in `--ip-file` |
| `--ipv6` | — | Scan Cloudflare's IPv6 ranges |
| `--output` | — | Result file; `.csv` or `.json` suffix picks the format |
| `--best` | best-ips.txt | Plain-text best-IP list (empty string disables) |
| `--isp` | — | Free-text ISP label recorded with the results |
| `--seed` | 0 | Sampling seed (different seed, different addresses) |
| `--insecure` | — | Skip TLS verification (only for TLS-intercepting networks) |

Custom IP file example (`my-ips.txt`):

```
# one IP or CIDR per line; CIDRs are sampled, not fully expanded
104.16.0.0/20
172.64.146.64
198.41.222.3
```

## How it measures

- **Latency**: TCP connect time to `IP:443`, fastest of `--attempts` tries;
  failures count toward the loss rate.
- **Speed**: direct TLS connection to the candidate IP with SNI
  `speed.cloudflare.com`, then parallel downloads of
  `https://speed.cloudflare.com/__down` for a fixed duration; Mbps is computed
  from total bytes. Pinning the IP while keeping the correct SNI is what makes
  the measurement honest.
- **Colo**: `https://<ip>/cdn-cgi/trace` (same Host/SNI), parsing `colo` and
  `loc`.

## Updating the IP ranges

The built-in ranges come from Cloudflare's official lists
(<https://www.cloudflare.com/ips-v4> and `/ips-v6>). Refresh them with:

```bash
python3 update_ranges.py
```

Cloudflare changes these rarely; checking every few months is plenty.

## Notes

- Results reflect your network at measurement time. Different ISPs, regions
  and hours can produce completely different winners.
- Speed tests use real traffic: roughly `duration × achieved speed` per
  candidate, tens of MB for a default run. Use an unmetered connection.
- Please only scan Cloudflare ranges; keep `--ip-file` entries inside them.
- The tool collects and uploads nothing. Results stay in local files you name.
- **Windows**: works with the python.org installer (`py cfscan.py`). If your
  console garbles the Chinese progress logs, run `chcp 65001` first or use
  `--json` and redirect to a file.

## Tests

```bash
python3 -m unittest -v   # offline, no network needed
```

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 newayfun.
