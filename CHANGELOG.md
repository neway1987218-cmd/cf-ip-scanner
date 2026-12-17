# Changelog

## 1.1.0 — 2026-12-13

- New `--colo SIN,HKG` filter: keep only results from the given Cloudflare
  data centers.
- New `--json` flag: print the ranking summary as JSON on stdout (progress
  stays on stderr, so it pipes cleanly).
- Custom IP files: CIDR entries are now sampled (default cap 1024 addresses
  per CIDR, tune with `--ip-file-sample`) instead of expanded in full, so a
  broad range cannot generate hundreds of thousands of probe targets.
  Invalid lines now report their line number.
- CLI arguments are validated (positive counts/timeouts, port range) with
  clear error messages instead of tracebacks.
- Full English README (`README.en.md`), including Windows notes.
- Offline unit tests (`test_cfscan.py`, run `python3 -m unittest -v`).

## 1.0.0 — 2026-12-09

- Initial release: two-stage latency screening + multi-stream download speed
  test against Cloudflare's official IP ranges, colo identification via
  `cdn-cgi/trace`, CSV/JSON output, IPv6 support, custom IP lists.
