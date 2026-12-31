# xProxyChecker
Fast, multi-threaded HTTP/HTTPS/SOCKS proxy checker with mixed-format parsing (URI, host:port, proxychains, IPv6, auth), DNS-leak-safe socks5h/socks4a resolution, strict request deadlines, latency-sorted exports (proxychains, URI, plain, JSON), password masking, and a live 2-line CLI status bar.
# xProxy-Checker

[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/downloads/) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE) [![Minimal Dependencies](https://img.shields.io/badge/dependencies-requests%20only-brightgreen.svg)](requirements.txt)

**xProxy-Checker** is a fast, reliable, multi-threaded CLI proxy checker for **HTTP, HTTPS, SOCKS4, and SOCKS5** proxies. Built for real-world proxy lists, it handles messy mixed formats, eliminates socket leaks and hanging threads, and exports latency-sorted results ready for immediate use.

---

## Why xProxy-Checker? (Key USPs)

Most open-source proxy checkers are fragile scripts that leak sockets, hang on stalled connections, or break on mixed input formats. **xProxy-Checker** is engineered to be dependable at scale:

* **Hard Request Deadlines & Stream Verification:** Standard `requests` timeouts only apply per socket operation. xProxy-Checker enforces a strict overall deadline per proxy (`--max-request`) and reads the first response body chunk to catch dead proxies that stall right after sending HTTP headers—with zero socket leaks.
* **DNS-Leak-Safe SOCKS Resolution:** Automatically upgrades `socks5://` to `socks5h://` and `socks4://` to `socks4a://` so DNS lookups are resolved remotely through the proxy rather than leaking through your local ISP.
* **Universal Mixed-Format Parser:** Feed it URIs (`proto://user:pass@host:port`), bare `host:port`, Proxychains syntax (`socks5 1.2.3.4 1080 user pass`), or IPv6 addresses—all in the same file. Inline `#` comments, invalid lines, and duplicates are cleaned automatically.
* **Consistent Browser Fingerprinting:** Assigns a deterministic, realistic browser header profile (Chrome, Firefox, Edge, Safari) per proxy instead of sending default `python-requests` User-Agents that trigger instant blocks.
* **Flicker-Free 2-Line Live Status Bar:** Custom ANSI terminal engine showing progress, average latency, last error, and live status symbols (`…`, `✓`, `✗`) for the last 5 tested IPs—with zero `tqdm` dependency. Automatically degrades to clean plain text when piped (`> run.log`) or with `--no-color`, and supports Windows consoles natively.
* **Credential-Safe Terminal Logging:** Passwords in authenticated proxies are automatically masked (`user:***@host:port`) in all terminal output to prevent accidental leaks in screenshots or logs, while keeping working credentials intact in exported files.
* **Crash-Safe & Latency-Sorted Exports:** Working proxies are flushed to disk immediately as they are found (so `Ctrl+C` never loses progress) and cleanly re-sorted from fastest to slowest on exit in `proxychains`, `uri`, `plain`, or `JSON` format.
* **Ultra-Light Footprint:** Requires only `requests` (plus `PySocks` if testing SOCKS4/SOCKS5 proxies).

---

## Installation

```bash
git clone https://github.com/YOUR_USERNAME/xProxy-Checker.git
cd xProxy-Checker
pip install -r requirements.txt
```

> **Note:** `requirements.txt` installs `requests[socks]` so HTTP, HTTPS, SOCKS4, and SOCKS5 work out of the box.

---

## Quick Start

```bash
# Basic check (reads proxies.txt -> writes latency-sorted clean_proxies.txt)
python xproxy_checker.py -i proxies.txt

# Test against a specific target URL with 80 workers and URI output format
python xproxy_checker.py -i proxies.txt -u https://example.com -w 80 -f uri -o working_uris.txt

# Check a bare IP:Port list as SOCKS5 with 1 retry and JSON report
python xproxy_checker.py -i socks5.txt --default-proto socks5 -r 1 --json report.json

# Plain host:port export with clean, non-ANSI output for log files
python xproxy_checker.py -i proxies.txt -f plain --no-color > check.log
```

---

## Supported Input Formats

You can mix any of the following formats in your input file (see `proxies.example.txt`):

```text
# Standard URI format
http://203.0.113.10:8080
socks5://user:pass@198.51.100.25:1080

# Bare host:port (uses --default-proto, default: http)
192.0.2.15:3128
[2001:db8::1]:8080

# Proxychains format (with optional inline comments)
socks5 198.51.100.42 1080  # optional comment
http 203.0.113.55 8080 myuser mypass
```

---

## Output Formats (`-f` / `--format`)

| Format | Example Output | Best For |
| :--- | :--- | :--- |
| `proxychains` *(default)* | `socks5 198.51.100.42 1080  # 412ms` | Proxychains configs & latency inspection |
| `uri` | `socks5://198.51.100.42:1080` | Scrapers, curl, Python `requests` |
| `plain` | `198.51.100.42:1080` | Generic tools expecting `host:port` |

Add `--json report.json` to also export full metadata (`protocol`, `host`, `port`, `latency_ms`, `status_code`, `final_url`, `checked_at`).

---

## CLI Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-i`, `--input` | `proxies.txt` | Input proxy list file |
| `-o`, `--output` | `clean_proxies.txt` | Output file (sorted by latency, fastest first) |
| `-f`, `--format` | `proxychains` | Output format: `proxychains`, `uri`, or `plain` |
| `--json` | `None` | Optional JSON export path for detailed results |
| `-u`, `--url` | `https://www.google.com` | Target URL to test proxies against |
| `--default-proto` | `http` | Protocol for bare `host:port` lines (`http`, `https`, `socks4`, `socks5`) |
| `--connect-timeout` | `4.0` | TCP/TLS connect timeout in seconds |
| `-t`, `--timeout` | `7.0` | Read timeout in seconds |
| `--max-request` | `12.0` | Hard overall deadline per proxy test in seconds |
| `--time` | `0` | Optional overall run time limit in seconds (`0` = unlimited) |
| `-w`, `--workers` | `50` | Number of concurrent worker threads |
| `-r`, `--retries` | `0` | Number of retries per failed proxy |
| `--status` | `200` | Expected HTTP status code |
| `--no-color` | `False` | Disable ANSI colors and live status bar (auto-enabled on pipe) |
| `-v`, `--verbose` | `False` | Log `[PROBE]`, `[RETRY]`, and `[FAIL]` events |
| `-V`, `--version` | — | Show version and exit |

---

## Disclaimer

This tool is intended for educational purposes, network diagnostics, and authorized testing only. Always respect the terms of service of target websites and proxy providers.

## License

Released under the [MIT License](LICENSE).
