#!/usr/bin/env python3
"""
xProxy-Checker - Fast, reliable multi-threaded HTTP/HTTPS/SOCKS proxy checker.

Supports mixed input formats (URI, host:port, proxychains, IPv6, authentication),
DNS-leak-safe SOCKS resolution (socks5h/socks4a), strict request deadlines,
latency sorting, multiple export formats, and a live 2-line terminal status bar.
"""

import argparse
import datetime
import hashlib
import json
import os
import queue
import shutil
import sys
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter

__version__ = "1.0.0"

# --- BROWSER PROFILES FOR CONSISTENT PER-PROXY USER-AGENT ROTATION ---
BROWSER_PROFILES = [
    {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-GB,en;q=0.9,en-US;q=0.8",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:136.0) Gecko/20100101 Firefox/136.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.5",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14.7; rv:136.0) Gecko/20100101 Firefox/136.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-GB,en;q=0.7",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
        "Upgrade-Insecure-Requests": "1",
    },
    {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3 Safari/605.1.15",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Upgrade-Insecure-Requests": "1",
    },
]

VALID_SCHEMES = {"http", "https", "socks4", "socks4a", "socks5", "socks5h"}
DEFAULT_TEST_URL = "https://www.google.com"


class HttpStatusError(Exception):
    def __init__(self, status_code):
        self.status_code = status_code
        super().__init__(f"HTTP {status_code}")


def init_terminal(no_color=False):
    """Configures ANSI colors and interactive TTY mode (including Windows VT100 support)."""
    is_tty = sys.stdout.isatty()
    env_no_color = bool(os.environ.get("NO_COLOR"))
    use_color = is_tty and not no_color and not env_no_color
    use_status_bar = is_tty and not no_color

    if use_color and os.name == "nt":
        # Enable ANSI escape sequence processing on Windows consoles
        os.system("")

    if not use_color:
        theme = {
            "dark_blue": "",
            "light_blue": "",
            "green": "",
            "red": "",
            "orange": "",
            "reset": "",
            "bar_1": "",
            "bar_2": "",
        }
    else:
        use_truecolor = os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")
        if use_truecolor:
            # High-contrast dark green status bar (WCAG AAA)
            bar_1 = "\033[1;38;2;226;247;232;48;2;11;61;36m"
            bar_2 = "\033[38;2;197;232;208;48;2;7;42;25m"
        else:
            bar_1 = "\033[1;38;5;194;48;5;22m"
            bar_2 = "\033[38;5;157;48;5;22m"

        theme = {
            "dark_blue": "\033[38;5;24m",
            "light_blue": "\033[36m",
            "green": "\033[32m",
            "red": "\033[31m",
            "orange": "\033[38;5;208m",
            "reset": "\033[0m",
            "bar_1": bar_1,
            "bar_2": bar_2,
        }

    return theme, use_status_bar


def normalize_scheme(scheme):
    """Upgrades SOCKS schemes to remote DNS resolution variants to prevent DNS leaks."""
    s = scheme.lower().strip()
    if s == "socks5":
        return "socks5h"
    if s == "socks4":
        return "socks4a"
    return s


def parse_proxy_line(raw_line, default_proto="http"):
    """Parses URI, host:port, and proxychains lines including auth credentials and IPv6."""
    line = raw_line.split("#", 1)[0].strip()
    if not line:
        return None

    default_scheme = normalize_scheme(default_proto)

    # 1. Standard URI: proto://[user:pass@]host:port
    if "://" in line:
        token = line.split()[0]
        try:
            parsed = urlparse(token)
            scheme = normalize_scheme(parsed.scheme)
            if scheme not in VALID_SCHEMES or not parsed.hostname or not parsed.port:
                return None
            if not (1 <= parsed.port <= 65535):
                return None
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            if parsed.username is not None and parsed.password is not None:
                return f"{scheme}://{parsed.username}:{parsed.password}@{host}:{parsed.port}"
            return f"{scheme}://{host}:{parsed.port}"
        except ValueError:
            return None

    parts = line.split()

    # 2. Compact: [user:pass@]host:port (including IPv6 [::1]:8080)
    if len(parts) == 1 and ":" in parts[0]:
        try:
            parsed = urlparse(f"{default_scheme}://{parts[0]}")
            if not parsed.hostname or not parsed.port or not (1 <= parsed.port <= 65535):
                return None
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            if parsed.username is not None and parsed.password is not None:
                return f"{default_scheme}://{parsed.username}:{parsed.password}@{host}:{parsed.port}"
            return f"{default_scheme}://{host}:{parsed.port}"
        except ValueError:
            return None

    # 3. Proxychains: proto host port [user pass]
    if len(parts) >= 3 and parts[2].isdigit():
        port = int(parts[2])
        if not (1 <= port <= 65535):
            return None
        scheme = normalize_scheme(parts[0])
        if scheme not in VALID_SCHEMES:
            return None
        host = f"[{parts[1]}]" if ":" in parts[1] and not parts[1].startswith("[") else parts[1]
        if len(parts) >= 5:
            return f"{scheme}://{parts[3]}:{parts[4]}@{host}:{port}"
        return f"{scheme}://{host}:{port}"

    return None


def load_proxies(filename, default_proto="http"):
    """Loads, validates, and deduplicates proxies from the input file."""
    proxies = []
    invalid_count = 0
    total_non_empty = 0

    with open(filename, "r", encoding="utf-8", errors="replace") as f:
        for raw_line in f:
            stripped = raw_line.split("#", 1)[0].strip()
            if not stripped:
                continue
            total_non_empty += 1
            parsed = parse_proxy_line(stripped, default_proto=default_proto)
            if parsed:
                proxies.append(parsed)
            else:
                invalid_count += 1

    unique_proxies = list(dict.fromkeys(proxies))
    duplicate_count = len(proxies) - len(unique_proxies)
    return unique_proxies, invalid_count, duplicate_count, total_non_empty


def mask_proxy_url(proxy_url):
    """Masks password credentials in a proxy URI for safe terminal logging."""
    try:
        parsed = urlparse(proxy_url)
        if parsed.password is None or not parsed.hostname or not parsed.port:
            return proxy_url
        host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        user = parsed.username or ""
        return f"{parsed.scheme}://{user}:***@{host}:{parsed.port}"
    except ValueError:
        return proxy_url


def format_proxy_entry(proxy_url, output_format="proxychains", latency_ms=None, mask_auth=False):
    """Formats a proxy entry in proxychains, uri, or plain format."""
    parsed = urlparse(proxy_url)
    scheme = parsed.scheme.lower()
    proto = "socks5" if "socks5" in scheme else ("socks4" if "socks4" in scheme else scheme)
    host_raw = parsed.hostname or ""
    host_bracketed = f"[{host_raw}]" if ":" in host_raw else host_raw
    port = parsed.port

    has_auth = parsed.username is not None and parsed.password is not None
    user = parsed.username if has_auth else ""
    pwd = "***" if (has_auth and mask_auth) else (parsed.password if has_auth else "")

    if not host_raw or not port:
        return mask_proxy_url(proxy_url) if mask_auth else proxy_url

    if output_format == "uri":
        if has_auth:
            return f"{proto}://{user}:{pwd}@{host_bracketed}:{port}"
        return f"{proto}://{host_bracketed}:{port}"

    if output_format == "plain":
        if has_auth:
            return f"{user}:{pwd}@{host_bracketed}:{port}"
        return f"{host_bracketed}:{port}"

    # Default: proxychains format
    if has_auth:
        entry = f"{proto} {host_raw} {port} {user} {pwd}"
    else:
        entry = f"{proto} {host_raw} {port}"

    if latency_ms is not None:
        return f"{entry}  # {int(round(latency_ms))}ms"
    return entry


def save_sorted_proxies(filename, good_results, test_url, output_format="proxychains"):
    """Writes verified proxies sorted by latency (fastest first) in the selected format."""
    sorted_results = sorted(good_results, key=lambda item: item["latency_ms"])
    lines = []

    if output_format == "proxychains":
        lines.extend([
            f"# Verified proxies by xProxy-Checker ({datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')})",
            f"# Test URL: {test_url} | Sorted by response time (ms)",
        ])

    for item in sorted_results:
        lines.append(
            format_proxy_entry(
                item["proxy"],
                output_format=output_format,
                latency_ms=item["latency_ms"] if output_format == "proxychains" else None,
                mask_auth=False,
            )
        )

    content = ("\n".join(lines) + "\n") if lines else ""
    with open(filename, "w", encoding="utf-8") as f:
        f.write(content)
    return sorted_results


def extract_proxy_ip(proxy_url):
    try:
        parsed = urlparse(proxy_url)
        if parsed.hostname:
            return parsed.hostname
    except Exception:
        pass
    return proxy_url


def get_profile_headers(proxy_url):
    idx = int(hashlib.md5(proxy_url.encode("utf-8")).hexdigest(), 16) % len(BROWSER_PROFILES)
    return dict(BROWSER_PROFILES[idx])


# --- TERMINAL ENGINE (2-LINE LIVE STATUS BAR WITH PIPE/NON-TTY FALLBACK) ---

def _fit_bar(text, style, reset, cols):
    max_len = max(1, cols - 1)
    if len(text) > max_len:
        text = text[: max(1, max_len - 1)] + "…" if max_len > 1 else text[:1]
    else:
        text = text.ljust(max_len)
    return f"{style}{text}{reset}"


def get_status_lines(stats, config, elapsed, recent_proxies, lock, theme):
    with lock:
        checked = stats["checked"]
        total = config["total_proxies"]
        ok_count = stats["success"]
        fail_count = stats["failed"]
        err = stats["last_error"]
        avg_ms = int(round(stats["latency_sum"] / ok_count)) if ok_count > 0 else 0
        last_entries = [f"{e['ip']}{e['status']}" for e in recent_proxies]

    pct = int((checked / total) * 100) if total > 0 else 100
    time_part = f"{elapsed}s/{config['max_seconds']}s" if config["max_seconds"] else f"{elapsed}s"
    lat_part = f"Avg {avg_ms}ms" if ok_count > 0 else "Avg -ms"
    cols = shutil.get_terminal_size(fallback=(100, 20)).columns

    text_1 = (
        f" [STATUS] Checked: {checked}/{total} ({pct}%) | "
        f"{time_part} | OK: {ok_count} | ERR: {fail_count} | "
        f"{lat_part} | Last err: {err} "
    )

    ips_display = " | ".join(last_entries) if last_entries else "None yet"
    text_2 = f" [PROXIES] Last 5 IPs: {ips_display} "

    return (
        _fit_bar(text_1, theme["bar_1"], theme["reset"], cols),
        _fit_bar(text_2, theme["bar_2"], theme["reset"], cols),
    )


def flush_logs_and_status(log_queue, stats, config, elapsed, recent_proxies, lock, ui_state, theme):
    messages = []
    while True:
        try:
            messages.append(log_queue.get_nowait())
        except queue.Empty:
            break

    # Non-TTY / --no-color mode: emit clean lines without ANSI cursor control
    if not ui_state["use_status_bar"]:
        if messages:
            sys.stdout.write("\n".join(messages) + "\n")
            sys.stdout.flush()
        return

    line1, line2 = get_status_lines(stats, config, elapsed, recent_proxies, lock, theme)
    prefix = "\033[1A\r\033[J" if ui_state["drawn"] else ""

    if messages:
        block = "\n".join(messages)
        sys.stdout.write(f"{prefix}{block}\n{line1}\n{line2}")
    else:
        sys.stdout.write(f"{prefix}{line1}\n{line2}")

    sys.stdout.flush()
    ui_state["drawn"] = True


# --- CHECKER LOGIC ---

def check_proxy_once(session, proxy_url, headers, config, stop_event):
    proxy_dict = {"http": proxy_url, "https": proxy_url}
    t0 = time.monotonic()
    deadline = t0 + config["max_request_seconds"]

    with session.get(
        config["test_url"],
        proxies=proxy_dict,
        headers=headers,
        timeout=(config["connect_timeout"], config["read_timeout"]),
        stream=True,
        allow_redirects=True,
    ) as response:
        if response.status_code != config["expected_status"]:
            raise HttpStatusError(response.status_code)

        # Read the first body chunk to catch proxies that stall right after headers
        for chunk in response.iter_content(chunk_size=4096):
            if stop_event.is_set():
                raise InterruptedError("Aborted")
            if time.monotonic() > deadline:
                raise TimeoutError("RequestDeadline")
            if chunk:
                break

        latency_ms = (time.monotonic() - t0) * 1000.0
        return response.status_code, response.url, latency_ms


def checker_worker(
    q,
    results,
    recent_proxies,
    task_counter,
    lock,
    stop_event,
    config,
    stats,
    error_counts,
    log_queue,
    theme,
):
    session = requests.Session()
    adapter = HTTPAdapter(pool_connections=16, pool_maxsize=16, max_retries=0)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    try:
        while not stop_event.is_set():
            try:
                proxy_url = q.get(timeout=0.2)
            except queue.Empty:
                continue

            if proxy_url is None:
                q.task_done()
                break

            try:
                if stop_event.is_set():
                    continue

                if config["max_seconds"]:
                    elapsed = time.monotonic() - config["start_monotonic"]
                    if elapsed >= config["max_seconds"]:
                        with lock:
                            stats["stop_reason"] = f"Time limit reached ({config['max_seconds']}s)"
                        stop_event.set()
                        continue

                proxy_ip = extract_proxy_ip(proxy_url)
                safe_proxy_url = mask_proxy_url(proxy_url)
                headers = get_profile_headers(proxy_url)
                proxy_entry = {"ip": proxy_ip, "status": "…"}
                with lock:
                    recent_proxies.appendleft(proxy_entry)

                if config["verbose"]:
                    log_queue.put(f"{theme['dark_blue']}[PROBE]{theme['reset']} {safe_proxy_url}")

                success = False
                last_err = "Unknown"
                latency_ms = 0.0
                final_url = ""
                status_code = 0

                max_attempts = 1 + config["retries"]
                for attempt in range(1, max_attempts + 1):
                    if stop_event.is_set():
                        last_err = "Aborted"
                        break
                    try:
                        status_code, final_url, latency_ms = check_proxy_once(
                            session, proxy_url, headers, config, stop_event
                        )
                        success = True
                        break
                    except InterruptedError:
                        last_err = "Aborted"
                        break
                    except HttpStatusError as e:
                        last_err = f"HTTP {e.status_code}"
                    except Exception as e:
                        last_err = type(e).__name__

                    if attempt < max_attempts and not stop_event.is_set():
                        if config["verbose"]:
                            log_queue.put(
                                f"  {theme['orange']}[RETRY {attempt}/{config['retries']}]{theme['reset']} "
                                f"{last_err} on {safe_proxy_url}"
                            )

                if last_err == "Aborted" and not success:
                    with lock:
                        proxy_entry["status"] = "✗"
                    continue

                if success:
                    file_entry = format_proxy_entry(
                        proxy_url,
                        output_format=config["output_format"],
                        latency_ms=latency_ms if config["output_format"] == "proxychains" else None,
                        mask_auth=False,
                    )
                    log_entry = format_proxy_entry(
                        proxy_url,
                        output_format=config["output_format"],
                        latency_ms=None,
                        mask_auth=True,
                    )
                    parsed = urlparse(proxy_url)
                    hit = {
                        "proxy": proxy_url,
                        "protocol": parsed.scheme,
                        "host": parsed.hostname,
                        "port": parsed.port,
                        "latency_ms": int(round(latency_ms)),
                        "status_code": status_code,
                        "final_url": final_url,
                        "checked_at": datetime.datetime.now().isoformat(timespec="seconds"),
                    }
                    with lock:
                        proxy_entry["status"] = "✓"
                        stats["checked"] += 1
                        stats["success"] += 1
                        stats["latency_sum"] += latency_ms
                        results.append(hit)
                        # Flush hits immediately so progress is preserved on Ctrl+C or crash
                        with open(config["output_path"], "a", encoding="utf-8") as f_out:
                            f_out.write(file_entry + "\n")

                    log_queue.put(
                        f"{theme['green']}[OK]{theme['reset']} {log_entry} "
                        f"{theme['light_blue']}({int(round(latency_ms))}ms | HTTP {status_code}){theme['reset']}"
                    )
                else:
                    with lock:
                        proxy_entry["status"] = "✗"
                        stats["checked"] += 1
                        stats["failed"] += 1
                        stats["last_error"] = last_err
                        error_counts[last_err] = error_counts.get(last_err, 0) + 1

                    if config["verbose"]:
                        log_queue.put(
                            f"  {theme['red']}[FAIL]{theme['reset']} {last_err} on {safe_proxy_url}"
                        )

            except Exception as fatal_err:
                log_queue.put(
                    f"  {theme['red']}[WORKER-ERR]{theme['reset']} {type(fatal_err).__name__}: {fatal_err}"
                )

            finally:
                with lock:
                    task_counter["active"] = max(0, task_counter["active"] - 1)
                q.task_done()
    finally:
        session.close()


def parse_args():
    parser = argparse.ArgumentParser(
        prog="xproxy_checker.py",
        description="xProxy-Checker - Fast, reliable multi-threaded HTTP/HTTPS/SOCKS proxy checker",
    )
    parser.add_argument("-V", "--version", action="version", version=f"xProxy-Checker {__version__}")
    parser.add_argument("-i", "--input", default="proxies.txt", help="Input proxy file (default: proxies.txt)")
    parser.add_argument(
        "-o", "--output", default="clean_proxies.txt",
        help="Output file sorted by latency (default: clean_proxies.txt)",
    )
    parser.add_argument(
        "-f", "--format", choices=("proxychains", "uri", "plain"), default="proxychains",
        help="Output format: proxychains (proto host port # ms), uri (proto://host:port), or plain (host:port)",
    )
    parser.add_argument("--json", default=None, help="Optional JSON export path for detailed results")
    parser.add_argument("-u", "--url", default=DEFAULT_TEST_URL, help=f"Target test URL (default: {DEFAULT_TEST_URL})")
    parser.add_argument(
        "--default-proto", choices=("http", "https", "socks4", "socks5"), default="http",
        help="Default protocol for bare 'host:port' lines (default: http)",
    )
    parser.add_argument(
        "--connect-timeout", type=float, default=4.0,
        help="TCP/TLS connect timeout in seconds (default: 4.0)",
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=7.0,
        help="Read timeout in seconds (default: 7.0)",
    )
    parser.add_argument(
        "--max-request", type=float, default=12.0,
        help="Hard overall deadline per proxy test in seconds (default: 12.0)",
    )
    parser.add_argument(
        "--time", type=int, default=0,
        help="Optional overall run time limit in seconds (0 = unlimited, default: 0)",
    )
    parser.add_argument("-w", "--workers", type=int, default=50, help="Number of concurrent workers (default: 50)")
    parser.add_argument("-r", "--retries", type=int, default=0, help="Retries per failed proxy (default: 0)")
    parser.add_argument("--status", type=int, default=200, help="Expected HTTP status code (default: 200)")
    parser.add_argument(
        "--no-color", action="store_true",
        help="Disable ANSI colors and live status bar (auto-enabled when output is piped)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Also log [PROBE], [RETRY], and [FAIL] events")
    return parser.parse_args()


def main():
    args = parse_args()
    theme, use_status_bar = init_terminal(no_color=args.no_color)

    if not os.path.exists(args.input):
        print(f"{theme['red']}Error: Input file '{args.input}' not found.{theme['reset']}")
        sys.exit(1)

    test_url = args.url.strip()
    if not test_url.startswith(("http://", "https://")):
        test_url = "https://" + test_url

    proxies, invalid_count, duplicate_count, total_raw = load_proxies(
        args.input, default_proto=args.default_proto
    )
    if not proxies:
        print(f"{theme['red']}Error: No valid proxies found in '{args.input}'.{theme['reset']}")
        sys.exit(1)

    if any(p.startswith(("socks4", "socks5")) for p in proxies):
        try:
            import socks  # noqa: F401
        except ImportError:
            print(f"{theme['red']}Error: 'PySocks' is required for SOCKS4/SOCKS5 proxies.{theme['reset']}")
            print('Install it with: pip install "requests[socks]"')
            sys.exit(1)

    num_workers = max(1, min(args.workers, len(proxies)))
    connect_timeout = max(0.5, args.connect_timeout)
    read_timeout = max(0.5, args.timeout)
    max_request_seconds = max(connect_timeout + 1.0, read_timeout, args.max_request)

    # Prepare output file (keep uri/plain clean without comments)
    with open(args.output, "w", encoding="utf-8") as f:
        if args.format == "proxychains":
            f.write(
                f"# Live xProxy-Checker results ({datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')})\n"
            )

    config = {
        "test_url": test_url,
        "output_path": args.output,
        "output_format": args.format,
        "total_proxies": len(proxies),
        "connect_timeout": connect_timeout,
        "read_timeout": read_timeout,
        "max_request_seconds": max_request_seconds,
        "max_seconds": max(0, args.time),
        "retries": max(0, args.retries),
        "expected_status": args.status,
        "verbose": args.verbose,
        "start_monotonic": time.monotonic(),
    }

    q = queue.Queue()
    for p in proxies:
        q.put(p)

    results = []
    recent_proxies = deque(maxlen=5)
    task_counter = {"active": len(proxies)}
    lock = threading.Lock()
    stop_event = threading.Event()
    error_counts = {}
    stats = {
        "checked": 0,
        "success": 0,
        "failed": 0,
        "latency_sum": 0.0,
        "last_error": "None",
        "stop_reason": "All proxies checked",
    }
    log_queue = queue.Queue()
    ui_state = {"drawn": False, "use_status_bar": use_status_bar}

    print(f"\nxProxy-Checker v{__version__} | Target: {test_url}")
    print(
        f"Loaded: {len(proxies)} unique proxies (Raw lines: {total_raw} | "
        f"Duplicates: {duplicate_count} | Invalid: {invalid_count})"
    )
    print(
        f"Workers: {num_workers} | Timeouts: {connect_timeout:.1f}s/{read_timeout:.1f}s "
        f"(Max {max_request_seconds:.1f}s) | Retries: {config['retries']} | "
        f"Format: {args.format} -> {args.output}"
    )
    print("-" * 70)

    flush_logs_and_status(log_queue, stats, config, 0, recent_proxies, lock, ui_state, theme)

    executor = ThreadPoolExecutor(max_workers=num_workers)
    try:
        for _ in range(num_workers):
            executor.submit(
                checker_worker,
                q,
                results,
                recent_proxies,
                task_counter,
                lock,
                stop_event,
                config,
                stats,
                error_counts,
                log_queue,
                theme,
            )

        while not stop_event.is_set():
            elapsed = int(time.monotonic() - config["start_monotonic"])
            flush_logs_and_status(log_queue, stats, config, elapsed, recent_proxies, lock, ui_state, theme)

            if config["max_seconds"] and elapsed >= config["max_seconds"]:
                with lock:
                    stats["stop_reason"] = f"Time limit reached ({config['max_seconds']}s)"
                stop_event.set()
                break

            with lock:
                all_done = task_counter["active"] == 0 and q.empty()

            if all_done:
                stop_event.set()
                break

            time.sleep(0.15)

    except KeyboardInterrupt:
        with lock:
            stats["stop_reason"] = "Aborted by user (Ctrl+C)"
        stop_event.set()
        sys.stdout.write(f"\n{theme['orange']}Interrupt received - stopping active workers...{theme['reset']}\n")
        sys.stdout.flush()
        ui_state["drawn"] = False

    finally:
        stop_event.set()
        for _ in range(num_workers):
            q.put(None)
        executor.shutdown(wait=True, cancel_futures=True)

    # Save final results sorted by latency
    sorted_results = save_sorted_proxies(args.output, results, test_url, output_format=args.format)

    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(sorted_results, f, ensure_ascii=False, indent=2)

    elapsed_exact = time.monotonic() - config["start_monotonic"]
    flush_logs_and_status(log_queue, stats, config, int(elapsed_exact), recent_proxies, lock, ui_state, theme)

    print("\n" + "-" * 70)
    print(f"STOPPED: {stats['stop_reason']}")
    print(
        f"Duration: {elapsed_exact:.2f}s | Checked: {stats['checked']}/{len(proxies)} | "
        f"OK: {stats['success']} | ERR: {stats['failed']}"
    )
    if sorted_results:
        fastest = sorted_results[0]
        avg_ms = int(round(stats["latency_sum"] / stats["success"]))
        print(
            f"Latency: Fastest {fastest['latency_ms']}ms ({fastest['host']}:{fastest['port']}) | "
            f"Average: {avg_ms}ms"
        )
    if error_counts:
        top_errors = sorted(error_counts.items(), key=lambda kv: kv[1], reverse=True)
        err_summary = ", ".join(f"{k}: {v}" for k, v in top_errors[:6])
        print(f"Error breakdown: {err_summary}")
    out_info = args.output + (f", {args.json}" if args.json else "")
    print(f"Output (sorted by latency): {out_info}")
    print("-" * 70)


if __name__ == "__main__":
    main()
