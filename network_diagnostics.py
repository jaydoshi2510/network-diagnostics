#!/usr/bin/env python3
"""Network diagnostics CLI (Python 3.10+, standard library only).

Subcommands:
    dns    Resolve a hostname to its IPv4/IPv6 addresses.
    ports  Check whether TCP ports on a host accept connections.
    ping   Ping a host with the system ``ping`` binary (TCP fallback).
    check  Combined report: DNS + ports + latency, with an exit code.

Exit codes (all subcommands):
    0  success / host looks healthy
    1  the check ran but found a problem (no DNS, no open ports,
       no replies, ...)
    2  usage error (invalid host, invalid port list, bad arguments)

Only run this against systems you own or have permission to test.

The core functions accept injectable dependencies (``getaddrinfo``,
``socket_factory``, ``runner`` ...) so the test suite can exercise every
path with mocks and no real network access.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
from typing import Callable, Iterable, Optional, Sequence

__version__ = "1.0.0"

EXIT_OK = 0
EXIT_ISSUES = 1
EXIT_USAGE = 2

#: Hard cap on how many ports a single invocation may check. This keeps a
#: typo such as ``1-65535`` from turning into a full port scan.
MAX_PORTS = 256

#: Named port presets. ``common`` is the default for ``check``.
PORT_PRESETS: dict[str, tuple[int, ...]] = {
    "common": (22, 53, 80, 443, 3389),
    "web": (80, 443, 8080, 8443),
    "remote": (22, 3389, 5900),
    "mail": (25, 110, 143, 465, 587, 993, 995),
}

#: Friendly names for well-known ports (display only).
SERVICE_NAMES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 143: "imap", 443: "https", 465: "smtps",
    587: "submission", 993: "imaps", 995: "pop3s", 3389: "rdp",
    5900: "vnc", 8080: "http-alt", 8443: "https-alt",
}

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")


# --------------------------------------------------------------------------
# Validation / parsing helpers
# --------------------------------------------------------------------------

def validate_host(host: str) -> str:
    """Return ``host`` if it is a valid hostname or IP literal.

    Raises ``ValueError`` otherwise. This is also the shell-injection
    guard for the ``ping`` subprocess: anything containing spaces, shell
    metacharacters, or a leading dash (which could be read as a flag)
    is rejected before it ever reaches a command line.
    """
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must not be empty")
    host = host.strip()
    if len(host) > 253:
        raise ValueError(f"host name too long: {host!r}")
    # IP literals (v4 or v6) are always fine.
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass
    # Hostname: dot-separated labels of letters/digits/hyphens.
    name = host[:-1] if host.endswith(".") else host  # allow FQDN dot
    if not name or ".." in name:
        raise ValueError(f"invalid host name: {host!r}")
    for label in name.split("."):
        if not _LABEL_RE.match(label):
            raise ValueError(f"invalid host name: {host!r}")
    return host


def parse_ports(spec: Optional[str], preset: Optional[str] = None) -> list[int]:
    """Parse a port specification into a sorted, de-duplicated list.

    ``spec`` accepts comma-separated ports and inclusive ranges, e.g.
    ``"22,80,8000-8002"``. With no ``spec``, the named ``preset`` is used
    (default ``"common"``). Raises ``ValueError`` on anything invalid or
    when more than :data:`MAX_PORTS` ports are requested.
    """
    if spec is None:
        name = (preset or "common").lower()
        if name not in PORT_PRESETS:
            raise ValueError(
                f"unknown preset {preset!r} "
                f"(choose from: {', '.join(sorted(PORT_PRESETS))})"
            )
        return sorted(PORT_PRESETS[name])

    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            raise ValueError(f"invalid port list: {spec!r}")
        if "-" in chunk:
            start_s, _, end_s = chunk.partition("-")
            try:
                start, end = int(start_s), int(end_s)
            except ValueError:
                raise ValueError(f"invalid port range: {chunk!r}") from None
            if start > end:
                raise ValueError(f"invalid port range (start > end): {chunk!r}")
            if end - start + 1 > MAX_PORTS:
                raise ValueError(
                    f"port range {chunk!r} exceeds the {MAX_PORTS}-port cap"
                )
            ports.update(range(start, end + 1))
        else:
            try:
                ports.add(int(chunk))
            except ValueError:
                raise ValueError(f"invalid port: {chunk!r}") from None
    for port in ports:
        if not 1 <= port <= 65535:
            raise ValueError(f"port out of range (1-65535): {port}")
    if len(ports) > MAX_PORTS:
        raise ValueError(
            f"too many ports ({len(ports)}); cap is {MAX_PORTS} per run"
        )
    if not ports:
        raise ValueError("no ports specified")
    return sorted(ports)


# --------------------------------------------------------------------------
# DNS
# --------------------------------------------------------------------------

def resolve_dns(
    host: str,
    reverse: bool = False,
    getaddrinfo: Callable = socket.getaddrinfo,
    gethostbyaddr: Callable = socket.gethostbyaddr,
) -> dict:
    """Resolve ``host`` to IPv4/IPv6 addresses via ``getaddrinfo``.

    Returns a JSON-serialisable dict; resolution failures are reported in
    the ``error`` field instead of raising.
    """
    result: dict = {
        "host": host, "ok": False,
        "ipv4": [], "ipv6": [], "reverse": None, "error": None,
    }
    try:
        infos = getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        result["error"] = f"DNS resolution failed: {exc}"
        return result
    except OSError as exc:  # pragma: no cover - defensive
        result["error"] = f"DNS resolution failed: {exc}"
        return result

    for family, _type, _proto, _canon, sockaddr in infos:
        address = sockaddr[0]
        bucket = result["ipv6"] if family == socket.AF_INET6 else result["ipv4"]
        if address not in bucket:
            bucket.append(address)

    result["ok"] = bool(result["ipv4"] or result["ipv6"])
    if not result["ok"]:
        result["error"] = "DNS returned no addresses"

    if reverse and result["ok"]:
        target = (result["ipv4"] or result["ipv6"])[0]
        try:
            result["reverse"] = gethostbyaddr(target)[0]
        except (socket.herror, socket.gaierror, OSError) as exc:
            result["reverse"] = None
            result["reverse_error"] = f"reverse lookup failed: {exc}"
    return result


# --------------------------------------------------------------------------
# TCP port checking
# --------------------------------------------------------------------------

def _family_for(host: str) -> int:
    try:
        return socket.AF_INET6 if ipaddress.ip_address(host).version == 6 \
            else socket.AF_INET
    except ValueError:
        return socket.AF_INET  # hostname: let connect_ex resolve it


def check_port(
    host: str,
    port: int,
    timeout: float = 2.0,
    socket_factory: Callable = socket.socket,
) -> dict:
    """Try one TCP connection; report open / closed / timeout / error."""
    started = time.perf_counter()
    sock = socket_factory(_family_for(host), socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        errno = sock.connect_ex((host, port))
    except (socket.timeout, TimeoutError):
        return {"port": port, "service": SERVICE_NAMES.get(port),
                "state": "timeout", "detail": f"no reply within {timeout}s",
                "latency_ms": None}
    except OSError as exc:
        return {"port": port, "service": SERVICE_NAMES.get(port),
                "state": "error", "detail": str(exc), "latency_ms": None}
    finally:
        try:
            sock.close()
        except Exception:  # pragma: no cover - mock/odd sockets
            pass

    elapsed_ms = round((time.perf_counter() - started) * 1000, 2)
    if errno == 0:
        return {"port": port, "service": SERVICE_NAMES.get(port),
                "state": "open", "detail": "connection accepted",
                "latency_ms": elapsed_ms}
    detail = os.strerror(errno) if errno else "connection failed"
    return {"port": port, "service": SERVICE_NAMES.get(port),
            "state": "closed", "detail": detail, "latency_ms": None}


def check_ports(
    host: str,
    ports: Iterable[int],
    timeout: float = 2.0,
    socket_factory: Callable = socket.socket,
) -> list[dict]:
    """Check each port in ``ports`` sequentially (small, capped lists)."""
    return [check_port(host, p, timeout, socket_factory) for p in ports]


# --------------------------------------------------------------------------
# Ping (system binary) + TCP latency fallback
# --------------------------------------------------------------------------

def parse_ping_output(text: str) -> dict:
    """Extract packet counts, loss and average latency from ping output.

    Handles Linux/macOS and Windows formats. Missing values stay ``None``
    rather than being guessed.
    """
    parsed: dict = {
        "transmitted": None, "received": None,
        "loss_percent": None, "avg_ms": None, "times_ms": [],
    }
    # Individual reply times: "time=0.032 ms", "time<1ms", "time=12ms".
    for match in re.finditer(r"time[=<]\s*([\d.]+)\s*ms", text):
        parsed["times_ms"].append(float(match.group(1)))

    # Linux/macOS summary: "3 packets transmitted, 3 received, 0% packet loss"
    # (macOS: "3 packets transmitted, 3 packets received, 0.0% packet loss")
    m = re.search(
        r"(\d+) packets transmitted, (\d+)(?: packets)? received, "
        r"([\d.]+)% packet loss", text)
    if m:
        parsed["transmitted"] = int(m.group(1))
        parsed["received"] = int(m.group(2))
        parsed["loss_percent"] = float(m.group(3))
    else:
        # Windows summary: "Packets: Sent = 4, Received = 4, Lost = 0 (0% loss)"
        m = re.search(
            r"Sent = (\d+), Received = (\d+), Lost = \d+ \(([\d.]+)% loss\)",
            text)
        if m:
            parsed["transmitted"] = int(m.group(1))
            parsed["received"] = int(m.group(2))
            parsed["loss_percent"] = float(m.group(3))

    # Linux: "rtt min/avg/max/mdev = 0.032/0.045/0.060/0.012 ms"
    # macOS: "round-trip min/avg/max/stddev = ..."
    m = re.search(r"(?:rtt|round-trip) min/avg/max/\w+ = "
                  r"[\d.]+/([\d.]+)/[\d.]+/[\d.]+ ms", text)
    if m:
        parsed["avg_ms"] = float(m.group(1))
    else:
        # Windows: "Minimum = 0ms, Maximum = 1ms, Average = 0ms"
        m = re.search(r"Average = ([\d.]+)ms", text)
        if m:
            parsed["avg_ms"] = float(m.group(1))
        elif parsed["times_ms"]:
            parsed["avg_ms"] = round(
                sum(parsed["times_ms"]) / len(parsed["times_ms"]), 3)
    return parsed


def build_ping_command(
    host: str, count: int, timeout: float, system: Optional[str] = None,
) -> list[str]:
    """Build the ping argv list for this platform (never a shell string)."""
    system = (system or platform.system()).lower()
    if system == "windows":
        return ["ping", "-n", str(count), "-w", str(int(timeout * 1000)), host]
    if system == "darwin":  # macOS -W is milliseconds
        return ["ping", "-c", str(count), "-W", str(int(timeout * 1000)), host]
    return ["ping", "-c", str(count), "-W", str(max(1, int(timeout))), host]


def run_ping(
    host: str,
    count: int = 3,
    timeout: float = 2.0,
    runner: Callable = subprocess.run,
    which: Callable = shutil.which,
    system: Optional[str] = None,
) -> dict:
    """Ping ``host`` with the system binary; never raises for ping issues.

    The host is validated first and passed as a single argv element with
    ``shell=False``, so it cannot inject extra commands or flags.
    """
    validate_host(host)  # raises ValueError before anything is executed
    result: dict = {
        "host": host, "method": "icmp", "available": False, "ok": False,
        "transmitted": None, "received": None, "loss_percent": None,
        "avg_ms": None, "error": None,
    }
    if which("ping") is None:
        result["error"] = "system 'ping' binary not found on PATH"
        return result
    result["available"] = True
    command = build_ping_command(host, count, timeout, system)
    try:
        completed = runner(
            command, capture_output=True, text=True,
            timeout=count * timeout + 5, shell=False,
        )
    except subprocess.TimeoutExpired:
        result["error"] = "ping timed out"
        return result
    except OSError as exc:
        result["available"] = False
        result["error"] = f"could not run ping: {exc}"
        return result

    output = (completed.stdout or "") + (completed.stderr or "")
    parsed = parse_ping_output(output)
    result.update({k: parsed[k] for k in
                   ("transmitted", "received", "loss_percent", "avg_ms")})
    result["ok"] = bool(parsed["received"])
    if not result["ok"] and result["error"] is None:
        result["error"] = (
            "no replies received" if parsed["transmitted"]
            else (output.strip().splitlines() or ["ping failed"])[-1]
        )
    return result


def tcp_latency(
    host: str,
    port: int = 443,
    attempts: int = 3,
    timeout: float = 2.0,
    socket_factory: Callable = socket.socket,
    clock: Callable = time.perf_counter,
) -> dict:
    """Measure TCP connect latency; the fallback when ICMP is unavailable."""
    samples: list[float] = []
    for _ in range(max(1, attempts)):
        sock = socket_factory(_family_for(host), socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            started = clock()
            if sock.connect_ex((host, port)) == 0:
                samples.append(round((clock() - started) * 1000, 2))
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except Exception:  # pragma: no cover
                pass
    result: dict = {
        "host": host, "method": "tcp", "port": port,
        "attempts": max(1, attempts), "successes": len(samples),
        "ok": bool(samples), "avg_ms": None, "min_ms": None,
        "max_ms": None, "error": None,
    }
    if samples:
        result["avg_ms"] = round(sum(samples) / len(samples), 2)
        result["min_ms"] = min(samples)
        result["max_ms"] = max(samples)
    else:
        result["error"] = f"TCP connection to port {port} did not succeed"
    return result


def measure_latency(
    host: str,
    tcp_port: int = 443,
    count: int = 3,
    timeout: float = 2.0,
    ping_func: Callable = run_ping,
    tcp_func: Callable = tcp_latency,
) -> dict:
    """Ping first; fall back to TCP connect timing if ping can't help."""
    ping = ping_func(host, count=count, timeout=timeout)
    if ping["ok"]:
        return {"ok": True, "source": "ping", "ping": ping, "tcp": None}
    tcp = tcp_func(host, port=tcp_port, attempts=count, timeout=timeout)
    return {"ok": tcp["ok"], "source": "tcp" if tcp["ok"] else None,
            "ping": ping, "tcp": tcp}


# --------------------------------------------------------------------------
# Combined report
# --------------------------------------------------------------------------

def build_report(
    host: str,
    ports: Sequence[int],
    timeout: float = 2.0,
    ping_count: int = 3,
    dns_func: Callable = resolve_dns,
    ports_func: Callable = check_ports,
    latency_func: Callable = measure_latency,
) -> dict:
    """Run DNS + port + latency checks and summarise health + exit code.

    Healthy (exit 0) means: DNS resolved, at least one checked port is
    open, and latency was measurable (ping reply or TCP connect).
    Anything else is listed under ``issues`` with exit code 1.
    """
    validate_host(host)
    dns = dns_func(host)
    port_results = ports_func(host, list(ports), timeout=timeout)
    open_ports = [p["port"] for p in port_results if p["state"] == "open"]

    # Time TCP connects against a port we know is open when possible.
    tcp_port = open_ports[0] if open_ports else 443
    latency = latency_func(host, tcp_port=tcp_port, count=ping_count,
                           timeout=timeout)

    issues: list[str] = []
    if not dns["ok"]:
        issues.append(dns.get("error") or "DNS resolution failed")
    if not open_ports:
        issues.append(
            f"none of the {len(port_results)} checked port(s) accepted "
            "a connection"
        )
    if not latency["ok"]:
        issues.append("host did not respond to ping or TCP connect checks")

    return {
        "host": host,
        "ok": not issues,
        "exit_code": EXIT_OK if not issues else EXIT_ISSUES,
        "issues": issues,
        "dns": dns,
        "ports": port_results,
        "open_ports": open_ports,
        "latency": latency,
    }


# --------------------------------------------------------------------------
# Text formatting
# --------------------------------------------------------------------------

def _fmt_ms(value: Optional[float]) -> str:
    return f"{value} ms" if value is not None else "n/a"


def format_dns(dns: dict) -> str:
    lines = [f"DNS: {dns['host']}"]
    if not dns["ok"]:
        lines.append(f"  FAILED - {dns.get('error')}")
        return "\n".join(lines)
    for label, key in (("IPv4 (A)", "ipv4"), ("IPv6 (AAAA)", "ipv6")):
        for address in dns[key]:
            lines.append(f"  {label}: {address}")
    if dns.get("reverse"):
        lines.append(f"  Reverse: {dns['reverse']}")
    elif dns.get("reverse_error"):
        lines.append(f"  Reverse: {dns['reverse_error']}")
    return "\n".join(lines)


def format_ports(host: str, results: Sequence[dict]) -> str:
    lines = [f"TCP ports on {host}:"]
    for r in results:
        service = f" ({r['service']})" if r.get("service") else ""
        latency = f" [{_fmt_ms(r['latency_ms'])}]" \
            if r.get("latency_ms") is not None else ""
        lines.append(
            f"  {r['port']:>5}{service:<12} {r['state']:<7} "
            f"{r['detail']}{latency}"
        )
    return "\n".join(lines)


def format_latency(latency: dict) -> str:
    ping, tcp = latency.get("ping"), latency.get("tcp")
    lines = ["Latency:"]
    if ping:
        if ping["ok"]:
            lines.append(
                f"  ping: {ping.get('received')}/{ping.get('transmitted')} "
                f"replies, {ping.get('loss_percent')}% loss, "
                f"avg {_fmt_ms(ping.get('avg_ms'))}"
            )
        else:
            lines.append(f"  ping: unavailable/failed - {ping.get('error')}")
    if tcp:
        if tcp["ok"]:
            lines.append(
                f"  tcp connect (port {tcp['port']}): "
                f"{tcp['successes']}/{tcp['attempts']} succeeded, "
                f"avg {_fmt_ms(tcp['avg_ms'])} "
                f"(min {_fmt_ms(tcp['min_ms'])}, max {_fmt_ms(tcp['max_ms'])})"
            )
        else:
            lines.append(f"  tcp connect: failed - {tcp.get('error')}")
    return "\n".join(lines)


def format_report(report: dict) -> str:
    sections = [
        f"Network check: {report['host']}",
        format_dns(report["dns"]),
        format_ports(report["host"], report["ports"]),
        format_latency(report["latency"]),
    ]
    if report["ok"]:
        sections.append("Result: OK - host resolves, a checked port is "
                        "open, and latency is measurable.")
    else:
        sections.append("Result: ISSUES FOUND")
        sections.extend(f"  - {issue}" for issue in report["issues"])
    return "\n\n".join(sections)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="network_diagnostics",
        description="DNS, TCP port and latency diagnostics "
                    "(stdlib only). Only test systems you own or have "
                    "permission to test.",
    )
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("host", help="hostname or IP address to check")
        p.add_argument("--timeout", type=float, default=2.0,
                       help="per-check timeout in seconds (default: 2)")
        p.add_argument("--json", action="store_true",
                       help="emit machine-readable JSON")

    p_dns = sub.add_parser("dns", help="resolve a hostname (A/AAAA)")
    common(p_dns)
    p_dns.add_argument("--reverse", action="store_true",
                       help="also do a reverse (PTR) lookup")

    p_ports = sub.add_parser("ports", help="check TCP ports")
    common(p_ports)
    p_ports.add_argument("--ports",
                         help="comma list / ranges, e.g. 22,80,8000-8002 "
                              f"(max {MAX_PORTS})")
    p_ports.add_argument("--preset", default="common",
                         choices=sorted(PORT_PRESETS),
                         help="port preset when --ports is omitted "
                              "(default: common)")

    p_ping = sub.add_parser("ping", help="ping, with TCP latency fallback")
    common(p_ping)
    p_ping.add_argument("--count", type=int, default=3,
                        help="number of pings / TCP attempts (default: 3)")
    p_ping.add_argument("--tcp-port", type=int, default=443,
                        help="port for the TCP fallback (default: 443)")

    p_check = sub.add_parser("check", help="combined DNS + ports + latency")
    common(p_check)
    p_check.add_argument("--ports",
                         help="comma list / ranges, e.g. 22,80,443")
    p_check.add_argument("--preset", default="common",
                         choices=sorted(PORT_PRESETS),
                         help="port preset when --ports is omitted "
                              "(default: common)")
    p_check.add_argument("--count", type=int, default=3,
                         help="number of pings / TCP attempts (default: 3)")
    return parser


def _emit(payload: dict, make_text: Callable[[], str], as_json: bool) -> None:
    """Print JSON, or lazily build the text form only when it is needed."""
    print(json.dumps(payload, indent=2) if as_json else make_text())


def main(argv: Optional[Sequence[str]] = None, deps: Optional[dict] = None) -> int:
    """CLI entry point. ``deps`` lets tests inject fake core functions."""
    deps = deps or {}
    dns_func = deps.get("dns_func", resolve_dns)
    ports_func = deps.get("ports_func", check_ports)
    latency_func = deps.get("latency_func", measure_latency)

    args = build_parser().parse_args(argv)  # argparse exits 2 on bad usage

    try:
        host = validate_host(args.host)
        if args.timeout <= 0:
            raise ValueError("--timeout must be positive")
        ports = None
        if args.command in ("ports", "check"):
            ports = parse_ports(args.ports, args.preset)
        if args.command in ("ping", "check") and not 1 <= args.count <= 20:
            raise ValueError("--count must be between 1 and 20")
        if args.command == "ping" and not 1 <= args.tcp_port <= 65535:
            raise ValueError("--tcp-port must be between 1 and 65535")
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    if args.command == "dns":
        dns = dns_func(host, reverse=args.reverse)
        _emit(dns, lambda: format_dns(dns), args.json)
        return EXIT_OK if dns["ok"] else EXIT_ISSUES

    if args.command == "ports":
        results = ports_func(host, ports, timeout=args.timeout)
        payload = {"host": host, "ports": results,
                   "open_ports": [r["port"] for r in results
                                  if r["state"] == "open"]}
        _emit(payload, lambda: format_ports(host, results), args.json)
        return EXIT_OK if payload["open_ports"] else EXIT_ISSUES

    if args.command == "ping":
        latency = latency_func(host, tcp_port=args.tcp_port,
                               count=args.count, timeout=args.timeout)
        payload = {"host": host, **latency}
        _emit(payload, lambda: format_latency(latency), args.json)
        return EXIT_OK if latency["ok"] else EXIT_ISSUES

    # check
    report = build_report(host, ports, timeout=args.timeout,
                          ping_count=args.count, dns_func=dns_func,
                          ports_func=ports_func, latency_func=latency_func)
    _emit(report, lambda: format_report(report), args.json)
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
