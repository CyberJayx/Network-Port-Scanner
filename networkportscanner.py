#!/usr/bin/env python3
"""Authorized-lab TCP connect scanner (stdlib only).

Preserves the original idea -- check common ports (21, 22, 80, 443) with
``socket`` -- and adds the guardrails a defender expects:

* loopback by default; private ranges print a warning;
* public targets are refused unless ``--confirm-authorized`` is given;
* rate limiting between connection attempts (default 0.2s);
* optional banner read is receive-only (no payload is ever sent),
  capped and sanitised, and only with ``--banner``.

Use only on systems you own or have explicit written permission to test.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import sys
import time
from dataclasses import asdict, dataclass

COMMON_PORTS = [21, 22, 80, 443]
# Control-plane / data-store ports whose exposure is a finding in itself,
# not just an open port: December 2026 KEV additions kept hitting identity
# and cloud API control planes, so an authorized scan should flag these
# first for review (MITRE T1046 discovery, T1078 valid accounts if abused).
CONTROL_PLANE_PORTS = {
    2375: "Docker API (unauthenticated if exposed)",
    2379: "etcd client API",
    3389: "RDP remote access",
    445: "SMB file sharing",
    5432: "PostgreSQL database",
    5900: "VNC remote access",
    6379: "Redis data store",
    6443: "Kubernetes API server",
    8500: "Consul HTTP API",
    9200: "Elasticsearch HTTP API",
    10250: "kubelet API",
    11211: "Memcached",
    27017: "MongoDB database",
}
MAX_PORTS = 1024
BANNER_MAX_BYTES = 256


@dataclass
class PortResult:
    port: int
    state: str  # "open" | "closed" | "filtered-or-timeout"
    service: str = ""
    banner: str = ""
    exposure: str = ""


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,8000-8002' into a sorted, de-duplicated port list."""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo_s, hi_s = part.split("-", 1)
            lo, hi = int(lo_s), int(hi_s)
            if lo > hi:
                raise ValueError(f"invalid range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports:
        raise ValueError("no ports given")
    if any(not 1 <= p <= 65535 for p in ports):
        raise ValueError("ports must be in 1..65535")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"refusing >{MAX_PORTS} ports in one run (lab tool, not a sweeper)")
    return sorted(ports)


def classify_target(host: str) -> tuple[str, str]:
    """Resolve host and return (ip, scope) where scope is loopback/private/public."""
    ip = socket.gethostbyname(host)
    addr = ipaddress.ip_address(ip)
    if addr.is_loopback:
        return ip, "loopback"
    if addr.is_private or addr.is_link_local:
        return ip, "private"
    return ip, "public"


def check_authorization(scope: str, confirm_authorized: bool) -> str | None:
    """Return an error string if the scan must not proceed, else None."""
    if scope == "public" and not confirm_authorized:
        return ("refusing to scan a public target without --confirm-authorized. "
                "Only scan systems you own or have explicit written permission to test.")
    return None


def sanitize_banner(raw: bytes) -> str:
    text = raw[:BANNER_MAX_BYTES].decode("utf-8", errors="replace")
    text = re.sub(r"[^\x20-\x7e]", ".", text)
    return text.strip()[:120]


def exposure_note(port: int, state: str, scope: str = "loopback") -> str:
    """Flag open control-plane/data-store ports for defender review.

    Loopback exposure is informational (local lab); private/public scope
    means other hosts can reach a service that often assumes a trusted
    network. Closed/filtered ports never flag.
    """
    if state != "open" or port not in CONTROL_PLANE_PORTS:
        return ""
    label = CONTROL_PLANE_PORTS[port]
    if scope == "loopback":
        return f"control-plane port open on loopback only: {label}"
    return f"REVIEW: {label} reachable from {scope} scope"


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""


def scan_port(ip: str, port: int, timeout: float = 1.0, banner: bool = False,
              scope: str = "loopback") -> PortResult:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            code = sock.connect_ex((ip, port))
        except OSError:
            return PortResult(port, "filtered-or-timeout", service_name(port))
        if code != 0:
            # connect_ex cannot reliably distinguish refused vs filtered
            # across platforms; report honestly.
            state = "closed" if code in (111, 10061, 61) else "filtered-or-timeout"
            return PortResult(port, state, service_name(port))
        text = ""
        if banner:
            try:
                # Receive-only: services that speak first (SSH/FTP/SMTP).
                # We never send a probe payload.
                text = sanitize_banner(sock.recv(BANNER_MAX_BYTES))
            except OSError:
                text = ""
        return PortResult(port, "open", service_name(port), text,
                          exposure_note(port, "open", scope))


def scan_ports(target: str, ports: list[int] | None = None, timeout: float = 1.0,
               delay: float = 0.2, banner: bool = False,
               confirm_authorized: bool = False) -> list[PortResult]:
    """Scan *target* (original entry point, now returning structured results)."""
    ip, scope = classify_target(target)
    error = check_authorization(scope, confirm_authorized)
    if error:
        raise PermissionError(error)
    results: list[PortResult] = []
    for i, port in enumerate(ports or COMMON_PORTS):
        if i and delay > 0:
            time.sleep(delay)  # rate limiting: be a polite lab guest
        results.append(scan_port(ip, port, timeout=timeout, banner=banner, scope=scope))
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Authorized-lab TCP connect scanner. "
                                 "Only scan systems you own or may test in writing.")
    ap.add_argument("target", nargs="?", default="127.0.0.1",
                    help="host to scan (default: 127.0.0.1, your own machine)")
    ap.add_argument("--ports", default=",".join(map(str, COMMON_PORTS)),
                    help="e.g. 22,80,443 or 8000-8010 (max 1024 ports)")
    ap.add_argument("--timeout", type=float, default=1.0)
    ap.add_argument("--delay", type=float, default=0.2,
                    help="seconds between attempts (rate limit; default 0.2)")
    ap.add_argument("--banner", action="store_true",
                    help="receive-only banner read on open ports (sends nothing)")
    ap.add_argument("--confirm-authorized", action="store_true",
                    help="required for public targets: you own it or have written permission")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args(argv)
    if args.delay < 0 or args.timeout <= 0:
        ap.error("--delay must be >= 0 and --timeout > 0")
    try:
        ports = parse_ports(args.ports)
        ip, scope = classify_target(args.target)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    error = check_authorization(scope, args.confirm_authorized)
    if error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    if scope == "private":
        print("warning: private-range target -- confirm this is your lab / "
              "you are authorized on this network.", file=sys.stderr)
    results = scan_ports(args.target, ports, timeout=args.timeout, delay=args.delay,
                         banner=args.banner, confirm_authorized=args.confirm_authorized)
    if args.json:
        print(json.dumps({"target": args.target, "ip": ip, "scope": scope,
                          "results": [asdict(r) for r in results]}, indent=2))
    else:
        print(f"Target {args.target} ({ip}, {scope}) -- {len(results)} port(s), "
              f"delay {args.delay}s")
        for r in results:
            line = f"Port {r.port:>5}/tcp  {r.state:<20} {r.service}"
            if r.banner:
                line += f"  banner: {r.banner!r}"
            if r.exposure:
                line += f"  [{r.exposure}]"
            print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
