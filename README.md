# Network Port Scanner — authorized-lab edition

A lightweight TCP connect scanner in pure Python (stdlib only), built to
learn how service discovery works **and how defenders see it**. It keeps
the original idea — check common ports (21, 22, 80, 443) with `socket` —
and adds the guardrails expected of a blue-team portfolio piece.

> **Authorized use only.** Scan systems you own or have explicit written
> permission to test. The tool enforces this: loopback by default,
> private ranges warn, public targets are refused without
> `--confirm-authorized`.

## What it does
- TCP connect scan of a port list/ranges (max 1,024 ports per run)
- Rate limiting between attempts (`--delay`, default 0.2s)
- Optional receive-only banner read (`--banner`): sends **no** payload,
  reads up to 256 bytes from services that speak first (SSH/FTP/SMTP),
  sanitises before printing
- Control-plane exposure flags: open Docker/Kubernetes/etcd/Redis/
  database/remote-access ports are called out for review when reachable
  beyond loopback (Dec 2026 KEV additions kept hitting identity and
  cloud control planes; exposure of these services is a finding itself)
- Human or `--json` output; honest states (`open` / `closed` /
  `filtered-or-timeout` — `connect_ex` cannot always tell the last two apart)

## Demo (real output, localhost lab server)
```console
$ python3 networkportscanner.py 127.0.0.1 --ports 22,56283 --banner --delay 0.05
Target 127.0.0.1 (127.0.0.1, loopback) -- 2 port(s), delay 0.05s
Port    22/tcp  closed               ssh
Port 56283/tcp  open                   banner: 'SSH-2.0-LabServer_1.0..'

$ python3 networkportscanner.py 8.8.8.8
error: refusing to scan a public target without --confirm-authorized. Only scan systems you own or have explicit written permission to test.
```
(The open port above is a throwaway localhost test server, not a real host.)

## The detection angle (why a defender builds this)
A connect scan is loud. In defender telemetry it shows up as:
- **Firewall/NetFlow:** one source touching many destination ports in a
  short window, mostly denied/RST — fan-out is the signal, not any
  single connection.
- **Host logs:** repeated failed connection attempts; SSH/FTP banners
  read without a following authentication attempt.
- **IDS:** Suricata/Snort `scan` rules and Zeek `conn.log` with many
  `S0`/`REJ` states from one originator.

Sigma-style detection idea (sketch, tune thresholds to your baseline):
```yaml
title: Possible TCP Port Scan - Many Distinct Destination Ports
logsource: {product: firewall}
detection:
  selection: {action: denied}
  condition: selection | count(dst_port) by src_ip > 20
  timeframe: 1m
level: medium
falsepositives: [vulnerability scanners, asset-discovery tools]
```

## Framework mapping
| Framework | Mapping |
|---|---|
| MITRE ATT&CK | T1046 Network Service Discovery (the technique this demonstrates, in a lab) |
| MITRE D3FEND | Network Traffic Analysis; port-scan fan-out detection |
| NIST CSF 2.0 | DE.CM-01 (networks monitored for adverse events) |

## Tests
```bash
pip install pytest && python -m pytest tests -q   # 19 tests
```
Covers port parsing, target classification, the public-target refusal,
banner sanitisation, control-plane exposure flags, and a real
localhost open/closed scan.

## Limitations
- IPv4 TCP connect only — no UDP, no SYN stealth, no OS fingerprinting
  (deliberately: this is a teaching/lab tool, not an Nmap replacement).
- `closed` vs `filtered` is platform-dependent; reported honestly.
- Banner read only works for speak-first services; nothing is ever sent.
- No asset inventory, scheduling, or alerting — pair with your SIEM.

## Author
Cyberjay — blue-team / detection-engineering portfolio.
