# Network Diagnostics

A small command-line tool for the first questions in almost every
"the site / server / printer is down" ticket: **Does the name resolve?
Is the port actually open? Does the host respond, and how fast?**

It answers those three questions in one combined report — or
individually — using only the Python standard library, and returns
script-friendly exit codes and optional JSON so it can be dropped into
a shell script or a monitoring check.

Built by [Jay Doshi](https://github.com/jaydoshi2510) (Kitchener, ON)
as a portfolio project for IT support / application support roles.

> **Responsible use:** only run port checks against systems you own or
> have explicit permission to test. Port checking other people's
> systems can violate their acceptable-use policies and, in some
> places, the law. This tool deliberately caps a single run at 256
> ports and checks them sequentially — it is a diagnostics helper for
> your own hosts, not a scanner.

## Features

- **`dns`** — resolves a hostname to its IPv4 (A) and IPv6 (AAAA)
  addresses via `socket.getaddrinfo`, with optional reverse (PTR)
  lookup (`--reverse`).
- **`ports`** — TCP connect checks (`connect_ex` with a timeout)
  reporting each port as `open`, `closed`, `timeout`, or `error`,
  with the OS error text (e.g. "Connection refused") and connect
  latency for open ports. Named presets (`common` = 22/53/80/443/3389,
  `web`, `remote`, `mail`) or a custom list/range such as
  `22,80,8000-8002`, capped at 256 ports per run.
- **`ping`** — runs the system `ping` binary safely (validated host,
  argv list, `shell=False` — no shell injection), parses packet loss
  and average latency from Linux, macOS, and Windows output formats,
  and falls back to timing TCP connections when ping is unavailable,
  blocked, or gets no replies. That fallback matters on networks and
  hosts where ICMP is filtered but the service is up.
- **`check`** — the combined report: DNS + ports + latency, a plain
  list of any issues found, and an exit code.
- **`--json`** on every subcommand for machine-readable output.
- **Exit codes:** `0` healthy/success, `1` the check ran and found a
  problem, `2` usage error (invalid host, bad port list, …).

## Tech

- Python 3.10+ — **standard library only**, nothing to `pip install`
  (`socket`, `subprocess`, `argparse`, `json`, `ipaddress`, `re`).
- `unittest` test suite (41 tests) with mocked sockets, DNS, and
  subprocess — no real network access needed to run the tests.

## Setup

```bash
git clone https://github.com/jaydoshi2510/network-diagnostics.git
cd network-diagnostics
python3 --version   # 3.10 or newer
```

That's it — no dependencies.

## Usage

```bash
python3 network_diagnostics.py dns   <host> [--reverse] [--json]
python3 network_diagnostics.py ports <host> [--ports 22,80,443 | --preset web] [--timeout 2] [--json]
python3 network_diagnostics.py ping  <host> [--count 3] [--tcp-port 443] [--json]
python3 network_diagnostics.py check <host> [--ports ... | --preset ...] [--count 3] [--json]
python3 network_diagnostics.py --help
```

### Real output

Captured locally against `127.0.0.1`, with a throwaway
`python3 -m http.server 8765` listening on port 8765 (and nothing on
SSH port 22). Note the latency section: the sandbox this was captured
in does not permit ICMP sockets, so `ping` failed and the tool fell
back to TCP connect timing automatically — exactly the situation the
fallback exists for. On a typical machine the ping line shows replies,
loss, and average round-trip time instead.

```console
$ python3 network_diagnostics.py dns localhost
DNS: localhost
  IPv4 (A): 127.0.0.1
  IPv6 (AAAA): ::1
```

```console
$ python3 network_diagnostics.py check 127.0.0.1 --ports 22,8765
Network check: 127.0.0.1

DNS: 127.0.0.1
  IPv4 (A): 127.0.0.1

TCP ports on 127.0.0.1:
     22 (ssh)       closed  Connection refused
   8765             open    connection accepted [0.12 ms]

Latency:
  ping: unavailable/failed - ping: socket: Operation not permitted
  tcp connect (port 8765): 3/3 succeeded, avg 0.05 ms (min 0.02 ms, max 0.11 ms)

Result: OK - host resolves, a checked port is open, and latency is measurable.
```

The same check with `--json` (exit code `0`) emits the full report —
`host`, `ok`, `exit_code`, `issues`, `dns`, `ports`, `open_ports`,
and `latency` — for use in scripts. Invalid input is rejected before
anything runs, with exit code `2`:

```console
$ python3 network_diagnostics.py check "127.0.0.1; rm -rf /"
error: invalid host name: '127.0.0.1; rm -rf /'
```

### How "healthy" is decided

`check` exits `0` only when all three hold: DNS resolves, at least one
checked port accepts a connection, and latency is measurable (a ping
reply or a successful TCP connect). Otherwise it exits `1` and lists
each issue, e.g. a DNS failure, no open ports among those checked, or
a host that responds to neither ping nor TCP.

## Running the tests

```bash
python3 -m unittest discover -s tests -v
```

All 41 tests pass with no network access: DNS success/failure and
reverse lookup, port open/closed/timeout/error, ping output parsing
(Linux/macOS/Windows samples), host-validation and shell-injection
rejection, port-list parsing and the 256-port cap, the TCP latency
fallback, and the report/exit-code logic are all exercised through
injected fakes and `unittest.mock`.

## Project structure

```
network-diagnostics/
├── network_diagnostics.py          # the whole tool: core logic + CLI
├── tests/
│   └── test_network_diagnostics.py # mocked unit tests (no network)
├── README.md
├── LICENSE                         # MIT
└── .gitignore
```

The core functions (`resolve_dns`, `check_port`, `run_ping`,
`tcp_latency`, `build_report`, …) take their network-touching
dependencies as parameters — `getaddrinfo`, `socket_factory`,
`runner`, `which`, `clock` — which is what makes them unit-testable
without sockets or subprocesses.

## What this demonstrates

Honestly scoped: this is a small, single-file portfolio tool, not a
replacement for `nmap`, `dig`, or a monitoring platform. What it does
show, in code a reviewer can read end to end:

- **Support-style problem decomposition** — splitting "it's down"
  into name resolution vs. port reachability vs. responsiveness, the
  same order I'd work a ticket in.
- **Safe subprocess use** — strict host validation, argv lists,
  `shell=False`, timeouts, and graceful handling when the `ping`
  binary is missing or ICMP is blocked.
- **Defensive input handling** — hostname/IP validation, port
  list/range parsing with a hard cap, and clear usage errors.
- **Testable design** — dependency injection plus mocked unit tests
  covering failure paths (timeouts, refused connections, total packet
  loss), not just the happy path.
- **Script-friendly CLI design** — subcommands, `--json`, and
  documented exit codes.

## Future improvements

- Check ports concurrently (bounded thread pool) so large lists with
  several timeouts finish faster.
- TLS certificate check for HTTPS ports (expiry date, hostname match).
- Optional HTTP status check (`--http`) to confirm the service behind
  an open port actually responds.
- `--watch` mode that repeats the check and reports state changes.
- Package it (`pyproject.toml`) so it installs as a `netdiag` command.

## License

MIT — see [LICENSE](LICENSE). © 2026 Jay Doshi.
