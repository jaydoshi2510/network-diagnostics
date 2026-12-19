"""Unit tests for network_diagnostics.

Every network-touching dependency (getaddrinfo, sockets, the ping
subprocess) is mocked, so the suite needs no real network access and
never sends a packet.
"""

import io
import json
import socket
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import MagicMock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import network_diagnostics as nd  # noqa: E402


# ---------------------------------------------------------------------------
# Host validation (also the shell-injection guard)
# ---------------------------------------------------------------------------

class TestValidateHost(unittest.TestCase):
    def test_accepts_hostnames_and_ips(self):
        for host in ("localhost", "example.com", "sub.domain.example.ca",
                     "host-1.example.com", "example.com.",
                     "127.0.0.1", "192.168.1.1", "::1", "2001:db8::1"):
            with self.subTest(host=host):
                self.assertEqual(nd.validate_host(host), host)

    def test_rejects_injection_and_garbage(self):
        bad = [
            "", "   ", "exa mple.com", "example.com; rm -rf /",
            "$(whoami).com", "`id`", "a|b.com", "a&&b.com", "a>b.com",
            "-oProxyCommand=evil", "--help", "-c", "under_score.com",
            ".example.com", "example..com", "exam ple", "a" * 64 + ".com",
            "host/name", "host:80", "user@host.com", None, 123,
        ]
        for host in bad:
            with self.subTest(host=host):
                with self.assertRaises(ValueError):
                    nd.validate_host(host)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Port parsing
# ---------------------------------------------------------------------------

class TestParsePorts(unittest.TestCase):
    def test_presets(self):
        self.assertEqual(nd.parse_ports(None), [22, 53, 80, 443, 3389])
        self.assertEqual(nd.parse_ports(None, "web"), [80, 443, 8080, 8443])
        with self.assertRaises(ValueError):
            nd.parse_ports(None, "nope")

    def test_list_and_range_deduped_and_sorted(self):
        self.assertEqual(nd.parse_ports("443,22,80,80"), [22, 80, 443])
        self.assertEqual(nd.parse_ports("8000-8002,22"), [22, 8000, 8001, 8002])

    def test_rejects_bad_specs(self):
        for spec in ("0", "65536", "abc", "80-", "-80", "9000-8000",
                     "22,,80", "", "1-65535", "22;80"):
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    nd.parse_ports(spec)

    def test_cap_is_enforced(self):
        spec = ",".join(str(p) for p in range(1, nd.MAX_PORTS + 2))
        with self.assertRaises(ValueError):
            nd.parse_ports(spec)


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

def fake_getaddrinfo(*_args, **_kwargs):
    return [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "",
         ("2606:2800:220:1:248:1893:25c8:1946", 0, 0, 0)),
    ]


class TestResolveDns(unittest.TestCase):
    def test_success_splits_and_dedupes(self):
        result = nd.resolve_dns("example.com", getaddrinfo=fake_getaddrinfo)
        self.assertTrue(result["ok"])
        self.assertEqual(result["ipv4"], ["93.184.216.34"])
        self.assertEqual(result["ipv6"], ["2606:2800:220:1:248:1893:25c8:1946"])
        self.assertIsNone(result["error"])

    def test_failure_is_reported_not_raised(self):
        def boom(*_a, **_k):
            raise socket.gaierror(-2, "Name or service not known")

        result = nd.resolve_dns("nope.invalid", getaddrinfo=boom)
        self.assertFalse(result["ok"])
        self.assertIn("DNS resolution failed", result["error"])
        self.assertEqual(result["ipv4"], [])

    def test_reverse_lookup(self):
        result = nd.resolve_dns(
            "example.com", reverse=True, getaddrinfo=fake_getaddrinfo,
            gethostbyaddr=lambda ip: ("example.com", [], [ip]))
        self.assertEqual(result["reverse"], "example.com")

    def test_reverse_failure_is_non_fatal(self):
        def boom(_ip):
            raise socket.herror(1, "Unknown host")

        result = nd.resolve_dns(
            "example.com", reverse=True, getaddrinfo=fake_getaddrinfo,
            gethostbyaddr=boom)
        self.assertTrue(result["ok"])
        self.assertIsNone(result["reverse"])
        self.assertIn("reverse_error", result)


# ---------------------------------------------------------------------------
# TCP port checking
# ---------------------------------------------------------------------------

def socket_factory_returning(connect_result, side_effect=None):
    def factory(*_args, **_kwargs):
        sock = MagicMock()
        if side_effect is not None:
            sock.connect_ex.side_effect = side_effect
        else:
            sock.connect_ex.return_value = connect_result
        return sock
    return factory


class TestCheckPort(unittest.TestCase):
    def test_open_port(self):
        result = nd.check_port("127.0.0.1", 443,
                               socket_factory=socket_factory_returning(0))
        self.assertEqual(result["state"], "open")
        self.assertEqual(result["service"], "https")
        self.assertIsNotNone(result["latency_ms"])

    def test_closed_port_reports_errno(self):
        result = nd.check_port("127.0.0.1", 22,
                               socket_factory=socket_factory_returning(111))
        self.assertEqual(result["state"], "closed")
        self.assertIn("refused", result["detail"].lower())

    def test_timeout(self):
        result = nd.check_port(
            "10.0.0.1", 80, timeout=0.5,
            socket_factory=socket_factory_returning(
                None, side_effect=socket.timeout("timed out")))
        self.assertEqual(result["state"], "timeout")

    def test_os_error(self):
        result = nd.check_port(
            "10.0.0.1", 80,
            socket_factory=socket_factory_returning(
                None, side_effect=OSError("network unreachable")))
        self.assertEqual(result["state"], "error")
        self.assertIn("unreachable", result["detail"])

    def test_socket_is_always_closed(self):
        sock = MagicMock()
        sock.connect_ex.return_value = 0
        nd.check_port("127.0.0.1", 80, socket_factory=lambda *a, **k: sock)
        sock.close.assert_called_once()
        sock.settimeout.assert_called_once()


# ---------------------------------------------------------------------------
# Ping parsing / execution
# ---------------------------------------------------------------------------

LINUX_PING = """PING 127.0.0.1 (127.0.0.1) 56(84) bytes of data.
64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=0.032 ms
64 bytes from 127.0.0.1: icmp_seq=2 ttl=64 time=0.045 ms
64 bytes from 127.0.0.1: icmp_seq=3 ttl=64 time=0.060 ms

--- 127.0.0.1 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2045ms
rtt min/avg/max/mdev = 0.032/0.045/0.060/0.012 ms
"""

LINUX_PING_LOSS = """PING 10.0.0.99 (10.0.0.99) 56(84) bytes of data.

--- 10.0.0.99 ping statistics ---
3 packets transmitted, 0 received, 100% packet loss, time 2049ms
"""

MACOS_PING = """PING example.com (93.184.216.34): 56 data bytes
64 bytes from 93.184.216.34: icmp_seq=0 ttl=55 time=12.345 ms

--- example.com ping statistics ---
3 packets transmitted, 3 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 11.000/12.345/13.000/0.500 ms
"""

WINDOWS_PING = """Pinging example.com [93.184.216.34] with 32 bytes of data:
Reply from 93.184.216.34: bytes=32 time=12ms TTL=55
Reply from 93.184.216.34: bytes=32 time<1ms TTL=55

Ping statistics for 93.184.216.34:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 0ms, Maximum = 12ms, Average = 3ms
"""


class TestParsePingOutput(unittest.TestCase):
    def test_linux(self):
        parsed = nd.parse_ping_output(LINUX_PING)
        self.assertEqual(parsed["transmitted"], 3)
        self.assertEqual(parsed["received"], 3)
        self.assertEqual(parsed["loss_percent"], 0.0)
        self.assertEqual(parsed["avg_ms"], 0.045)
        self.assertEqual(len(parsed["times_ms"]), 3)

    def test_linux_total_loss(self):
        parsed = nd.parse_ping_output(LINUX_PING_LOSS)
        self.assertEqual(parsed["received"], 0)
        self.assertEqual(parsed["loss_percent"], 100.0)
        self.assertIsNone(parsed["avg_ms"])

    def test_macos(self):
        parsed = nd.parse_ping_output(MACOS_PING)
        self.assertEqual(parsed["received"], 3)
        self.assertEqual(parsed["avg_ms"], 12.345)

    def test_windows(self):
        parsed = nd.parse_ping_output(WINDOWS_PING)
        self.assertEqual(parsed["transmitted"], 4)
        self.assertEqual(parsed["received"], 4)
        self.assertEqual(parsed["loss_percent"], 0.0)
        self.assertEqual(parsed["avg_ms"], 3.0)

    def test_garbage_yields_nones(self):
        parsed = nd.parse_ping_output("ping: unknown host")
        self.assertIsNone(parsed["transmitted"])
        self.assertIsNone(parsed["avg_ms"])


class TestRunPing(unittest.TestCase):
    def test_success_uses_argv_without_shell(self):
        runner = MagicMock(return_value=subprocess.CompletedProcess(
            args=[], returncode=0, stdout=LINUX_PING, stderr=""))
        result = nd.run_ping("127.0.0.1", runner=runner,
                             which=lambda _name: "/usr/bin/ping",
                             system="Linux")
        self.assertTrue(result["ok"])
        self.assertEqual(result["avg_ms"], 0.045)
        command, kwargs = runner.call_args[0][0], runner.call_args[1]
        self.assertEqual(command, ["ping", "-c", "3", "-W", "2", "127.0.0.1"])
        self.assertFalse(kwargs["shell"])

    def test_missing_binary_is_graceful(self):
        runner = MagicMock()
        result = nd.run_ping("127.0.0.1", runner=runner,
                             which=lambda _name: None)
        self.assertFalse(result["available"])
        self.assertFalse(result["ok"])
        self.assertIn("not found", result["error"])
        runner.assert_not_called()

    def test_injection_attempt_never_reaches_runner(self):
        runner = MagicMock()
        with self.assertRaises(ValueError):
            nd.run_ping("127.0.0.1; rm -rf /", runner=runner,
                        which=lambda _name: "/usr/bin/ping")
        runner.assert_not_called()

    def test_no_replies(self):
        runner = MagicMock(return_value=subprocess.CompletedProcess(
            args=[], returncode=1, stdout=LINUX_PING_LOSS, stderr=""))
        result = nd.run_ping("10.0.0.99", runner=runner,
                             which=lambda _name: "/usr/bin/ping")
        self.assertFalse(result["ok"])
        self.assertEqual(result["loss_percent"], 100.0)

    def test_runner_timeout(self):
        runner = MagicMock(side_effect=subprocess.TimeoutExpired("ping", 5))
        result = nd.run_ping("127.0.0.1", runner=runner,
                             which=lambda _name: "/usr/bin/ping")
        self.assertFalse(result["ok"])
        self.assertIn("timed out", result["error"])


# ---------------------------------------------------------------------------
# TCP latency fallback
# ---------------------------------------------------------------------------

class TestTcpLatency(unittest.TestCase):
    def test_measures_successful_connects(self):
        ticks = iter([0.0, 0.010, 1.0, 1.020, 2.0, 2.030])
        result = nd.tcp_latency(
            "127.0.0.1", port=443, attempts=3,
            socket_factory=socket_factory_returning(0),
            clock=lambda: next(ticks))
        self.assertTrue(result["ok"])
        self.assertEqual(result["successes"], 3)
        self.assertEqual(result["avg_ms"], 20.0)
        self.assertEqual(result["min_ms"], 10.0)
        self.assertEqual(result["max_ms"], 30.0)

    def test_all_connects_fail(self):
        result = nd.tcp_latency(
            "127.0.0.1", port=443, attempts=2,
            socket_factory=socket_factory_returning(111))
        self.assertFalse(result["ok"])
        self.assertEqual(result["successes"], 0)
        self.assertIsNone(result["avg_ms"])

    def test_measure_latency_falls_back_to_tcp(self):
        latency = nd.measure_latency(
            "example.com",
            ping_func=lambda host, **kw: {"ok": False, "error": "no ping"},
            tcp_func=lambda host, **kw: {"ok": True, "avg_ms": 5.0})
        self.assertTrue(latency["ok"])
        self.assertEqual(latency["source"], "tcp")

    def test_measure_latency_prefers_ping(self):
        tcp = MagicMock()
        latency = nd.measure_latency(
            "example.com",
            ping_func=lambda host, **kw: {"ok": True, "avg_ms": 1.0},
            tcp_func=tcp)
        self.assertEqual(latency["source"], "ping")
        tcp.assert_not_called()


# ---------------------------------------------------------------------------
# Combined report + exit codes
# ---------------------------------------------------------------------------

def fake_dns(ok=True):
    return lambda host, **kw: {
        "host": host, "ok": ok,
        "ipv4": ["127.0.0.1"] if ok else [], "ipv6": [],
        "reverse": None, "error": None if ok else "DNS resolution failed",
    }


def fake_ports(open_ports):
    def _check(host, ports, timeout=2.0):
        return [{"port": p, "service": None,
                 "state": "open" if p in open_ports else "closed",
                 "detail": "", "latency_ms": 1.0 if p in open_ports else None}
                for p in ports]
    return _check


def fake_latency(ok=True):
    return lambda host, **kw: {"ok": ok, "source": "ping" if ok else None,
                               "ping": {"ok": ok}, "tcp": None}


class TestBuildReport(unittest.TestCase):
    def test_healthy_host_exits_zero(self):
        report = nd.build_report(
            "localhost", [22, 80], dns_func=fake_dns(True),
            ports_func=fake_ports({80}), latency_func=fake_latency(True))
        self.assertTrue(report["ok"])
        self.assertEqual(report["exit_code"], nd.EXIT_OK)
        self.assertEqual(report["open_ports"], [80])
        self.assertEqual(report["issues"], [])

    def test_dns_failure_exits_one(self):
        report = nd.build_report(
            "nope.invalid", [80], dns_func=fake_dns(False),
            ports_func=fake_ports({80}), latency_func=fake_latency(True))
        self.assertFalse(report["ok"])
        self.assertEqual(report["exit_code"], nd.EXIT_ISSUES)
        self.assertTrue(any("DNS" in i for i in report["issues"]))

    def test_no_open_ports_exits_one(self):
        report = nd.build_report(
            "localhost", [22, 80], dns_func=fake_dns(True),
            ports_func=fake_ports(set()), latency_func=fake_latency(True))
        self.assertEqual(report["exit_code"], nd.EXIT_ISSUES)
        self.assertTrue(any("none of" in i for i in report["issues"]))

    def test_unreachable_host_exits_one(self):
        report = nd.build_report(
            "localhost", [80], dns_func=fake_dns(True),
            ports_func=fake_ports({80}), latency_func=fake_latency(False))
        self.assertEqual(report["exit_code"], nd.EXIT_ISSUES)

    def test_tcp_latency_uses_an_open_port(self):
        seen = {}

        def latency(host, tcp_port=443, **kw):
            seen["tcp_port"] = tcp_port
            return {"ok": True, "source": "tcp", "ping": None, "tcp": None}

        nd.build_report("localhost", [22, 8080], dns_func=fake_dns(True),
                        ports_func=fake_ports({8080}), latency_func=latency)
        self.assertEqual(seen["tcp_port"], 8080)

    def test_report_is_json_serialisable(self):
        report = nd.build_report(
            "localhost", [80], dns_func=fake_dns(True),
            ports_func=fake_ports({80}), latency_func=fake_latency(True))
        json.dumps(report)  # must not raise


# ---------------------------------------------------------------------------
# CLI (main) with injected fakes
# ---------------------------------------------------------------------------

class TestMain(unittest.TestCase):
    def run_main(self, argv, deps=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = nd.main(argv, deps=deps)
        return code, out.getvalue(), err.getvalue()

    def healthy_deps(self):
        return {"dns_func": fake_dns(True), "ports_func": fake_ports({80}),
                "latency_func": fake_latency(True)}

    def test_check_json_exit_zero(self):
        code, out, _ = self.run_main(
            ["check", "localhost", "--ports", "80", "--json"],
            deps=self.healthy_deps())
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["open_ports"], [80])

    def test_check_text_reports_issues_exit_one(self):
        deps = {"dns_func": fake_dns(False), "ports_func": fake_ports(set()),
                "latency_func": fake_latency(False)}
        code, out, _ = self.run_main(["check", "nope.invalid"], deps=deps)
        self.assertEqual(code, 1)
        self.assertIn("ISSUES FOUND", out)

    def test_invalid_host_is_usage_error(self):
        code, _out, err = self.run_main(["check", "bad;host"],
                                        deps=self.healthy_deps())
        self.assertEqual(code, nd.EXIT_USAGE)
        self.assertIn("error:", err)

    def test_invalid_ports_is_usage_error(self):
        code, _out, _err = self.run_main(
            ["ports", "localhost", "--ports", "1-65535"],
            deps=self.healthy_deps())
        self.assertEqual(code, nd.EXIT_USAGE)

    def test_dns_subcommand_exit_codes(self):
        code, out, _ = self.run_main(["dns", "localhost"],
                                     deps={"dns_func": fake_dns(True)})
        self.assertEqual(code, 0)
        self.assertIn("127.0.0.1", out)
        code, _out, _err = self.run_main(["dns", "nope.invalid"],
                                         deps={"dns_func": fake_dns(False)})
        self.assertEqual(code, 1)

    def test_ports_subcommand_exit_codes(self):
        code, _o, _e = self.run_main(
            ["ports", "localhost", "--ports", "80"],
            deps={"ports_func": fake_ports({80})})
        self.assertEqual(code, 0)
        code, _o, _e = self.run_main(
            ["ports", "localhost", "--ports", "22"],
            deps={"ports_func": fake_ports(set())})
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
