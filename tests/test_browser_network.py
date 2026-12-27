"""Offline regression tests for the disposable Firefox network probe.

All hosts and IPs below are literal parser fixtures. Socket creation, DNS lookups
and launching applications are disabled, including during module import.
"""
import hashlib
import importlib.util
import io
import ipaddress
import json
from pathlib import Path
import re
import socket
import subprocess
import threading
import unittest
from unittest.mock import Mock, patch

SOURCE = Path(__file__).resolve().parents[1] / "claude-safety-check/scripts/probe/browser_network.py"
V4 = "1.1.1.1"
V6 = "2606:4700:4700::1111"
TOKEN = "test-987abc"
HOSTS = ("api.ip.sb", "api-ipv4.ip.sb", "api-ipv6.ip.sb")


def setUpModule():
    global probe
    for owner, name in ((socket, "socket"), (socket, "getaddrinfo"), (subprocess, "Popen")):
        guard = patch.object(owner, name, side_effect=AssertionError("offline tests only"))
        guard.start()
        unittest.addModuleCleanup(guard.stop)
    spec = importlib.util.spec_from_file_location("browser_network", SOURCE)
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)


class Address(unittest.TestCase):
    def test_exact_sanitized_result(self):
        for raw, family in ((V4, 4), (V6, 6)):
            expected = hashlib.sha256(ipaddress.ip_address(raw).packed).hexdigest()
            with self.subTest(family=family):
                parsed = probe.parse_ip(raw)
                self.assertEqual(parsed, {"family": family, "country": "", "fingerprint": expected})
                self.assertRegex(parsed["fingerprint"], r"^[0-9a-f]{64}$")
                detailed = probe.parse_ip({"ip": raw, "country_code": "US", "city": "PRIVATE",
                                           "hostname": "fixture.invalid"}, family)
                self.assertEqual(detailed, {**parsed, "country": "US"})
                self.assertNotIn(raw, json.dumps(detailed))

    def test_family_mismatch(self):
        self.assertIsNone(probe.parse_ip(V4, 6))
        self.assertIsNone(probe.parse_ip({"ip": V6, "country_code": "US"}, 4))

    def test_equivalent_ipv6_has_same_fingerprint(self):
        full = "2606:4700:4700:0000:0000:0000:0000:1111"
        self.assertEqual(probe.parse_ip(full), probe.parse_ip(V6))

    def test_nonpublic_and_special_ranges(self):
        for raw in ("127.0.0.1", "0.0.0.0", "10.0.0.1", "100.64.0.1", "172.17.1.2",
                    "169.254.1.2", "192.168.0.1", "198.18.0.1", "192.0.2.1", "198.51.100.1",
                    "203.0.113.1", "224.0.0.1", "255.255.255.255", "::", "::1", "fe80::a",
                    "ff02::1", "fd00::1", "2001:db8::1", "2002:101:101::1", "::ffff:1.1.1.1"):
            with self.subTest(raw=raw):
                self.assertIsNone(probe.parse_ip(raw))

    def test_malformed_inputs(self):
        for value in (None, True, 1234, [], {}, {"ip": [V4]}, {"ip": None}, "", "1.2.3",
                      "01.1.1.1", "not an address", V4 + ":443", V6 + "%zone", "[" + V6 + "]",
                      V4 + "\n", "1" * 10000):
            with self.subTest(value=str(value)[:20]):
                self.assertIsNone(probe.parse_ip(value))

    def test_invalid_country_codes(self):
        for code in (None, 123, {}, [], "ABC", "U1", "XX", "ZZ", "EU", "UN", "US\n"):
            with self.subTest(code=code):
                self.assertIsNone(probe.parse_ip({"ip": V4, "country_code": code}))


def dns(ip, country_code):
    return {"type": "dns", "ip": ip, "country_code": country_code,
            "country_name": "DO NOT REPORT", "asn": "PRIVATE"}


class Resolvers(unittest.TestCase):
    def test_aggregate_and_minimize(self):
        rows = [{"type": "ip", "ip": "9.9.9.9", "country_code": "FR"},
                dns(V4, "US"), dns(V6, "ca"), dns("8.8.8.8", "US"),
                {"type": "conclusion", "ip": "PRIVATE"}]
        self.assertEqual(probe.parse_resolvers(rows),
                         {"count": 3, "countries": ["CA", "US"], "unlocated": 0})

    def test_count_distinct_resolvers(self):
        rows = [dns(V4, "US"), dns(V4, "US"), dns(V6, "US"),
                dns("2606:4700:4700:0000:0000:0000:0000:1111", "US")]
        self.assertEqual(probe.parse_resolvers(rows),
                         {"count": 2, "countries": ["US"], "unlocated": 0})

    def test_disagreement_on_one_resolver_invalidates_result(self):
        self.assertIsNone(probe.parse_resolvers([dns(V4, "US"), dns(V4, "CA")]))
        self.assertIsNone(probe.parse_resolvers([dns(V4, ""), dns(V4, "US")]))
        rows = [{"type": "dns", "ip": V4, "country_name": "United States"}]
        self.assertEqual(probe.parse_resolvers(rows),
                         {"count": 1, "countries": ["US"], "unlocated": 0})

    def test_unknown_country_never_implies_match(self):
        rows = [dns(V4, "US"), dns("8.8.8.8", "XX"), dns("9.9.9.9", "United States"),
                dns("8.8.4.4", "ß"), {"type": "dns", "ip": V6}]
        self.assertEqual(probe.parse_resolvers(rows),
                         {"count": 5, "countries": ["US"], "unlocated": 4})

    def test_invalid_or_absent_resolver_data(self):
        for rows in (None, False, {}, "PRIVATE", [], [{"type": "conclusion"}],
                     [{"type": "ip", "ip": V4}], [None], [{"type": "dns"}], [dns({"ip": V4}, "US")],
                     [dns(V4, "US"), {"type": "unexpected"}],
                     [dns(V4, "US"), dns("127.0.0.1", "US")], [dns(V4, "US")] * 257):
            with self.subTest(rows=str(rows)[:40]):
                self.assertIsNone(probe.parse_resolvers(rows))

    def test_ticket_and_lookup_use_only_configured_loopback_proxy(self):
        with patch.object(probe.ssl, "create_default_context") as tls, \
             patch.object(probe.http.client, "HTTPSConnection") as factory:
            con = factory.return_value
            response = con.getresponse.return_value
            response.status = 200
            response.read.side_effect = [TOKEN.encode(), json.dumps([dns(V4, "US")]).encode()]
            self.assertEqual(probe.dns_service(17001), TOKEN)
            self.assertEqual(con.request.call_args.args, ("GET", "/id"))
            self.assertEqual(probe.dns_service(17001, TOKEN),
                             {"count": 1, "countries": ["US"], "unlocated": 0})
            self.assertEqual(con.request.call_args.args, ("GET", f"/dnsleak/test/{TOKEN}?json=2"))
            self.assertEqual(factory.call_count, 2)
            for call in factory.call_args_list:
                self.assertEqual(call.args, ("127.0.0.1", 17001))
                self.assertIs(call.kwargs["context"], tls.return_value)
            self.assertEqual(con.set_tunnel.call_count, 2)
            for call in con.set_tunnel.call_args_list:
                self.assertEqual(call.args, ("bash.ws", 443))
            self.assertEqual(con.close.call_count, 2)

    def test_invalid_ticket_cannot_construct_lookup(self):
        with patch.object(probe.http.client, "HTTPSConnection") as factory:
            self.assertIsNone(probe.dns_service(17001, "../invalid"))
            factory.assert_not_called()


class SafeDestinations(unittest.TestCase):
    def test_disposable_homepage_is_always_blank(self):
        template = (SOURCE.parents[2] / "assets/firefox/user.js").read_text(encoding="utf-8-sig")
        for url in ("https://claude.ai/", "https://ip.net.coffee/claude/", "https://new.invalid/path?x=1"):
            with self.subTest(url=url):
                original = re.sub(r'(?m)^user_pref\("browser\.startup\.homepage", .*$',
                                  f'  user_pref ( "browser.startup.homepage" , "{url}" ); ', template)
                self.assertIn(url, original)
                prefs = probe.disposable_prefs(original, 10500)
                self.assertNotIn("://", prefs)
                self.assertEqual(prefs.count('user_pref("browser.startup.homepage", "about:blank");'), 1)
                self.assertEqual(prefs.count('user_pref("browser.startup.page", '), 1)
                self.assertIn('user_pref("browser.startup.page", 0);', prefs)
                self.assertEqual(prefs.count('_port", 10500);'), 2)
                for expected in ('"network.proxy.failover_direct", false', '"network.dns.disabled", true',
                                 '"media.peerconnection.enabled", false'):
                    self.assertIn(expected, prefs)

    def test_reject_missing_conflicting_or_unsafe_startup(self):
        template = (SOURCE.parents[2] / "assets/firefox/user.js").read_text(encoding="utf-8-sig")
        home = next(line for line in template.splitlines() if '"browser.startup.homepage"' in line)
        for bad in ("", home + "\n" + home, home + " " + home,
                    'user_pref("browser.startup.homepage_override.mstone", "ignore");',
                    'user_pref("browser.startup.homepage", false);',
                    home + '\nuser_pref("browser.startup.page", 1);',
                    home + '\nuser_pref("other.url", "https://other.invalid");',
                    home + '\n' + r'user_pref("browser.startup.homep\u0061ge", "about:home");'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                probe.disposable_prefs(template.replace(home, bad), 19551)
        for key in ("browser.startup.page", "network.proxy.http_port", "network.proxy.ssl_port"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                probe.disposable_prefs(template.replace(key, key + ".other"), 19551)

    def test_only_fixed_ip_sites(self):
        for host in HOSTS:
            self.assertIs(probe.allowed_host(host, None), True)
            self.assertIs(probe.allowed_host(host, TOKEN), True)
        for host in ("ip.sb", "api.ip.sb.", "api.ip.sb:443", "api.ip.sb.invalid", "api.ip.sb@other",
                     "api.ip.sb\n", "api.ip.sb/path", "bash.ws", "1.bash.ws", "localhost", V4, "::1"):
            with self.subTest(host=host):
                self.assertIs(probe.allowed_host(host, TOKEN), False)

    def test_per_ticket_dns_targets(self):
        for n in (1, 2, 3):
            host = f"{n}.{TOKEN}.bash.ws"
            self.assertIs(probe.allowed_host(host, TOKEN), True)
            self.assertIs(probe.allowed_host(host, None), False)
            self.assertIs(probe.allowed_host(host, "other-ticket"), False)
        for host in (f"0.{TOKEN}.bash.ws", f"4.{TOKEN}.bash.ws", f"01.{TOKEN}.bash.ws",
                     f"{TOKEN}.bash.ws", f"1.{TOKEN}.bash.ws.invalid", f"1.{TOKEN}.bash.ws:443"):
            self.assertIs(probe.allowed_host(host, TOKEN), False)

    def test_invalid_ticket(self):
        for token in ("", "-id", "id-", "a" * 64, "a.b", "a*b", "a/b", "a b", "a_b", "a\nb", "测试"):
            with self.subTest(token=token):
                self.assertIs(probe.allowed_host(f"2.{token}.bash.ws", token), False)


class LocalHandler(unittest.TestCase):
    def setUp(self):
        self.req = Mock()
        self.req.valid.return_value = True
        self.srv = self.req.server
        self.srv.done = threading.Event()
        self.srv.mutex = threading.Lock()
        self.srv.online = True
        self.srv.ticket = TOKEN
        self.srv.server_port = 19991
        self.srv.attempts = {}
        self.srv.connected = set()
        self.srv.result = {}

    def test_connect_rejected_before_socket_creation(self):
        for online, target in ((False, "api.ip.sb:443"), (True, "api.ip.sb:80"),
                               (True, "other.invalid:443"), (True, "api.ip.sb:443:443")):
            self.srv.online = online
            self.req.path = target
            self.req.send_error.reset_mock()
            probe.Handler.do_CONNECT(self.req)
            self.req.send_error.assert_called_once_with(403)
        self.assertEqual(self.srv.attempts, {})

    def test_no_cors_dns_fetch_allows_required_redirect_mode(self):
        self.assertIn(b"mode:opaque?'no-cors':'cors'", probe.PAGE)
        self.assertIn(b"redirect:opaque?'follow':'error'", probe.PAGE)
        self.assertIn(b"credentials:'omit'", probe.PAGE)
        self.assertIn(b"if(online && !result.rtc)", probe.PAGE)

    def post(self, rtc):
        body = json.dumps({"rtc": rtc, "browser": V4, "v4": V4, "v6": V6}).encode()
        self.req.headers = {"Origin": "http://127.0.0.1:19991", "Content-Length": str(len(body))}
        self.req.rfile = io.BytesIO(body)
        probe.Handler.do_POST(self.req)

    def test_ignore_unobserved_endpoints_and_replayed_results(self):
        self.srv.connected.add("api-ipv4.ip.sb")
        self.post(False)
        self.assertEqual(self.srv.result, {"rtc": False, "v4": probe.parse_ip(V4)})
        self.post(True)
        self.req.send_error.assert_called_once_with(403)
        self.assertEqual(self.srv.result, {"rtc": False, "v4": probe.parse_ip(V4)})

    def test_offline_or_active_webrtc_excludes_addresses(self):
        for online, rtc in ((False, False), (True, True)):
            self.srv.done.clear()
            self.srv.online = online
            self.srv.connected = set(HOSTS)
            self.post(rtc)
            self.assertEqual(self.srv.result, {"rtc": rtc})


if __name__ == "__main__":
    unittest.main()
