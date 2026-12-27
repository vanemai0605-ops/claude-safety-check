"""Offline control-flow tests. No browser, sockets, ETW, Tk, or installed proxy."""
import ctypes
import errno
import http.server
import importlib.util
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from unittest.mock import MagicMock, Mock, patch

PROBE = Path(__file__).resolve().parents[1] / "claude-safety-check/scripts/probe"
STEPS = {"before": "response", "down_site": "failed", "down_dns": "failed", "after": "response"}


def load(name):
    spec = importlib.util.spec_from_file_location(name, PROBE / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Fixture(unittest.TestCase):
    def stub(self, patcher):
        # TestCase.enterContext is unavailable on the guide's minimum Python 3.10.
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def setUp(self):
        # Replace imports with inert objects before running either entry point.
        self.temp = Path(tempfile.gettempdir()) / ("ClaudeSafeProbe-" + uuid.uuid4().hex)
        self.temp.mkdir()
        self.addCleanup(self.clean)
        self.exe = self.temp / "firefox.exe"
        self.exe.touch()
        self.settings(18451)
        self.tk = MagicMock()
        self.tk.Label.side_effect = lambda *a, **kw: MagicMock()
        self.stub(patch.dict(sys.modules, tkinter=self.tk))
        self.stub(patch.object(sys, "argv", ["test", str(self.temp)]))
        self.kernel = self.stub(patch.object(ctypes, "WinDLL", create=True)).return_value
        self.thread = self.stub(patch.object(threading, "Thread"))
        self.socket = self.stub(patch.object(socket, "socket"))
        self.server = self.stub(patch.object(http.server, "ThreadingHTTPServer"))
        self.process = self.stub(patch.object(subprocess, "Popen"))
        self.stub(patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True))
        self.g = load("guide_digilink_test")
        self.p = self.g.p
        self.g.time = self.p.time = MagicMock()
        self.g.time.monotonic.return_value = 1
        self.g.shutdown = MagicMock()
        self.g.shutdown.is_set.return_value = False
        self.g.shutdown.wait.return_value = False
        self.g.started = Mock()
        self.g.started.wait.return_value = True
        self.g.end_time = 100
        self.http = Mock()
        self.http.sequence_lock = threading.Lock()
        self.http.sequence = 0
        self.http.requests = [["start"], ["ready", "before"], ["result", "before"]]
        self.http.server_port = 12001
        self.http.steps = [("before", "example.com")]

    def clean(self):
        for file in self.temp.iterdir():
            if file.is_file():
                file.unlink()
        self.temp.rmdir()

    def settings(self, port, exe=None):
        (self.temp / "settings.json").write_text(
            json.dumps({"firefox": str(exe or self.exe), "port": port}), encoding="utf-8")

    def test_binding(self):
        self.assertEqual(self.p.PREF.count('_port", 18451);'), 2)
        s = self.socket.return_value.__enter__.return_value
        s.connect_ex.side_effect = [0, 10061, errno.ECONNREFUSED]
        self.assertIs(self.g.listening(), True)
        self.assertIs(self.g.listening(), False)
        self.assertIs(self.g.listening(), False)
        s.connect_ex.assert_called_with(("127.0.0.1", 18451))
        s.settimeout.assert_called_with(2.5)

    def test_timeout_access_denied_and_socket_errors_inconclusive(self):
        s = self.socket.return_value.__enter__.return_value
        errors = [10060, 10013, 10035, errno.ETIMEDOUT, errno.EACCES, errno.EWOULDBLOCK,
                  errno.EHOSTUNREACH, -1, TimeoutError(), OSError("private")]
        s.connect_ex.side_effect = errors
        for error in errors:
            with self.subTest(error=error):
                self.assertIsNone(self.g.listening())
        self.socket.side_effect = PermissionError("private")
        self.assertIsNone(self.g.listening())
        self.assertNotIn("private", str(self.p.result))

    def test_bad_bindings(self):
        for port in (0, -1, True, 65536, "7892", None, 3.5):
            with self.subTest(port=port), self.assertRaises(ValueError):
                self.settings(port)
                load("verify_firefox_disconnect")
        for exe in ("firefox.exe", self.temp / "settings.json", self.temp / "missing/firefox.exe"):
            with self.subTest(exe=exe), self.assertRaises(ValueError):
                self.settings(7892, exe)
                load("verify_firefox_disconnect")
        self.process.assert_not_called()

    def test_wrong_directory(self):
        with patch.object(sys, "argv", ["test", str(self.temp.parent)]), self.assertRaises(ValueError):
            load("verify_firefox_disconnect")

    def test_blank_homepage_and_ambiguous_template_stop_before_launch(self):
        template = self.p.template.read_text(encoding="utf-8-sig")
        home = next(line for line in template.splitlines() if '"browser.startup.homepage"' in line)
        original = Path.read_text
        def read_text(path, *args, **kwargs):
            if path == self.p.template:
                return replacement
            return original(path, *args, **kwargs)
        with patch.object(Path, "read_text", read_text):
            for url in ("https://claude.ai/", "https://ip.net.coffee/claude/"):
                replacement = template.replace(home, f'user_pref("browser.startup.homepage", "{url}");')
                with self.subTest(url=url):
                    worker = load("verify_firefox_disconnect")
                    self.assertNotIn("://", worker.PREF)
                    self.assertIn('user_pref("browser.startup.homepage", "about:blank");', worker.PREF)
            for replacement in (template.replace(home, ""), template + "\n" + home):
                with self.assertRaises(ValueError):
                    load("verify_firefox_disconnect")
        self.process.assert_not_called()
        self.socket.assert_not_called()

    def test_dns_control_is_cache_only(self):
        self.kernel.DnsQuery_W.return_value = 9501
        self.p.dns_control()
        args = self.kernel.DnsQuery_W.call_args.args
        self.assertEqual(args[0].value, self.p.test_names[0])
        self.assertEqual(args[2], 0x10)
        self.assertEqual(self.p.result["cacheControlCode"], 9501)
        self.socket.assert_not_called()

    def test_disposable_browser_cancel_and_teardown(self):
        proc = self.process.return_value
        proc.pid, proc.poll.return_value = 100, None
        srv = self.server.return_value.__enter__.return_value
        srv.server_port = 15321
        prefs = []
        def launch(args, **kw):
            prefs.append(Path(args[args.index("-profile") + 1], "user.js").read_text(encoding="utf-8"))
            return proc
        self.process.side_effect = launch
        self.g.stop("closed-by-user")
        with self.assertRaises(RuntimeError):
            self.p.run("live", [("before", "example.com")])
        self.server.assert_called_once_with(("127.0.0.1", 0), self.p.Page)
        args = self.process.call_args.args[0]
        self.assertEqual(args[0], str(self.exe))
        self.assertIn("-no-remote", args)
        self.assertTrue(args[-1].startswith("http://127.0.0.1:15321/"))
        self.assertNotIn("://", prefs[0])
        self.assertIn('user_pref("browser.startup.homepage", "about:blank");', prefs[0])
        self.assertEqual(prefs[0].count('user_pref("browser.startup.page", '), 1)
        self.assertIn('user_pref("browser.startup.page", 0);', prefs[0])
        self.assertFalse(Path(args[args.index("-profile") + 1]).exists())
        proc.terminate.assert_called_once()
        srv.shutdown.assert_called_once()

    def request(self, path, host="127.0.0.1:12001"):
        req = Mock()
        req.wfile = io.BytesIO()
        req.path, req.headers = path, {"Host": host}
        req.server = self.http
        self.p.Page.do_GET(req)
        return req

    def test_local_page_controls(self):
        prefix = "/" + self.p.tag + "/"
        for path, host in [(prefix+"start", "other:12001"), ("/wrong/start", "127.0.0.1:12001")]:
            with self.subTest(path=path):
                self.request(path, host).send_error.assert_called()
        html = self.request(prefix+"start").wfile.getvalue()
        self.assertIn(b"credentials:'omit'", html)
        # Fetch requires follow for cross-origin no-cors. A manual redirect
        # here yields a network error even before sending the baseline.
        self.assertIn(b"mode:'no-cors',redirect:'follow'", html)
        self.assertIn(b"r.type==='opaque'", html)
        self.assertNotIn(b"claude.ai", html)
        self.p.before_step = lambda step: False
        self.request(prefix+"ready/before").send_error.assert_called()
        self.assertEqual(self.p.result["steps"], {})

    def test_duplicate_refresh_cancels(self):
        url = "/" + self.p.tag + "/start"
        self.request(url).send_response.assert_called_with(200)
        self.request(url).send_error.assert_called_with(409)
        self.assertEqual(self.p.result["cancel"], "invalid-step-order")

    def test_unsolicited_result_rejected(self):
        self.request("/" + self.p.tag + "/result/before/response").send_error.assert_called_with(409)
        self.assertEqual(self.p.result["steps"], {})
        self.assertEqual(self.p.result["cancel"], "invalid-step-order")

    def test_duplicate_result_cannot_replace_outcome(self):
        prefix = "/" + self.p.tag + "/"
        for path in ("start", "ready/before", "result/before/failed"):
            self.request(prefix + path).send_response.assert_called_with(200)
        self.request(prefix + "result/before/response").send_error.assert_called_with(409)
        self.assertEqual(self.p.result["steps"], {"before": "failed"})
        self.assertEqual(self.p.result["cancel"], "invalid-step-order")

    def test_start_close_and_refresh(self):
        self.g.started.set.assert_not_called()
        self.g.start()
        self.g.started.set.assert_called_once()
        self.g.status("old", "old detail")
        self.g.status("latest", "new detail")
        self.g.tick()
        self.assertEqual(self.g.title.configure.call_args.kwargs["text"], "latest")
        self.assertEqual(self.g.desc.configure.call_args.kwargs["text"], "new detail")
        self.g.close()
        self.g.shutdown.set.assert_called_once()
        self.assertEqual(self.p.result["cancel"], "closed-by-user")
        self.assertFalse(self.g.before("before"))
        self.g.root.destroy.assert_not_called()
        self.g.completed.set()
        self.g.listening = Mock(return_value=False)
        self.g.tick()
        self.assertEqual(self.g.button.configure.call_args.kwargs["command"], self.g.close)
        self.g.root.after.assert_called_with(60000, self.g.root.destroy)
        self.g.close()
        self.g.root.destroy.assert_called_once()

    def test_down_requires_live_baseline(self):
        self.p.result["steps"]["before"] = "timeout"
        self.assertFalse(self.g.before("down_site"))
        self.assertEqual(self.p.result["cancel"], "baseline")
        self.socket.assert_not_called()

    def test_transient_close_not_enough(self):
        self.p.result["steps"]["before"] = "response"
        self.g.listening = Mock(side_effect=[False, True])
        self.g.time.monotonic.side_effect = [1, 2, 60]
        self.assertFalse(self.g.before("down_site"))
        self.assertEqual(self.p.result["cancel"], "no-confirmed-port-closure")
        self.assertFalse(self.p.result.get("actualPortClosed"))

    def test_unknown_sample_breaks_consecutive_refusals(self):
        self.p.result["steps"]["before"] = "response"
        for samples in ([False, None], [None, False], [None, None]):
            with self.subTest(samples=samples):
                self.p.result.pop("cancel", None)
                self.g.listening = Mock(side_effect=samples)
                self.g.time.monotonic.side_effect = [1, 2, 60]
                self.assertFalse(self.g.before("down_site"))
                self.assertEqual(self.p.result["cancel"], "no-confirmed-port-closure")
                self.assertFalse(self.p.result.get("actualPortClosed"))

    def test_uncertain_port_before_dns_stops_test(self):
        self.g.listening = Mock(return_value=None)
        self.assertFalse(self.g.before("down_dns"))
        self.assertEqual(self.p.result["cancel"], "port-state-unknown")
        self.assertIn("无法确认", self.g.explain_failure()[0])

    def test_uncertain_port_after_either_sample_blocks_pass(self):
        self.g.listening = Mock(return_value=None)
        for step in ("down_site", "down_dns"):
            with self.subTest(step=step):
                self.p.result.pop("cancel", None)
                self.assertFalse(self.g.after(step, "failed"))
                self.assertIs(self.p.result[step+"Closed"], False)
                self.assertEqual(self.p.result["cancel"], "port-state-unknown")

    def test_reopened_before_dns(self):
        self.g.listening = Mock(return_value=True)
        self.assertFalse(self.g.before("down_dns"))
        self.assertEqual(self.p.result["cancel"], "port-reopened-early")

    def test_reopened_during_down_sample(self):
        self.g.listening = Mock(return_value=True)
        self.g.after("down_site", "failed")
        self.assertFalse(self.p.result["down_siteClosed"])
        self.assertEqual(self.p.result["cancel"], "port-reopened-early")
        self.assertFalse(self.g.before("down_dns"))

    def test_never_reconnected(self):
        self.g.listening = Mock(return_value=False)
        self.g.time.monotonic.side_effect = [1, 2, 60]
        self.assertFalse(self.g.before("after"))
        self.assertEqual(self.p.result["cancel"], "reconnect-not-observed")

    def test_never_confirmed_recovery(self):
        for samples in ([None], [True, None], [True, False]):
            with self.subTest(samples=samples):
                self.p.result.pop("cancel", None)
                self.g.listening = Mock(side_effect=samples)
                self.g.time.monotonic.side_effect = [1, 2, 60]
                self.assertFalse(self.g.before("after"))
                self.assertEqual(self.p.result["cancel"], "reconnect-not-observed")
                self.assertFalse(self.p.result.get("portReopened"))

    def worker(self, listeners, run=None):
        self.g.listening = Mock(side_effect=listeners)
        self.p.run = Mock(side_effect=run)
        self.kernel.DnsQuery_W.return_value = 9501
        self.g.worker()
        self.assertTrue(self.g.completed.is_set())
        self.assertTrue((self.temp / "trace.done").exists())
        result = json.loads((self.temp / "probe.json").read_text(encoding="ascii"))
        self.assertEqual(result, self.p.result)
        self.g.listening = Mock(return_value=True)
        self.g.tick()
        return self.g.title.configure.call_args.kwargs["text"]

    def test_start_timeout(self):
        self.g.started.wait.return_value = False
        self.assertIn("等待开始超时", self.worker([True]))
        self.assertEqual(self.p.result["cancel"], "not-started")
        self.p.run.assert_not_called()
        self.assertFalse((self.temp / "user.ready").exists())

    def test_initial_listener_missing(self):
        self.assertIn("重新连接", self.worker([False, False]))
        self.assertIn("18451", self.g.desc.configure.call_args.kwargs["text"])
        self.assertEqual(self.p.result["cancel"], "no-listener-at-start")
        self.p.run.assert_not_called()

    def test_unknown_at_start_does_not_begin_trace(self):
        self.assertIn("核对", self.worker([None, None]))
        self.assertEqual(self.p.result["cancel"], "port-state-unknown")
        self.p.run.assert_not_called()
        self.assertFalse((self.temp / "user.ready").exists())

    def test_trace_failed(self):
        (self.temp / "trace-result.json").touch()
        self.assertIn("事件记录启动失败", self.worker([True, True]))
        self.assertIn("尚未开始断线测试", self.g.desc.configure.call_args.kwargs["text"])
        self.assertEqual(self.p.result["cancel"], "trace-not-started")
        self.assertFalse(self.p.result["trace"])
        self.p.run.assert_not_called()
        self.kernel.DnsQuery_W.assert_not_called()

    def test_trace_timeout(self):
        self.g.time.monotonic.side_effect = [1, 60]
        self.assertIn("事件记录超时", self.worker([True, True]))
        self.assertEqual(self.p.result["cancel"], "trace-not-started")
        self.p.run.assert_not_called()

    def test_browser_error(self):
        (self.temp / "trace.ready").touch()
        self.assertIn("未完成", self.worker([True, True], RuntimeError("private details")))
        self.assertEqual(self.p.result["incomplete"], "RuntimeError")
        self.assertNotIn("private details", str(self.p.result))

    def test_late_error_prevents_completion_heading(self):
        (self.temp / "trace.ready").touch()
        self.p.result.update(steps=STEPS.copy(), actualPortClosed=True, down_siteClosed=True,
                             down_dnsClosed=True, portReopened=True)
        self.assertIn("未完成", self.worker([True, True], RuntimeError("cleanup")))
        self.assertEqual(self.p.result["incomplete"], "RuntimeError")

    def replay(self, final=True, **changes):
        outcomes = {**STEPS, **changes}
        def run(label, steps):
            self.assertEqual(label, "live")
            self.assertEqual([k for k, _ in steps], list(STEPS))
            for step, host in steps:
                self.assertIn(host, self.p.test_names)
                self.assertTrue(self.p.before_step(step))
                self.p.result["steps"][step] = outcomes[step]
                self.p.after_step(step, outcomes[step])
        (self.temp / "trace.ready").touch()
        return self.worker([True, False, False, False, False, False, True, True, final], run)

    def test_uncertain_final_sample_invalidates_persisted_recovery(self):
        self.assertIn("核对", self.replay(final=None))
        self.assertIs(self.p.result["portReopened"], False)
        self.assertEqual(self.p.result["cancel"], "port-state-unknown")

    def test_refused_final_sample_invalidates_persisted_recovery(self):
        self.assertIn("重新连接", self.replay(final=False))
        self.assertIs(self.p.result["portReopened"], False)
        self.assertEqual(self.p.result["cancel"], "reconnect-not-observed")

    def test_four_steps_only_indicate_pending_trace(self):
        self.assertIn("网络已恢复", self.replay())
        self.assertIn("安心灯", self.g.desc.configure.call_args.kwargs["text"])
        self.assertNotIn("pass", str(self.p.result))
        for key in ["trace", "actualPortClosed", "down_siteClosed", "down_dnsClosed", "portReopened"]:
            self.assertIs(self.p.result[key], True)
        self.assertEqual(self.p.result["steps"], STEPS)
        self.assertEqual(len(json.loads((self.temp/"scope.json").read_text())["names"]), 6)

    def test_web_response_during_outage(self):
        self.assertIn("仍收到网页响应", self.replay(down_site="response"))

    def test_dns_timeout_inconclusive(self):
        self.assertIn("DNS 测试超时", self.replay(down_dns="timeout"))

    def test_failed_recovery(self):
        self.assertIn("重连后测试页仍无法访问", self.replay(after="failed"))

    def test_timeout_on_recovery(self):
        self.assertIn("重连后访问测试页超时", self.replay(after="timeout"))

    def test_down_dns_response(self):
        self.assertIn("仍收到网页响应", self.replay(down_dns="response"))

    def test_cancel_overrides_start_timeout(self):
        self.g.shutdown.is_set.return_value = True
        self.assertIn("已取消", self.worker([True]))
        self.p.run.assert_not_called()

    def test_specific_failures(self):
        for code, heading in [("baseline","断开前测试页无法访问"), ("port-reopened-early","提前恢复"),
                              ("invalid-step-order","顺序异常"), ("no-confirmed-port-closure","未确认代理端口关闭"),
                              ("reconnect-not-observed","重连超时")]:
            with self.subTest(code=code):
                self.p.result.update(cancel=code, incomplete="RuntimeError")
                self.assertIn(heading, self.g.explain_failure()[0])
        self.p.result.update(cancel="baseline", steps={"before":"timeout"})
        self.assertIn("断开前访问测试页超时", self.g.explain_failure()[0])


if __name__ == "__main__":
    unittest.main()
