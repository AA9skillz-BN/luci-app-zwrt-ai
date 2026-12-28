"""Automated regression tests for standalone AA9skillz-BN/luci-app-zwrt-ai."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NODE = shutil.which("node")
MAKE = shutil.which("make")
UCODE = os.environ.get("UCODE_TEST_BIN") or shutil.which("ucode")
UCODE_LIB = os.environ.get("UCODE_LIB_DIR")


class ZwrtAiTests(unittest.TestCase):
    def test_package_layout_contracts_and_syntax(self):
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("PKG_NAME:=luci-app-zwrt-ai", makefile)
        self.assertIn("PKG_VERSION:=1.2.1", makefile)
        self.assertIn("+ucode-mod-fs", makefile)
        self.assertIn("+ucode-mod-uci", makefile)
        self.assertIn("PKGARCH:=all", makefile)
        self.assertNotIn("python3", makefile)
        self.assertNotIn("$$f", makefile)

        menu = json.loads((ROOT / "root/usr/share/luci/menu.d/luci-app-zwrt-ai.json").read_text(encoding="utf-8"))
        self.assertIn("admin/system/zwrt-ai", menu)
        acl = json.loads((ROOT / "root/usr/share/rpcd/acl.d/luci-app-zwrt-ai.json").read_text(encoding="utf-8"))
        self.assertEqual(acl["luci-app-zwrt-ai"]["read"]["ubus"]["luci.zwrt_ai"], ["get_config", "snapshot"])
        for w_meth in ("save_config", "chat", "chat_start", "chat_poll", "chat_cancel", "test_connection"):
            self.assertIn(w_meth, acl["luci-app-zwrt-ai"]["write"]["ubus"]["luci.zwrt_ai"])
        keep_txt = (ROOT / "root/lib/upgrade/keep.d/luci-app-zwrt-ai").read_text(encoding="utf-8")
        self.assertIn("/etc/config/zwrt_ai", keep_txt)

        css = (ROOT / "htdocs/luci-static/resources/zwrt-ai/ai.css").read_text(encoding="utf-8")
        clean_css = re.sub(r"/\*[\s\S]*?\*/", "", css)
        self.assertEqual(clean_css.count("{"), clean_css.count("}"))
        self.assertNotIn("backdrop-filter", clean_css, "ai.css must have zero backdrop-filter")
        self.assertNotRegex(clean_css, r"#(?:333|e6e6e6)\b", "ai.css must not hardcode #333/#e6e6e6")
        self.assertIn("minmax(min(100%, 300px), 1fr)", clean_css)
        self.assertIn("100dvh", clean_css)
        self.assertIn("safe-area-inset-bottom", clean_css)
        self.assertIn(':root[data-theme="dark"] .zai-drawer', css)
        self.assertIn('[data-aurora-theme="dark"]', css)
        self.assertIn("prefers-color-scheme: dark", css)
        self.assertIn("prefers-reduced-motion: reduce", css)
        self.assertIn('html[data-aurora-motion="off"]', css)
        # Final review fix (Important #6): focus ring on radar dot must use visible accent stroke, not white
        self.assertIn("stroke: var(--zw-accent", css)

        drawer_js = (ROOT / "htdocs/luci-static/resources/zwrt-ai/drawer.js").read_text(encoding="utf-8")
        self.assertIn("'require baseclass'", drawer_js)
        self.assertIn("zwrt:open-ai", drawer_js)
        self.assertIn("computeHealthScores", drawer_js)
        self.assertIn("?v=1.2.1", drawer_js)
        self.assertNotIn("?v=1.2.0", drawer_js)
        for token in ("ev.isComposing", "Alt", "KeyA", "_opening", "chat_start", "chat_poll", "chat_cancel", "exportReport", "aria-expanded", "renderMarkdownNodes", "buildApiMessages"):
            self.assertIn(token, drawer_js, f"drawer.js missing {token}")

        overview_js = (ROOT / "htdocs/luci-static/resources/view/zwrt-ai/overview.js").read_text(encoding="utf-8")
        self.assertIn("renderHealthPanel", overview_js)
        self.assertIn("?v=1.2.1", overview_js)
        self.assertNotIn("?v=1.2.0", overview_js)
        self.assertIn("0600 权限受控存储于 UCI", overview_js)
        self.assertNotIn("0600 加密权限", overview_js)
        for token in ("deepseek-reasoner", "anthropic", "test_connection", "ui.addNotification", ".catch(", "showModal"):
            self.assertIn(token, overview_js, f"overview.js missing {token}")

        uc = (ROOT / "root/usr/share/rpcd/ucode/zwrt-ai.uc").read_text(encoding="utf-8")
        self.assertNotIn("(?:", uc)
        self.assertNotIn("/\\x00/", uc)
        self.assertNotRegex(uc, r"\bfinally\b", "ucode does not support try/finally; use try/catch + cleanup")
        # RF-1: musl POSIX ERE & ucode C runtime hygiene
        self.assertNotRegex(uc, r"/[^/\n]*\\[bsdw]", "zwrt-ai.uc must not use GNU regex escapes \\b/\\s/\\d/\\w on musl")
        for js_meth in (".toUpperCase(", ".toLowerCase(", ".startsWith(", ".endsWith(", ".includes("):
            self.assertNotIn(js_meth, uc)
        self.assertNotIn("writefile(bodyFile", uc, "writefile 3rd arg is byte limit, not mode! Use open('wx', 384)")
        self.assertNotIn("writefile(cfgFile", uc, "writefile 3rd arg is byte limit, not mode! Use open('wx', 384)")
        self.assertNotIn("dmesg -l", uc, "BusyBox dmesg does not support -l flag")
        self.assertIn("open(", uc)
        self.assertIn("384", uc, "0o600 decimal mode required for secret temp files")
        self.assertIn("--max-redirs", uc)
        self.assertIn("--proto", uc)
        self.assertIn("--max-filesize", uc)
        self.assertIn("<router_telemetry_json_untrusted>", uc)
        self.assertIn("chat_start", uc)
        self.assertIn("chat_poll", uc)
        self.assertIn("chat_cancel", uc)
        self.assertIn("test_connection", uc)
        self.assertIn("clock(true)", uc)
        self.assertIn("expandIpv6Groups", uc)
        self.assertIn("job_crashed", uc)
        self.assertIn("upstream_timeout", uc)
        self.assertIn("response_too_large", uc)
        self.assertIn("cancelled", uc)
        self.assertIn('rc != 0 && httpCode < 400', uc)
        self.assertIn("synflood_protect", uc)
        self.assertIn("127.0.0.1", uc)
        self.assertIn("type(c.foreach) == 'function'", uc)
        self.assertIn("version: '1.2.1'", uc)
        # Final review fix (Important #1): noresolv=1 uses only static_count and skips /domain/ rules
        self.assertIn("substr(a, 0, 1) == '/'", uc)
        self.assertIn("if (noresolv)", uc)

        if NODE:
            for rel in (
                "htdocs/luci-static/resources/zwrt-ai/drawer.js",
                "htdocs/luci-static/resources/view/zwrt-ai/overview.js",
            ):
                js = subprocess.run([NODE, "--check", str(ROOT / rel)], capture_output=True, text=True)
                self.assertEqual(js.returncode, 0, f"{rel}: {js.stderr}")

    @unittest.skipUnless(MAKE, "GNU make required")
    def test_makefile_openwrt_install_harness(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            inc = td / "include"
            inc.mkdir()
            stage = td / "stage"
            stage.mkdir()
            (td / "rules.mk").write_text(
                "INSTALL_DIR:=install -d -m 0755\nINSTALL_DATA:=install -m 0644\n"
                "INSTALL_CONF:=install -m 0600\nINSTALL_BIN:=install -m 0755\n",
                encoding="utf-8",
            )
            (inc / "package.mk").write_text(
                "define BuildPackage\ntest-install:\n\t$(call Package/$(1)/install,$(STAGE_DIR))\nendef\n",
                encoding="utf-8",
            )
            res = subprocess.run(
                [MAKE, "-C", str(ROOT), f"TOPDIR={td}", f"INCLUDE_DIR={inc}", f"STAGE_DIR={stage}", "test-install"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            for rel in (
                "www/luci-static/resources/zwrt-ai/drawer.js",
                "www/luci-static/resources/zwrt-ai/ai.css",
                "www/luci-static/resources/view/zwrt-ai/overview.js",
                "usr/share/luci/menu.d/luci-app-zwrt-ai.json",
                "usr/share/rpcd/acl.d/luci-app-zwrt-ai.json",
                "usr/share/rpcd/ucode/zwrt-ai.uc",
                "etc/config/zwrt_ai",
                "lib/upgrade/keep.d/luci-app-zwrt-ai",
            ):
                self.assertTrue((stage / rel).is_file(), rel)

    @unittest.skipUnless(UCODE, "ucode runtime required")
    def test_ucode_rpcd_secret_masking_sanitized_snapshot_and_chat(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lib = root / "lib"
            lib.mkdir()
            (lib / "uci.uc").write_text(
                f"""'use strict';
import {{ readfile }} from 'fs';
let store = {{
	zwrt_ai: {{ main: {{ '.type': 'provider', preset: 'deepseek', endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-chat', api_key: 'sk-super-secret-998877', timeout_sec: '45', include_snapshot: '1' }} }},
	turboacc: {{ config: {{ fastpath: 'flow_offloading', fastpath_fo_hw: '1', fullcone: '1' }} }},
	zwrt_fancontrol: {{ main: {{ mode: 'auto' }} }},
	zwrt_wizard: {{ main: {{ '.type': 'wizard', completed: '0', role: 'main' }} }},
	firewall: {{ cfg01: {{ '.type': 'defaults', synflood_protect: '1' }} }},
	dhcp: {{ dns0: {{ '.type': 'dnsmasq', port: '53' }} }}
}};
export function cursor() {{
	return {{
		get: (p, s, o) => (store[p] && store[p][s]) ? store[p][s][o] : null,
		set: (p, s, o, v) => {{
			if (!store[p]) store[p] = {{}};
			if (!store[p][s]) store[p][s] = {{}};
			if (v == null) store[p][s]['.type'] = o;
			else store[p][s][o] = v;
		}},
		foreach: (p, t, cb) => {{
			if (!store[p]) return;
			for (let k in keys(store[p])) {{
				if (store[p][k]['.type'] == t) {{
					let cp = {{ '.name': k }};
					for (let fk in keys(store[p][k])) cp[fk] = store[p][k][fk];
					cb(cp);
				}}
			}}
		}},
		commit: () => (readfile('{root}/commit_fail') == null)
	}};
}};
""",
                encoding="utf-8",
            )
            now_ts = int(__import__("time").time())
            sr = root / "sr"
            for rel, txt in (
                ("tmp/sysinfo/board_name", "airpi,ap3000m\n"),
                ("tmp/sysinfo/model", "AirPi AP3000M\n"),
                ("proc/uptime", "3600.00 3500.00\n"),
                ("proc/loadavg", "0.10 0.08 0.05 1/80 12\n"),
                ("proc/stat", "cpu  100 10 50 800 20 0 0 0\ncpu0 50 5 25 400 10 0 0 0\ncpu1 50 5 25 400 10 0 0 0\n"),
                ("proc/meminfo", "MemTotal: 1010120 kB\nMemAvailable: 750000 kB\nSwapTotal: 504828 kB\nSwapFree: 504828 kB\n"),
                ("proc/swaps", "/dev/zram0 partition 504828 0 100\n"),
                ("proc/sys/net/netfilter/nf_conntrack_count", "240\n"),
                ("proc/sys/net/netfilter/nf_conntrack_max", "65536\n"),
                ("proc/sys/net/ipv4/tcp_congestion_control", "bbr\n"),
                ("proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth1\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"),
                ("proc/net/ipv6_route", "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000100 00000001 00000000 00000003 eth1\n"),
                ("sys/class/net/eth1/operstate", "up\n"),
                ("tmp/resolv.conf.d/resolv.conf.auto", "nameserver 223.5.5.5\nnameserver 119.29.29.29\nnameserver 127.0.0.1\n"),
                ("var/run/dnsmasq/dnsmasq.pid", "1234\n"),
                ("etc/config/firewall", "config defaults\n\toption synflood_protect '1'\n"),
                ("tmp/mock-overlay-df", "102400 77400\n"),
                ("sys/class/thermal/thermal_zone0/temp", "49200\n"),
                ("tmp/zwrt-fan/state.json", json.dumps({"pid": 1, "ts": now_ts, "mode_effective": "override", "actual_duty": 180, "rpm": 2100, "peak_temp": 52.3})),
                ("tmp/zwrt-fix-cache.json", json.dumps({"pending_count": 2, "critical_count": 1})),
                ("tmp/zwrt-ota-check.json", json.dumps({"update": True, "latest": "v2026.12.28"})),
                ("tmp/zwrt-store-hotlist-cache.json", json.dumps({"ts": now_ts, "data": {"updates_count": 3}})),
                ("tmp/mock-dmesg-err", "wifi0: client aa:bb:cc:dd:ee:ff dash 11-22-33-44-55-66 imsi 460115674800448 861234567890123 pub 1.2.3.4 lan 192.168.1.50 v6 240e:1234::50 password=mySecret99 password=\"quotedSec1\" api_key='quotedKey2' token: \"quotedTok3\" Bearer tokSecret123 sk-abcdef1234567890\n"),
                ("tmp/fm350.cache.status", f"{now_ts}\n" + json.dumps({
                    "status": {
                        "pdp": {"active": True, "apn": "ctnet", "ipv4": "10.99.88.77"},
                        "signal": {"operator_name": "中国电信", "rat": "5G NR SA", "band": "N78", "bandwidth": "100MHz", "rsrp": -84, "sinr": 21, "rsrq": -9, "imei": "861234567890123"},
                        "temperature": {"modem": 45.5, "peak": 47.0}
                    }
                })),
            ):
                p = sr / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8")

            harness = root / "run.uc"
            harness.write_text(
                f"""'use strict';
import {{ writefile, unlink }} from 'fs';
let fn = loadfile('{ROOT / "root/usr/share/rpcd/ucode/zwrt-ai.uc"}', {{ raw_mode: true }});
let m = fn()['luci.zwrt_ai'];
let cfg = m.get_config.call();
let ssrfCases = [
	'javascript:alert(1)',
	'http://169.254.169.254/latest/meta-data',
	'http://127.0.0.1/cgi-bin/luci',
	'http://127.0.0.1:80/v1/chat/completions',
	'http://0.0.0.0:11434/v1/chat/completions',
	'http://0x7f000001:11434/v1/chat/completions',
	'http://2130706433:11434/v1/chat/completions',
	'http://[::ffff:169.254.169.254]/v1',
	'https://[0000:0000:0000:0000:0000:ffff:a9fe:a9fe]/v1',
	'https://[0::ffff:7f00:1]/v1',
	'https://[0000::1]/v1',
	'https://[0000::]/v1',
	'https://[fe81::1]/v1',
	'http://api.openai.com/v1/chat/completions',
	'https://user:pass@api.openai.com/v1/chat/completions',
	'https://api.openai.com/v1\\\\'
];
let ssrfResults = [];
for (let u in ssrfCases)
	push(ssrfResults, m.save_config.call({{ args: {{ endpoint: u, model: 'gpt-4o-mini' }} }}).ok);
let badKey = m.save_config.call({{ args: {{ endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-chat', api_key: 'sk-bad\\\\key' }} }});
let okOllama = m.save_config.call({{ args: {{ endpoint: 'http://127.0.0.1:11434/v1/chat/completions', model: 'qwen2.5:7b', timeout_sec: 'abc' }} }});
let cfgAfterOllama = m.get_config.call();
let okLan = m.save_config.call({{ args: {{ endpoint: 'http://192.168.1.10:11434/v1/chat/completions', model: 'qwen2.5:7b', api_key: 'short9key' }} }});
let cfgShortKey = m.get_config.call();
let okClear = m.save_config.call({{ args: {{ endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-chat', clear_key: true }} }});
writefile('{root}/commit_fail', '1');
let commitFail = m.save_config.call({{ args: {{ endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-chat' }} }});
unlink('{root}/commit_fail');
let snap = m.snapshot.call();
let chat = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: '体检一下网络' }}], attach_snapshot: true }} }});
print(sprintf('%J\\n', {{ cfg, ssrfResults, badKey, okOllama, cfgAfterOllama, okLan, cfgShortKey, okClear, commitFail, snap, chat }}));
""",
                encoding="utf-8",
            )
            cmd = [UCODE, "-L", str(lib)]
            if UCODE_LIB:
                cmd += ["-L", UCODE_LIB]
            cmd.append(str(harness))
            res = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, ZWRT_AI_SYSROOT=str(sr)))
            self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
            out = json.loads(res.stdout)
            self.assertNotIn("api_key", out["cfg"], "must never expose plaintext API key")
            self.assertTrue(out["cfg"]["has_api_key"])
            self.assertEqual(out["cfg"]["api_key_masked"], "sk-s***8877")
            self.assertEqual(out["cfg"]["version"], "1.2.1")
            self.assertTrue(all(x is False for x in out["ssrfResults"]), f"All SSRF cases must be rejected: {out['ssrfResults']}")
            self.assertFalse(out["badKey"]["ok"])
            self.assertTrue(out["okOllama"]["ok"])
            self.assertEqual(out["cfgAfterOllama"]["timeout_sec"], 45, "NaN timeout_sec must coerce to 45")
            self.assertTrue(out["cfgAfterOllama"]["has_api_key"], "empty api_key must preserve existing key")
            self.assertTrue(out["okLan"]["ok"])
            self.assertEqual(out["cfgShortKey"]["api_key_masked"], "***", "short key <12 chars must return ***")
            self.assertTrue(out["okClear"]["ok"])
            self.assertFalse(out["okClear"]["has_api_key"])
            self.assertFalse(out["commitFail"]["ok"])
            self.assertEqual(out["commitFail"]["error"], "uci_commit_failed")

            snap_obj = out["snap"]["snapshot"]
            snap_str = json.dumps(snap_obj, ensure_ascii=False)
            for leaked in ("861234567890123", "10.99.88.77", "aa:bb:cc:dd:ee:ff", "11-22-33-44-55-66", "460115674800448", "1.2.3.4", "240e:1234::50", "mySecret99", "quotedSec1", "quotedKey2", "quotedTok3", "tokSecret123", "sk-abcdef1234567890", "223.5.5.5", "119.29.29.29", "0101A8C0"):
                self.assertNotIn(leaked, snap_str, f"Sensitive token leaked in snapshot: {leaked}")
            self.assertIn("192.168.1.50", snap_str, "RFC1918 LAN IP should remain readable for local diagnostics")
            self.assertEqual(snap_obj["device"]["cpu_cores"], 2)
            self.assertEqual(snap_obj["memory"]["MemTotal"], 1010120)
            self.assertEqual(snap_obj["modem_5g"]["band"], "N78")
            self.assertEqual(snap_obj["wan"]["default_iface"], "eth1")
            self.assertTrue(snap_obj["wan"]["v6_default_route"])
            self.assertEqual(snap_obj["fan"]["mode"], "override")
            self.assertEqual(snap_obj["fan"]["duty"], 180)
            self.assertEqual(snap_obj["fan"]["rpm"], 2100)
            self.assertEqual(snap_obj["ecosystem"], {
                "fix_pending": 2,
                "fix_critical": 1,
                "ota_update": True,
                "ota_latest": "v2026.12.28",
                "store_updates": 3,
                "wizard_completed": False,
                "wizard_role": "main",
            })
            self.assertEqual(snap_obj["dns"]["upstream_count"], 2)
            self.assertTrue(snap_obj["dns"]["running"])
            self.assertTrue(snap_obj["firewall"]["fw4_present"])
            self.assertTrue(snap_obj["firewall"]["syn_flood"])
            self.assertEqual(snap_obj["storage"]["total_kb"], 102400)
            self.assertEqual(snap_obj["storage"]["free_kb"], 77400)
            self.assertTrue(out["chat"]["ok"])

            # Verify loopback-only /etc/resolv.conf (no resolv.conf.auto) yields upstream_count=0
            (sr / "tmp/resolv.conf.d/resolv.conf.auto").unlink()
            (sr / "etc/resolv.conf").write_text("nameserver 127.0.0.1\nnameserver ::1\n", encoding="utf-8")
            res2 = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, ZWRT_AI_SYSROOT=str(sr)))
            self.assertEqual(res2.returncode, 0, res2.stderr + res2.stdout)
            out2 = json.loads(res2.stdout)
            self.assertEqual(out2["snap"]["snapshot"]["dns"]["upstream_count"], 0)

            # Final review fix (Important #1): noresolv=1 ignores resolv.conf.auto and skips /domain/ server entries
            (sr / "tmp/resolv.conf.d/resolv.conf.auto").write_text("nameserver 223.5.5.5\nnameserver 119.29.29.29\n", encoding="utf-8")
            (lib / "uci.uc").write_text(
                (lib / "uci.uc").read_text(encoding="utf-8").replace(
                    "dhcp: { dns0: { '.type': 'dnsmasq', port: '53' } }",
                    "dhcp: { dns0: { '.type': 'dnsmasq', port: '53', noresolv: '1', server: ['/lan/', '127.0.0.1', '8.8.8.8'] } }",
                ),
                encoding="utf-8",
            )
            res3 = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, ZWRT_AI_SYSROOT=str(sr)))
            self.assertEqual(res3.returncode, 0, res3.stderr + res3.stdout)
            out3 = json.loads(res3.stdout)
            self.assertEqual(out3["snap"]["snapshot"]["dns"]["upstream_count"], 1)
            self.assertNotIn("8.8.8.8", json.dumps(out3["snap"]["snapshot"]))

            # Stale fm350.cache.status (epoch=1000) must be ignored
            (sr / "tmp/fm350.cache.status").write_text(
                '1000\n{"status":{"pdp":{"active":true},"signal":{"band":"N78"}}}\n',
                encoding="utf-8",
            )
            res4 = subprocess.run(cmd, capture_output=True, text=True, env=dict(os.environ, ZWRT_AI_SYSROOT=str(sr)))
            self.assertEqual(res4.returncode, 0, res4.stderr + res4.stdout)
            out4 = json.loads(res4.stdout)
            self.assertIsNone(out4["snap"]["snapshot"]["modem_5g"], "stale fm350.cache.status must be ignored")

    @unittest.skipUnless(UCODE and shutil.which("curl"), "ucode + curl runtime required")
    def test_ucode_live_http_mock_async_ssrf_and_providers(self):
        import http.server
        import threading
        import time

        captured = []

        class MockLlmHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                body = json.loads(raw.decode("utf-8"))
                captured.append({
                    "path": self.path,
                    "len": length,
                    "auth": self.headers.get("Authorization"),
                    "x_api_key": self.headers.get("x-api-key"),
                    "anthropic_ver": self.headers.get("anthropic-version"),
                    "body": body,
                })
                if self.path == "/v1/slow":
                    time.sleep(3.0)
                    payload = json.dumps({"choices": [{"message": {"content": "slow-done"}}]}).encode()
                    self.send_response(200)
                elif self.path == "/v1/err401":
                    payload = json.dumps({"error": {"message": "invalid api key"}}).encode()
                    self.send_response(401)
                elif self.path == "/v1/err429":
                    payload = json.dumps({"error": {"message": "rate limit"}}).encode()
                    self.send_response(429)
                elif self.path == "/v1/err502":
                    payload = b"<html><body>502 Bad Gateway</body></html>"
                    self.send_response(502)
                elif self.path == "/v1/badjson":
                    payload = b"not-json-payload"
                    self.send_response(200)
                elif self.path == "/v1/messages":
                    payload = json.dumps({"content": [{"type": "text", "text": "claude-ok"}]}).encode()
                    self.send_response(200)
                elif self.path == "/v1/reasoner":
                    payload = json.dumps({
                        "choices": [{"message": {"content": "final-answer", "reasoning_content": "step-by-step"}}]
                    }).encode()
                    self.send_response(200)
                else:
                    payload = json.dumps({"choices": [{"message": {"content": f"echo-{length}"}}]}).encode()
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except BrokenPipeError:
                    pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockLlmHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                lib = root / "lib"
                lib.mkdir()
                sr = root / "sr"
                (sr / "proc").mkdir(parents=True)
                (sr / "proc/uptime").write_text("100.0 90.0\n", encoding="utf-8")
                run_dir = root / "ai-run"
                (lib / "uci.uc").write_text(
                    f"""'use strict';
let store = {{
	zwrt_ai: {{ main: {{ '.type': 'provider', preset: 'custom', endpoint: 'http://127.0.0.1:{port}/v1/chat/completions', model: 'test-model', api_key: 'sk-live-secret-token-9999', timeout_sec: '20', include_snapshot: '1' }} }}
}};
export function cursor() {{
	return {{
		get: (p, s, o) => (store[p] && store[p][s]) ? store[p][s][o] : null,
		set: (p, s, o, v) => {{
			if (!store[p]) store[p] = {{}};
			if (!store[p][s]) store[p][s] = {{}};
			if (v == null) store[p][s]['.type'] = o;
			else store[p][s][o] = v;
		}},
		foreach: () => {{}},
		commit: () => true
	}};
}};
""",
                    encoding="utf-8",
                )
                harness = root / "live.uc"
                harness.write_text(
                    f"""'use strict';
let fn = loadfile('{ROOT / "root/usr/share/rpcd/ucode/zwrt-ai.uc"}', {{ raw_mode: true }});
let m = fn()['luci.zwrt_ai'];
function setProv(preset, path, model) {{
	let r = m.save_config.call({{ args: {{ preset, endpoint: 'http://127.0.0.1:{port}' + path, model, timeout_sec: 20, include_snapshot: true }} }});
	if (!r || !r.ok) die('setProv failed: ' + sprintf('%J', r));
}}

// 1. >2.5KB payload must NOT be truncated by writefile(..., 0600)
let big = '';
for (let i = 0; i < 300; i++) big += '0123456789';
let rBig = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: big }}], attach_snapshot: false }} }});

// 2. Anthropic /v1/messages with leading assistant + adjacent user messages
setProv('anthropic', '/v1/messages', 'claude-sonnet-4');
let rAnthro = m.chat.call({{ args: {{ messages: [
	{{ role: 'assistant', content: 'old greeting' }},
	{{ role: 'user', content: 'part1' }},
	{{ role: 'user', content: 'part2' }}
], attach_snapshot: false }} }});

// 3. Reasoning model omits temperature and extracts reasoning_content
setProv('deepseek', '/v1/reasoner', 'deepseek-reasoner');
let rReas = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: 'why slow?' }}], attach_snapshot: false }} }});

// 4. HTTP 401, 429, 502 HTML error mapping
setProv('custom', '/v1/err401', 'test-model');
let r401 = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: 'hi' }}], attach_snapshot: false }} }});
setProv('custom', '/v1/err429', 'test-model');
let r429 = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: 'hi' }}], attach_snapshot: false }} }});
setProv('custom', '/v1/err502', 'test-model');
let r502 = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: 'hi' }}], attach_snapshot: false }} }});
setProv('custom', '/v1/badjson', 'test-model');
let rBadJson = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: 'hi' }}], attach_snapshot: false }} }});

// 5. test_connection
setProv('custom', '/v1/chat/completions', 'test-model');
let rConn = m.test_connection.call({{ args: {{}} }});

// 6. Async chat_start -> chat_poll
let st = m.chat_start.call({{ args: {{ messages: [{{ role: 'user', content: 'async-check' }}], attach_snapshot: false }} }});
let polled = null;
for (let i = 0; i < 30; i++) {{
	polled = m.chat_poll.call({{ args: {{ job_id: st.job_id }} }});
	if (polled.status != 'running') break;
	system(['sleep', '0.1']);
}}

// 7. Async chat_start (slow) -> chat_cancel
setProv('custom', '/v1/slow', 'test-model');
let stSlow = m.chat_start.call({{ args: {{ messages: [{{ role: 'user', content: 'cancel-me' }}], attach_snapshot: false }} }});
system(['sleep', '0.2']);
let cancelled = m.chat_cancel.call({{ args: {{ job_id: stSlow.job_id }} }});

// 8. Dead PID detection in chat_poll (job_crashed)
import {{ mkdir, writefile }} from 'fs';
let deadId = 'deadjob_000001';
let deadDir = '{run_dir}/job-' + deadId;
mkdir(deadDir, 448);
writefile(deadDir + '/meta.json', sprintf('%J', {{ started: time() - 5, model: 'test-model', anthro: false, tout: 20 }}));
writefile(deadDir + '/pid', '999999\\n');
let deadPoll = m.chat_poll.call({{ args: {{ job_id: deadId }} }});

print(sprintf('%J\\n', {{ rBig, rAnthro, rReas, r401, r429, r502, rBadJson, rConn, st, polled, stSlow, cancelled, deadPoll }}));
""",
                    encoding="utf-8",
                )
                cmd = [UCODE, "-L", str(lib)]
                if UCODE_LIB:
                    cmd += ["-L", UCODE_LIB]
                cmd.append(str(harness))
                env = dict(
                    os.environ,
                    ZWRT_AI_SYSROOT=str(sr),
                    ZWRT_AI_RUN_DIR=str(run_dir),
                    ZWRT_AI_EXEC_HTTP="1",
                )
                res = subprocess.run(cmd, capture_output=True, text=True, env=env)
                self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
                out = json.loads(res.stdout)
                self.assertTrue(out["rBig"]["ok"], out["rBig"])
                self.assertGreater(captured[0]["len"], 3000, "3KB payload must NOT be truncated!")
                self.assertEqual(captured[0]["auth"], "Bearer sk-live-secret-token-9999")
                # Anthropic check
                self.assertTrue(out["rAnthro"]["ok"], out["rAnthro"])
                self.assertEqual(out["rAnthro"]["reply"], "claude-ok")
                self.assertEqual(captured[1]["x_api_key"], "sk-live-secret-token-9999")
                self.assertIsNotNone(captured[1]["anthropic_ver"])
                self.assertEqual(len(captured[1]["body"]["messages"]), 1)
                self.assertEqual(captured[1]["body"]["messages"][0]["role"], "user")
                self.assertIn("part1", captured[1]["body"]["messages"][0]["content"])
                self.assertIn("part2", captured[1]["body"]["messages"][0]["content"])
                # Reasoning model check
                self.assertTrue(out["rReas"]["ok"])
                self.assertEqual(out["rReas"]["reply"], "final-answer")
                self.assertEqual(out["rReas"]["reasoning"], "step-by-step")
                self.assertNotIn("temperature", captured[2]["body"])
                # HTTP errors
                self.assertFalse(out["r401"]["ok"])
                self.assertEqual(out["r401"]["http_code"], 401)
                self.assertFalse(out["r429"]["ok"])
                self.assertEqual(out["r429"]["http_code"], 429)
                self.assertFalse(out["r502"]["ok"])
                self.assertEqual(out["r502"]["http_code"], 502)
                self.assertNotIn("<html>", out["r502"].get("detail", ""))
                self.assertFalse(out["rBadJson"]["ok"])
                self.assertEqual(out["rBadJson"]["error"], "invalid_json_response")
                # Connection test + async poll + cancel + dead-PID crash detection
                self.assertTrue(out["rConn"]["ok"])
                self.assertIsInstance(out["rConn"]["latency_ms"], int)
                self.assertGreaterEqual(out["rConn"]["latency_ms"], 0)
                self.assertLess(out["rConn"]["latency_ms"], 5000)
                self.assertTrue(out["st"]["ok"] and out["st"]["job_id"])
                self.assertEqual(out["polled"]["status"], "done")
                self.assertTrue(out["polled"]["ok"])
                self.assertTrue(out["cancelled"]["ok"])
                self.assertTrue(out["cancelled"]["cancelled"], "slow curl job must actually be killed")
                self.assertFalse(out["deadPoll"]["ok"])
                self.assertEqual(out["deadPoll"]["error"], "job_crashed")
                # Security: run_dir is 0700 and contains zero leftover temp/job files
                self.assertEqual(run_dir.stat().st_mode & 0o777, 0o700)
                self.assertEqual(list(run_dir.iterdir()), [], "All temp/job files must be cleaned up")
        finally:
            srv.shutdown()
            srv.server_close()

    @unittest.skipUnless(NODE, "node required")
    def test_v110_js_health_radar_and_bullet_scores(self):
        js_path = (ROOT / "htdocs/luci-static/resources/zwrt-ai/drawer.js").as_posix()
        script = f"""
const fs = require('fs');
const assert = require('assert');
const src = fs.readFileSync({json.dumps(js_path)}, 'utf8').replace(/^'require .*';$/gm, '');
const baseclass = {{ extend: (obj) => obj }};
const rpc = {{ declare: () => () => Promise.resolve({{}}) }};
const L = {{ resource: (p) => p, url: (p) => p }};
function makeEl(tag, attrs, children) {{
  const listeners = {{}};
  const el = {{
    tagName: tag.toUpperCase(),
    attrs: attrs || {{}},
    style: {{}},
    children: [],
    _innerHTML: '',
    addEventListener(ev, fn) {{ (listeners[ev] = listeners[ev] || []).push(fn); }},
    dispatch(ev, obj) {{ (listeners[ev] || []).forEach(fn => fn(obj || {{ preventDefault() {{}} }})); }},
    querySelectorAll() {{ return []; }},
    appendChild(c) {{ this.children.push(c); return c; }}
  }};
  Object.defineProperty(el, 'innerHTML', {{
    get() {{ return this._innerHTML; }},
    set(v) {{ this._innerHTML = String(v); }}
  }});
  if (Array.isArray(children)) children.forEach(c => el.children.push(c));
  else if (children != null) el.textContent = String(children);
  return el;
}}
const mod = new Function('baseclass', 'rpc', 'L', 'E', src)(baseclass, rpc, L, makeEl);

assert.strictEqual(typeof mod.escHtml, 'function');
assert.strictEqual(typeof mod.computeHealthScores, 'function');
assert.strictEqual(typeof mod.renderHealthRadarSvg, 'function');
assert.strictEqual(typeof mod.renderHealthPanel, 'function');

// 1) Empty / RPC-failed snapshot -> all 6 N/A, overall === null (never fabricated 78)
const emptyM = mod.computeHealthScores({{}});
assert.strictEqual(emptyM.overall, null);
assert.strictEqual(emptyM.axes.length, 6);
assert.ok(emptyM.axes.every(a => a.status === 'na' && a.score === null));
const emptySvg = mod.renderHealthRadarSvg(emptyM);
assert.ok(emptySvg.includes('<svg') && !emptySvg.includes('NaN'));

// 2) Full healthy 5G + mediatek_hnat + fullcone='2' + BBR
const goodSnap = {{
  wan: {{ probed: true, default_route: true, default_iface: 'wwan0', carrier_up: true }},
  modem_5g: {{ pdp_active: true, band: 'N78', rsrp: -82, sinr: 22, modem_temp_c: 44 }},
  dns: {{ probed: true, running: true, port_enabled: true, upstream_count: 2 }},
  firewall: {{ probed: true, fw4_present: true, syn_flood: true }},
  conntrack: {{ count: 240, max: 65536 }},
  turboacc: {{ fastpath: 'mediatek_hnat', hw_offload: false, fullcone: '2', tcp_cc: 'bbr' }},
  fan: {{ mode: 'auto', cpu_temp_c: 48.5 }},
  storage: {{ total_kb: 102400, free_kb: 77400, used_pct: 24 }},
  memory: {{ MemTotal: 1000000, MemAvailable: 750000 }},
  dmesg_errors: []
}};
const goodM = mod.computeHealthScores(goodSnap);
assert.ok(goodM.overall >= 98, 'expected >=98 got ' + goodM.overall);
assert.ok(goodM.axes.every(a => a.status === 'ok'));
const byKey = Object.fromEntries(goodM.axes.map(a => [a.key, a]));
assert.strictEqual(byKey.turboacc.score, 100);

// 3) Degraded cases + mutually-exclusive Overlay penalty (free_kb=12000 & used_pct=88 -> 65, NOT 45)
const degM = mod.computeHealthScores({{
  wan: {{ probed: true, default_route: false, default_iface: '', carrier_up: false }},
  dns: {{ probed: true, running: true, port_enabled: true, upstream_count: 0 }},
  firewall: {{ probed: true, fw4_present: false, syn_flood: false }},
  conntrack: {{ count: 100, max: 16384 }},
  turboacc: {{ fastpath: 'disabled', hw_offload: false, fullcone: '0', tcp_cc: 'cubic' }},
  fan: {{ mode: 'silent', cpu_temp_c: 82 }},
  storage: {{ total_kb: 100000, free_kb: 12000, used_pct: 88 }},
  memory: {{ MemTotal: 1000000, MemAvailable: 700000 }},
  dmesg_errors: []
}});
const dKey = Object.fromEntries(degM.axes.map(a => [a.key, a]));
assert.strictEqual(dKey.wan_5g.score, 25);
assert.strictEqual(dKey.dns.score, 45);
assert.strictEqual(dKey.firewall.score, 50);
assert.strictEqual(dKey.turboacc.score, 55);
assert.strictEqual(dKey.thermal.score, 48);
assert.strictEqual(dKey.storage.score, 65);

// 4) XSS escaping + radar accessibility attributes + widened viewBox (Important #7)
const xssSvg = mod.renderHealthRadarSvg(goodM, {{ title: '<script>alert(1)</script>' }});
assert.ok(xssSvg.includes('tabindex="0"') && xssSvg.includes('role="button"') && !xssSvg.includes('<script>'));
assert.ok(xssSvg.includes('viewBox="0 0 304 240"'), 'radar viewBox should be 304x240 for CJK margin');

// 5) Final review fix (Important #5): empty string / boolean values must NOT coerce to 0
const blankM = mod.computeHealthScores({{
  modem_5g: {{ pdp_active: true, band: 'N78', rsrp: '', sinr: '', modem_temp_c: '' }},
  fan: {{ mode: 'auto', cpu_temp_c: '' }},
  storage: {{ total_kb: 100000, free_kb: '', used_pct: false }},
  memory: {{ MemTotal: 0, MemAvailable: 0 }}
}});
const bKey = Object.fromEntries(blankM.axes.map(a => [a.key, a]));
assert.strictEqual(bKey.wan_5g.score, 100, 'blank rsrp/sinr must not coerce to 0');
assert.strictEqual(bKey.thermal.status, 'na', 'blank cpu_temp_c/modem_temp_c must be na, not 0.0C');
assert.strictEqual(bKey.storage.status, 'na', 'blank free_kb and false used_pct must be na, not 0KB');

// 6) v1.2.0 precision: standby 5G + healthy wired WAN must NOT be capped at 70 (warn)
const standbyM = mod.computeHealthScores({{
  wan: {{ probed: true, default_route: true, default_iface: 'eth1', carrier_up: true, v6_default_route: true }},
  modem_5g: {{ pdp_active: false, band: 'N78' }},
  dns: {{ probed: true, running: true, port_enabled: true, upstream_count: null }},
  firewall: {{ probed: true, fw4_present: true, syn_flood: true }},
  conntrack: {{ count: 100, max: 65536 }},
  memory: {{ MemTotal: 1000000, MemAvailable: null }},
  dmesg_errors: Array.from({{ length: 12 }}, (_, i) => 'usb 1-1: reset high-speed USB device ' + i)
}});
const sKey = Object.fromEntries(standbyM.axes.map(a => [a.key, a]));
assert.ok(sKey.wan_5g.score >= 85 && sKey.wan_5g.status === 'ok', 'standby 5G + healthy wired WAN should be ok >=85, got ' + sKey.wan_5g.score);
assert.strictEqual(sKey.dns.status, 'na', 'null dns.upstream_count must remain unprobed, not 0');
assert.strictEqual(sKey.firewall.score, 100, 'unrelated USB dmesg errors must not penalize Firewall');
assert.strictEqual(sKey.storage.status, 'na', 'missing MemAvailable must not fabricate 100% RAM usage');

// 7) v1.2.0 min score allows 0 (no artificial floor of 10)
const worstM = mod.computeHealthScores({{
  firewall: {{ probed: true, fw4_present: false, syn_flood: false }},
  conntrack: {{ count: 65000, max: 65536 }},
  dmesg_errors: ['nf_conntrack: table full', 'netfilter error 1', 'netfilter error 2', 'firewall drop']
}});
const wKey = Object.fromEntries(worstM.axes.map(a => [a.key, a]));
assert.strictEqual(wKey.firewall.score, 0, 'worst score should be allowed to reach 0');

// 8) v1.2.0 renderHealthPanel shows probedCount/6
const panelEl = mod.renderHealthPanel(goodSnap, {{ mode: 'full' }});
function collectText(node) {{
  if (node == null) return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  let out = node.textContent || '';
  if (Array.isArray(node.children)) out += node.children.map(collectText).join('');
  return out;
}}
assert.ok(collectText(panelEl).includes('6/6'), 'health panel should display probedCount/6');

// 9) v1.2.0 Safe DOM Markdown renderer (zero innerHTML, rejects javascript: links, escapes HTML)
assert.strictEqual(typeof mod.renderMarkdownNodes, 'function');
const mdNodes = mod.renderMarkdownNodes(
  '# 诊断结论\\n\\n**关键发现** 与 `eth1` 状态：\\n\\n- 第一项 [文档](https://openwrt.org/docs)\\n- 恶意 [点我](javascript:alert(1))\\n- 脚本 <script>alert(1)</script>\\n\\n```sh\\nuci show network\\n```'
);
assert.ok(Array.isArray(mdNodes) && mdNodes.length >= 4);
function walkNodes(nodes, fn) {{
  (Array.isArray(nodes) ? nodes : [nodes]).forEach(n => {{
    if (!n || typeof n !== 'object') return;
    fn(n);
    if (Array.isArray(n.children)) walkNodes(n.children, fn);
  }});
}}
let foundHeading = false, foundBold = false, foundInlineCode = false, foundPreCode = false, foundCopyBtn = false, foundSafeLink = false, foundUnsafeLink = false, foundRawInner = false, foundScriptTag = false;
walkNodes(mdNodes, n => {{
  if (n._innerHTML && n._innerHTML.length > 0) foundRawInner = true;
  if (n.tagName === 'SCRIPT') foundScriptTag = true;
  if (/^H[1-6]$/.test(n.tagName)) foundHeading = true;
  if (n.tagName === 'STRONG') foundBold = true;
  if (n.tagName === 'CODE' && (n.attrs['class'] || '').includes('zai-md-inline-code')) foundInlineCode = true;
  if (n.tagName === 'PRE') foundPreCode = true;
  if (n.tagName === 'BUTTON' && (n.attrs['class'] || '').includes('zai-copy-btn')) foundCopyBtn = true;
  if (n.tagName === 'A') {{
    const href = String(n.attrs.href || '');
    if (href === 'https://openwrt.org/docs' && String(n.attrs.rel || '').includes('noopener')) foundSafeLink = true;
    if (/^javascript:/i.test(href)) foundUnsafeLink = true;
  }}
}});
assert.ok(foundHeading && foundBold && foundInlineCode && foundPreCode && foundCopyBtn && foundSafeLink, 'Markdown nodes missing expected elements');
assert.ok(!foundUnsafeLink, 'javascript: links must be rejected');
assert.ok(!foundRawInner, 'renderMarkdownNodes must never touch innerHTML');
assert.ok(!foundScriptTag, 'raw <script> must stay inert text');
assert.ok(collectText({{ children: mdNodes }}).includes('<script>alert(1)</script>'), 'escaped script text should remain readable as text');

// 10) v1.2.0 buildApiMessages strips uiOnly, caps at 16, drops leading assistant, coalesces same role
assert.strictEqual(typeof mod.buildApiMessages, 'function');
const hist = [
  {{ role: 'assistant', content: 'welcome', uiOnly: false }},
  {{ role: 'user', content: 'q1' }},
  {{ role: 'assistant', content: '⚠ error banner', uiOnly: true }},
  {{ role: 'user', content: 'q2' }},
  {{ role: 'assistant', content: 'a2' }}
];
const apiMsgs = mod.buildApiMessages(hist);
assert.strictEqual(apiMsgs[0].role, 'user', 'must drop leading assistant');
assert.ok(!apiMsgs.some(m => m.content.includes('error banner')), 'must strip uiOnly items');
assert.strictEqual(apiMsgs.length, 2, 'adjacent user messages after stripping uiOnly must coalesce');
assert.ok(apiMsgs[0].content.includes('q1') && apiMsgs[0].content.includes('q2'));

const bigHist = [];
for (let i = 0; i < 24; i++) bigHist.push({{ role: i % 2 === 0 ? 'user' : 'assistant', content: 'm' + i }});
const capped = mod.buildApiMessages(bigHist);
assert.ok(capped.length <= 16 && capped[0].role === 'user');

// 11) Final review fix (Important #5): mocked reply+job_id resolves directly without polling, and in-flight cancel cancels returned job_id
let pollCalls = 0;
let cancelIds = [];
let resolveStart = null;
const rpc2 = {{
  declare: (spec) => (...args) => {{
    if (spec.method === 'get_config') return Promise.resolve({{ model: 'test-m', include_snapshot: false }});
    if (spec.method === 'snapshot') return Promise.resolve({{ ok: true, snapshot: {{}} }});
    if (spec.method === 'chat_start') return new Promise(r => {{ resolveStart = r; }});
    if (spec.method === 'chat_poll') {{ pollCalls++; return Promise.resolve({{ ok: false, error: 'job_not_found' }}); }}
    if (spec.method === 'chat_cancel') {{ cancelIds.push(args[0]); return Promise.resolve({{ ok: true }}); }}
    return Promise.resolve({{ ok: false }});
  }}
}};
globalThis.document = {{
  activeElement: null,
  body: {{ style: {{}}, appendChild(el) {{ el.parentNode = this; }}, removeChild(el) {{ el.parentNode = null; }} }},
  head: {{ appendChild() {{}} }},
  getElementById: () => ({{}}),
  createElement: (t) => makeEl(t, {{}}),
  addEventListener() {{}},
  removeEventListener() {{}}
}};
const mod2 = new Function('baseclass', 'rpc', 'L', 'E', src)(baseclass, rpc2, L, makeEl);
(async () => {{
  await mod2.open('hi-mock');
  assert.strictEqual(typeof resolveStart, 'function');
  resolveStart({{ ok: true, mocked: true, job_id: 'mock_job_0001', reply: 'mock-ok' }});
  await new Promise(r => setTimeout(r, 10));
  assert.strictEqual(pollCalls, 0, 'reply with mocked job_id must NOT call chat_poll');
  assert.ok(mod2._history.some(m => m.content === 'mock-ok'), 'mocked reply must append to history');

  // Cancel while chat_start is still in flight -> must cancel returned job_id once promise settles
  mod2._sendPrompt('cancel-in-flight');
  mod2.close();
  resolveStart({{ ok: true, job_id: 'late_job_99' }});
  await new Promise(r => setTimeout(r, 10));
  assert.deepStrictEqual(cancelIds, ['late_job_99'], 'closing while chat_start in flight must cancel late job_id');

  // Patch v1.2.1: macOS Option+A (ev.key === 'å', ev.code === 'KeyA') triggers drawer open
  let winListeners = {{}};
  globalThis.window = {{ addEventListener(ev, fn) {{ (winListeners[ev] = winListeners[ev] || []).push(fn); }} }};
  const mod3 = new Function('baseclass', 'rpc', 'L', 'E', src)(baseclass, rpc2, L, makeEl);
  let openedCount = 0;
  mod3.open = () => {{ openedCount++; return Promise.resolve(); }};
  assert.ok(Array.isArray(winListeners.keydown) && winListeners.keydown.length > 0);
  winListeners.keydown.forEach(fn => fn({{ altKey: true, ctrlKey: false, metaKey: false, key: 'å', code: 'KeyA', target: {{ tagName: 'DIV' }}, preventDefault() {{}} }}));
  assert.strictEqual(openedCount, 1, 'macOS Option+A (code KeyA) must open AI drawer');
  delete globalThis.window;

  console.log('ai-viz-ok');
}})().catch(e => {{ console.error(e); process.exit(1); }});
"""
        res = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("ai-viz-ok", res.stdout)


if __name__ == "__main__":
    unittest.main()
