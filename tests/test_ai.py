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
        self.assertIn("PKG_VERSION:=1.1.0", makefile)
        self.assertIn("PKGARCH:=all", makefile)
        self.assertNotIn("python3", makefile)
        self.assertNotIn("$$f", makefile)

        css = (ROOT / "htdocs/luci-static/resources/zwrt-ai/ai.css").read_text(encoding="utf-8")
        clean_css = re.sub(r"/\*[\s\S]*?\*/", "", css)
        self.assertEqual(clean_css.count("{"), clean_css.count("}"))
        self.assertIn(':root[data-theme="dark"] .zai-drawer', css)
        self.assertIn("prefers-reduced-motion: reduce", css)
        self.assertIn('html[data-aurora-motion="off"]', css)
        # Final review fix (Important #6): focus ring on radar dot must use visible accent stroke, not white
        self.assertIn("stroke: var(--zw-accent", css)

        drawer_js = (ROOT / "htdocs/luci-static/resources/zwrt-ai/drawer.js").read_text(encoding="utf-8")
        self.assertIn("'require baseclass'", drawer_js)
        self.assertIn("zwrt:open-ai", drawer_js)
        self.assertIn("computeHealthScores", drawer_js)

        overview_js = (ROOT / "htdocs/luci-static/resources/view/zwrt-ai/overview.js").read_text(encoding="utf-8")
        self.assertIn("renderHealthPanel", overview_js)

        uc = (ROOT / "root/usr/share/rpcd/ucode/zwrt-ai.uc").read_text(encoding="utf-8")
        self.assertNotIn("(?:", uc)
        self.assertNotIn("/\\x00/", uc)
        self.assertIn("'-K', cfgFile", uc, "API key must go via 0600 curl config, never argv")
        self.assertIn("synflood_protect", uc)
        self.assertIn("127.0.0.1", uc)
        self.assertIn("type(c.foreach) == 'function'", uc)
        self.assertIn("version: '1.1.0'", uc)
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
                """'use strict';
let store = {
	zwrt_ai: { main: { '.type': 'provider', preset: 'deepseek', endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-chat', api_key: 'sk-super-secret-998877', timeout_sec: '45', include_snapshot: '1' } },
	turboacc: { config: { fastpath: 'flow_offloading', fastpath_fo_hw: '1', fullcone: '1' } },
	zwrt_fancontrol: { settings: { mode: 'auto' } },
	firewall: { cfg01: { '.type': 'defaults', synflood_protect: '1' } },
	dhcp: { dns0: { '.type': 'dnsmasq', port: '53' } }
};
export function cursor() {
	return {
		get: (p, s, o) => (store[p] && store[p][s]) ? store[p][s][o] : null,
		set: (p, s, o, v) => {
			if (!store[p]) store[p] = {};
			if (!store[p][s]) store[p][s] = {};
			if (v == null) store[p][s]['.type'] = o;
			else store[p][s][o] = v;
		},
		foreach: (p, t, cb) => {
			if (!store[p]) return;
			for (let k in keys(store[p])) {
				if (store[p][k]['.type'] == t) {
					let cp = { '.name': k };
					for (let fk in keys(store[p][k])) cp[fk] = store[p][k][fk];
					cb(cp);
				}
			}
		},
		commit: () => true
	};
};
""",
                encoding="utf-8",
            )
            sr = root / "sr"
            for rel, txt in (
                ("tmp/sysinfo/board_name", "airpi,ap3000m\n"),
                ("tmp/sysinfo/model", "AirPi AP3000M\n"),
                ("proc/uptime", "3600.00 3500.00\n"),
                ("proc/loadavg", "0.10 0.08 0.05 1/80 12\n"),
                ("proc/meminfo", "MemTotal: 1010120 kB\nMemAvailable: 750000 kB\nSwapTotal: 504828 kB\nSwapFree: 504828 kB\n"),
                ("proc/swaps", "/dev/zram0 partition 504828 0 100\n"),
                ("proc/sys/net/netfilter/nf_conntrack_count", "240\n"),
                ("proc/sys/net/netfilter/nf_conntrack_max", "65536\n"),
                ("proc/sys/net/ipv4/tcp_congestion_control", "bbr\n"),
                ("proc/net/route", "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\neth1\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"),
                ("sys/class/net/eth1/operstate", "up\n"),
                ("tmp/resolv.conf.d/resolv.conf.auto", "nameserver 223.5.5.5\nnameserver 119.29.29.29\nnameserver 127.0.0.1\n"),
                ("var/run/dnsmasq/dnsmasq.pid", "1234\n"),
                ("etc/config/firewall", "config defaults\n\toption synflood_protect '1'\n"),
                ("tmp/mock-overlay-df", "102400 77400\n"),
                ("sys/class/thermal/thermal_zone0/temp", "49200\n"),
                ("tmp/mock-dmesg-err", "wifi0: client aa:bb:cc:dd:ee:ff disassoc imsi 460115674800448\n"),
                ("tmp/fm350.cache.status", json.dumps({
                    "status": {
                        "pdp": {"active": True, "apn": "ctnet", "ipv4": "10.99.88.77"},
                        "signal": {"operator_name": "中国电信", "rat": "5G NR SA", "band": "N78", "bandwidth": "100MHz", "rsrp": -84, "sinr": 21, "rsrq": -9, "imei": "861234567890123"},
                        "temperature": {"modem": 45.5}
                    }
                })),
            ):
                p = sr / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(txt, encoding="utf-8")

            harness = root / "run.uc"
            harness.write_text(
                f"""'use strict';
let fn = loadfile('{ROOT / "root/usr/share/rpcd/ucode/zwrt-ai.uc"}', {{ raw_mode: true }});
let m = fn()['luci.zwrt_ai'];
let cfg = m.get_config.call();
let bad = m.save_config.call({{ args: {{ endpoint: 'javascript:alert(1)', model: 'x' }} }});
let snap = m.snapshot.call();
let chat = m.chat.call({{ args: {{ messages: [{{ role: 'user', content: '体检一下网络' }}], attach_snapshot: true }} }});
print(sprintf('%J\\n', {{ cfg, bad, snap, chat }}));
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
            self.assertFalse(out["bad"]["ok"])
            snap_str = json.dumps(out["snap"]["snapshot"], ensure_ascii=False)
            self.assertNotIn("861234567890123", snap_str, "IMEI must be stripped")
            self.assertNotIn("10.99.88.77", snap_str, "WAN IP must be stripped")
            self.assertNotIn("aa:bb:cc:dd:ee:ff", snap_str, "MAC must be redacted in dmesg")
            self.assertNotIn("460115674800448", snap_str, "IMSI must be redacted in dmesg")
            self.assertNotIn("223.5.5.5", snap_str, "DNS IP must never leak in snapshot")
            self.assertNotIn("119.29.29.29", snap_str, "DNS IP must never leak in snapshot")
            self.assertNotIn("0101A8C0", snap_str, "Gateway hex must never leak in snapshot")
            self.assertEqual(out["cfg"]["version"], "1.1.0")
            self.assertEqual(out["snap"]["snapshot"]["modem_5g"]["band"], "N78")
            self.assertEqual(out["snap"]["snapshot"]["wan"], {"probed": True, "default_route": True, "default_iface": "eth1", "carrier_up": True})
            self.assertEqual(out["snap"]["snapshot"]["dns"]["upstream_count"], 2)
            self.assertTrue(out["snap"]["snapshot"]["dns"]["running"])
            self.assertTrue(out["snap"]["snapshot"]["firewall"]["fw4_present"])
            self.assertTrue(out["snap"]["snapshot"]["firewall"]["syn_flood"])
            self.assertEqual(out["snap"]["snapshot"]["storage"]["total_kb"], 102400)
            self.assertEqual(out["snap"]["snapshot"]["storage"]["free_kb"], 77400)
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
const goodM = mod.computeHealthScores({{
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
}});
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
console.log('ai-viz-ok');
"""
        res = subprocess.run([NODE, "-e", script], capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        self.assertIn("ai-viz-ok", res.stdout)


if __name__ == "__main__":
    unittest.main()
