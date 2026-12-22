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
        self.assertIn("PKG_VERSION:=1.0.0", makefile)
        self.assertIn("PKGARCH:=all", makefile)
        self.assertNotIn("python3", makefile)
        self.assertNotIn("$$f", makefile)

        css = (ROOT / "htdocs/luci-static/resources/zwrt-ai/ai.css").read_text(encoding="utf-8")
        clean_css = re.sub(r"/\*[\s\S]*?\*/", "", css)
        self.assertEqual(clean_css.count("{"), clean_css.count("}"))
        self.assertIn(':root[data-theme="dark"] .zai-drawer', css)

        drawer_js = (ROOT / "htdocs/luci-static/resources/zwrt-ai/drawer.js").read_text(encoding="utf-8")
        self.assertIn("'require baseclass'", drawer_js)
        self.assertIn("zwrt:open-ai", drawer_js)

        uc = (ROOT / "root/usr/share/rpcd/ucode/zwrt-ai.uc").read_text(encoding="utf-8")
        self.assertNotIn("(?:", uc)
        self.assertNotIn("/\\x00/", uc)
        self.assertIn("'-K', cfgFile", uc, "API key must go via 0600 curl config, never argv")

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
	zwrt_fancontrol: { settings: { mode: 'auto' } }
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
            self.assertEqual(out["snap"]["snapshot"]["modem_5g"]["band"], "N78")
            self.assertTrue(out["chat"]["ok"])


if __name__ == "__main__":
    unittest.main()
