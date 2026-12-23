'use strict';

import { readfile, writefile, unlink, popen, access, glob } from 'fs';
import { cursor } from 'uci';

const SYSROOT = getenv('ZWRT_AI_SYSROOT') || '';

function sp(p) {
	return SYSROOT ? (SYSROOT + p) : p;
}

function readTrim(p) {
	let s = readfile(sp(p));
	return s != null ? trim(s) : '';
}

function maskKey(k) {
	if (type(k) != 'string' || !length(k)) return '';
	if (length(k) <= 8) return '***';
	return substr(k, 0, 4) + '***' + substr(k, length(k) - 4);
}

function isSafeEndpoint(u) {
	if (type(u) != 'string' || length(u) < 10 || length(u) > 256)
		return false;
	if (substr(u, 0, 8) != 'https://' && substr(u, 0, 7) != 'http://')
		return false;
	let bad = ['"', "'", ' ', '\n', '\r', '\t', ';', '|', '&', '$', '`', '<', '>'];
	for (let ch in bad) {
		if (index(u, ch) >= 0) return false;
	}
	return true;
}

function isSafeModel(m) {
	return type(m) == 'string' && length(m) >= 1 && length(m) <= 96 && !!match(m, /^[A-Za-z0-9._:\/-]+$/);
}

function redactText(s) {
	if (type(s) != 'string') return '';
	// Redact MAC addresses and long numeric identifiers (IMSI/IMEI/ICCID)
	let out = replace(s, /[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}/g, '<MAC>');
	out = replace(out, /\b[0-9]{14,20}\b/g, '<ID>');
	return out;
}

function isLoopbackDns(addr) {
	let a = lc(trim('' + (addr || '')));
	return a == '' || a == '127.0.0.1' || a == '::1' || a == '0.0.0.0' || a == 'localhost';
}

function isGeneralStaticDns(addr) {
	let a = lc(trim('' + (addr || '')));
	if (isLoopbackDns(a)) return false;
	if (substr(a, 0, 1) == '/') return false;
	return true;
}

function readWanInfo() {
	let raw = readfile(sp('/proc/net/route'));
	if (raw == null)
		return { probed: false, default_route: false, default_iface: '', carrier_up: null };
	let lines = split(raw, '\n');
	for (let i = 1; i < length(lines); i++) {
		let ln = trim(lines[i]);
		if (!length(ln)) continue;
		let cols = split(ln, /[ \t]+/);
		if (length(cols) >= 4 && cols[1] == '00000000') {
			let fl = hex(cols[3]);
			if (fl == fl && (fl & 1) != 0) {
				let iface = '' + cols[0];
				let op = readTrim('/sys/class/net/' + iface + '/operstate');
				let up = (op == 'up' || op == 'unknown') ? true : (op == 'down' ? false : null);
				return { probed: true, default_route: true, default_iface: iface, carrier_up: up };
			}
		}
	}
	return { probed: true, default_route: false, default_iface: '', carrier_up: null };
}

function readDnsInfo(c) {
	let port_enabled = true;
	let noresolv = false;
	let static_count = 0;
	let seen_uci = false;
	if (type(c.foreach) == 'function') {
		c.foreach('dhcp', 'dnsmasq', function(s) {
			if (seen_uci) return;
			seen_uci = true;
			if ('' + (s.port ?? '') == '0')
				port_enabled = false;
			if ('' + (s.noresolv ?? '') == '1')
				noresolv = true;
			let sv = s.server;
			if (type(sv) == 'array') {
				for (let item in sv) {
					if (isGeneralStaticDns(item)) static_count++;
				}
			} else if (type(sv) == 'string' && isGeneralStaticDns(sv)) {
				static_count++;
			}
		});
	}

	let resRaw = null;
	let upstream_count = 0;
	if (noresolv) {
		upstream_count = static_count;
	} else {
		let autoRaw = readfile(sp('/tmp/resolv.conf.d/resolv.conf.auto'));
		resRaw = (autoRaw != null) ? autoRaw : readfile(sp('/etc/resolv.conf'));
		if (resRaw != null) {
			for (let ln in split(resRaw, '\n')) {
				let m = match(trim(ln), /^nameserver[ \t]+([^ \t#]+)/);
				if (m && !isLoopbackDns(m[1]))
					upstream_count++;
			}
		}
		upstream_count += static_count;
	}

	let running = false;
	let saw_pid_file = false;
	let pidFiles = [];
	let g1 = glob(sp('/var/run/dnsmasq/*.pid'));
	let g2 = glob(sp('/tmp/run/dnsmasq/*.pid'));
	if (type(g1) == 'array') { for (let p in g1) push(pidFiles, p); }
	if (type(g2) == 'array') { for (let p in g2) push(pidFiles, p); }
	for (let pf in pidFiles) {
		saw_pid_file = true;
		let ptxt = readfile(pf);
		let pstr = ptxt != null ? trim(ptxt) : '';
		if (match(pstr, /^[0-9]+$/)) {
			if (SYSROOT || access('/proc/' + pstr + '/comm', 'r')) {
				running = true;
				break;
			}
		}
	}

	let probed = (resRaw != null || saw_pid_file || seen_uci || !SYSROOT);
	return { probed, running, port_enabled, upstream_count };
}

function readFirewallInfo(c, ctMax) {
	let fw4_present = !!access(sp('/usr/sbin/fw4'), 'x')
		|| !!access(sp('/sbin/fw4'), 'x')
		|| !!access(sp('/etc/config/firewall'), 'r');
	let syn_flood = null;
	if (type(c.foreach) == 'function') {
		let seen_fw = false;
		c.foreach('firewall', 'defaults', function(s) {
			if (seen_fw) return;
			seen_fw = true;
			let v = (s.synflood_protect != null)
				? ('' + s.synflood_protect)
				: ((s.syn_flood != null) ? ('' + s.syn_flood) : '0');
			syn_flood = (v == '1');
		});
	}
	let probed = (fw4_present || ctMax > 0 || syn_flood != null);
	return { probed, fw4_present, syn_flood };
}

function readStorageInfo() {
	if (SYSROOT) {
		let raw = readTrim('/tmp/mock-overlay-df');
		if (length(raw)) {
			let cols = split(raw, /[ \t]+/);
			if (length(cols) >= 2 && match(cols[0], /^[0-9]+$/) && match(cols[1], /^[0-9]+$/)) {
				let tot = int(cols[0]);
				let fr = int(cols[1]);
				if (tot == tot && fr == fr && tot > 0) {
					let used = tot > fr ? (tot - fr) : 0;
					return { total_kb: tot, free_kb: fr, used_pct: int((used * 100) / tot) };
				}
			}
		}
		return { total_kb: null, free_kb: null, used_pct: null };
	}
	let fd = popen('df -Pk /overlay 2>/dev/null || df -Pk / 2>/dev/null', 'r');
	if (!fd)
		return { total_kb: null, free_kb: null, used_pct: null };
	let out = fd.read('all') || '';
	fd.close();
	let lines = split(trim(out), '\n');
	if (length(lines) >= 2) {
		let cols = split(trim(lines[1]), /[ \t]+/);
		if (length(cols) >= 4 && match(cols[1], /^[0-9]+$/) && match(cols[3], /^[0-9]+$/)) {
			let tot = int(cols[1]);
			let fr = int(cols[3]);
			if (tot == tot && fr == fr && tot > 0) {
				let used = tot > fr ? (tot - fr) : 0;
				return { total_kb: tot, free_kb: fr, used_pct: int((used * 100) / tot) };
			}
		}
	}
	return { total_kb: null, free_kb: null, used_pct: null };
}

function collectSanitizedSnapshot() {
	let c = cursor();
	let ctCount = int(readTrim('/proc/sys/net/netfilter/nf_conntrack_count') || '0');
	let ctMax = int(readTrim('/proc/sys/net/netfilter/nf_conntrack_max') || '0');
	if (ctCount != ctCount) ctCount = 0;
	if (ctMax != ctMax) ctMax = 0;
	let snap = {
		device: {
			board: readTrim('/tmp/sysinfo/board_name') || 'generic',
			model: readTrim('/tmp/sysinfo/model') || 'ZWRT Router',
			uptime: readTrim('/proc/uptime'),
			loadavg: readTrim('/proc/loadavg')
		},
		memory: {},
		conntrack: {
			count: ctCount,
			max: ctMax
		},
		wan: readWanInfo(),
		dns: readDnsInfo(c),
		firewall: readFirewallInfo(c, ctMax),
		storage: readStorageInfo(),
		turboacc: {
			fastpath: '' + (c.get('turboacc', 'config', 'fastpath') || 'disabled'),
			hw_offload: (c.get('turboacc', 'config', 'fastpath_fo_hw') == '1'),
			fullcone: '' + (c.get('turboacc', 'config', 'fullcone') || '0'),
			tcp_cc: readTrim('/proc/sys/net/ipv4/tcp_congestion_control') || 'cubic'
		},
		fan: {
			mode: '' + (c.get('zwrt_fancontrol', 'settings', 'mode') || 'n/a'),
			cpu_temp_c: null
		},
		modem_5g: null,
		zram_swap: readTrim('/proc/swaps'),
		dmesg_errors: []
	};

	let mem = readfile(sp('/proc/meminfo')) || '';
	for (let line in split(mem, '\n')) {
		let m = match(line, /^(MemTotal|MemAvailable|SwapTotal|SwapFree):\s+([0-9]+)/);
		if (m) snap.memory[m[1]] = int(m[2]);
	}

	let tz = readTrim('/sys/class/thermal/thermal_zone0/temp');
	if (length(tz) && match(tz, /^[0-9]+$/))
		snap.fan.cpu_temp_c = int(tz) / 1000.0;

	let fmRaw = readfile(sp('/tmp/fm350.cache.status'));
	if (fmRaw) {
		let fm = null;
		try { fm = json(fmRaw); } catch (e) {}
		if (fm && fm.status) {
			let sig = fm.status.signal || {};
			let pdp = fm.status.pdp || {};
			let tmp = fm.status.temperature || {};
			// Explicitly whitelist only non-PII RF/link metrics (never IMEI/IMSI/ICCID/IP)
			snap.modem_5g = {
				pdp_active: !!pdp.active,
				apn: '' + (pdp.apn || ''),
				operator: '' + (sig.operator_name || ''),
				rat: '' + (sig.rat || ''),
				band: '' + (sig.band || ''),
				bandwidth: '' + (sig.bandwidth || ''),
				rsrp: sig.rsrp,
				sinr: sig.sinr,
				rsrq: sig.rsrq,
				modem_temp_c: tmp.modem
			};
		}
	}

	if (SYSROOT) {
		let mockLog = readfile(sp('/tmp/mock-dmesg-err')) || '';
		for (let line in split(mockLog, '\n')) {
			if (length(trim(line)))
				push(snap.dmesg_errors, redactText(trim(line)));
		}
	} else {
		let fd = popen('dmesg -l err,warn 2>/dev/null | tail -n 20', 'r');
		if (fd) {
			let raw = fd.read('all') || '';
			fd.close();
			for (let line in split(raw, '\n')) {
				if (length(trim(line)))
					push(snap.dmesg_errors, redactText(substr(trim(line), 0, 220)));
			}
		}
	}

	return snap;
}

const SYSTEM_PROMPT = '你是 ZWRT (OpenWrt/ImmortalWrt) 路由器嵌入式网络运维专家。请基于提供的脱敏系统诊断快照，给出简洁、直接、可执行的中文排查建议（优先使用 uci、nft、ip、iw、logread 等标准命令，绝不猜测未出现的数据）。';

const methods = {
	get_config: {
		call: function() {
			let c = cursor();
			let key = '' + (c.get('zwrt_ai', 'main', 'api_key') || '');
			return {
				ok: true,
				version: '1.1.0',
				preset: '' + (c.get('zwrt_ai', 'main', 'preset') || 'deepseek'),
				endpoint: '' + (c.get('zwrt_ai', 'main', 'endpoint') || 'https://api.deepseek.com/v1/chat/completions'),
				model: '' + (c.get('zwrt_ai', 'main', 'model') || 'deepseek-chat'),
				has_api_key: length(key) > 0,
				api_key_masked: maskKey(key),
				timeout_sec: int(c.get('zwrt_ai', 'main', 'timeout_sec') || '45'),
				include_snapshot: (c.get('zwrt_ai', 'main', 'include_snapshot') != '0')
			};
		}
	},

	save_config: {
		args: { preset: 'deepseek', endpoint: '', model: '', api_key: '', clear_key: false, timeout_sec: 45, include_snapshot: true },
		call: function(req) {
			let preset = trim('' + (req.args.preset || 'custom'));
			let endpoint = trim('' + (req.args.endpoint || ''));
			let model = trim('' + (req.args.model || ''));
			let tout = int(req.args.timeout_sec || 45);
			if (!isSafeEndpoint(endpoint)) return { ok: false, error: 'invalid_endpoint' };
			if (!isSafeModel(model)) return { ok: false, error: 'invalid_model' };
			if (tout < 5 || tout > 120) tout = 45;

			let c = cursor();
			c.set('zwrt_ai', 'main', 'provider');
			c.set('zwrt_ai', 'main', 'preset', substr(preset, 0, 24));
			c.set('zwrt_ai', 'main', 'endpoint', endpoint);
			c.set('zwrt_ai', 'main', 'model', model);
			c.set('zwrt_ai', 'main', 'timeout_sec', '' + tout);
			c.set('zwrt_ai', 'main', 'include_snapshot', req.args.include_snapshot === false ? '0' : '1');
			if (req.args.clear_key) {
				c.set('zwrt_ai', 'main', 'api_key', '');
			} else if (type(req.args.api_key) == 'string' && length(trim(req.args.api_key)) > 0) {
				let k = trim(req.args.api_key);
				if (index(k, '\n') >= 0 || index(k, '\r') >= 0 || length(k) > 256)
					return { ok: false, error: 'invalid_api_key' };
				c.set('zwrt_ai', 'main', 'api_key', k);
			}
			c.commit('zwrt_ai');
			return { ok: true };
		}
	},

	snapshot: {
		call: function() {
			return { ok: true, snapshot: collectSanitizedSnapshot() };
		}
	},

	chat: {
		args: { messages: [], attach_snapshot: true },
		call: function(req) {
			let c = cursor();
			let endpoint = trim('' + (c.get('zwrt_ai', 'main', 'endpoint') || ''));
			let model = trim('' + (c.get('zwrt_ai', 'main', 'model') || ''));
			let api_key = trim('' + (c.get('zwrt_ai', 'main', 'api_key') || ''));
			let tout = int(c.get('zwrt_ai', 'main', 'timeout_sec') || '45');
			if (tout < 5 || tout > 120) tout = 45;

			if (!isSafeEndpoint(endpoint) || !isSafeModel(model))
				return { ok: false, error: 'provider_not_configured' };

			let rawMsgs = req.args && req.args.messages;
			if (type(rawMsgs) != 'array' || length(rawMsgs) == 0)
				return { ok: false, error: 'empty_messages' };

			let sysContent = SYSTEM_PROMPT;
			if (req.args.attach_snapshot !== false) {
				sysContent += '\n\n当前路由器脱敏诊断快照(JSON):\n' + sprintf('%J', collectSanitizedSnapshot());
			}

			let outMsgs = [{ role: 'system', content: sysContent }];
			let startIdx = length(rawMsgs) > 10 ? (length(rawMsgs) - 10) : 0;
			for (let i = startIdx; i < length(rawMsgs); i++) {
				let item = rawMsgs[i];
				if (type(item) != 'object') continue;
				let role = (item.role == 'assistant') ? 'assistant' : 'user';
				let txt = substr(trim('' + (item.content || '')), 0, 4000);
				if (length(txt))
					push(outMsgs, { role, content: txt });
			}

			let reqBody = {
				model,
				messages: outMsgs,
				temperature: 0.3
			};

			if (SYSROOT) {
				return {
					ok: true,
					mocked: true,
					model,
					reply: '【模拟诊断】已收到脱敏快照与 ' + (length(outMsgs) - 1) + ' 条对话，系统状态正常。',
					attached_snapshot: (req.args.attach_snapshot !== false)
				};
			}

			let uid = replace(readTrim('/proc/sys/kernel/random/uuid') || sprintf('%d-%d', time(), length(sysContent)), /[^A-Za-z0-9-]/g, '');
			let bodyFile = '/tmp/.zwrt-ai-body-' + uid + '.json';
			let cfgFile = '/tmp/.zwrt-ai-curl-' + uid + '.cfg';
			let outFile = '/tmp/.zwrt-ai-out-' + uid + '.json';

			writefile(bodyFile, sprintf('%J', reqBody), 0600);
			let curlCfg = 'url = "' + endpoint + '"\n' +
				'header = "Content-Type: application/json"\n' +
				'max-time = ' + tout + '\n' +
				'connect-timeout = 10\n';
			if (length(api_key) > 0)
				curlCfg += 'header = "Authorization: Bearer ' + replace(api_key, /"/g, '') + '"\n';
			writefile(cfgFile, curlCfg, 0600);

			let rc = system(['curl', '-sS', '-K', cfgFile, '-X', 'POST', '--data-binary', '@' + bodyFile, '-o', outFile]);
			let rawResp = readfile(outFile) || '';
			unlink(bodyFile);
			unlink(cfgFile);
			unlink(outFile);

			if (rc != 0 || !length(rawResp))
				return { ok: false, error: 'upstream_request_failed', curl_rc: rc };

			let parsed = null;
			try { parsed = json(rawResp); } catch (e) {}
			if (!parsed)
				return { ok: false, error: 'invalid_json_response', detail: substr(rawResp, 0, 240) };
			if (parsed.error)
				return { ok: false, error: 'api_error', detail: '' + (parsed.error.message || parsed.error) };

			let reply = parsed.choices && parsed.choices[0] && parsed.choices[0].message && parsed.choices[0].message.content;
			if (type(reply) != 'string')
				return { ok: false, error: 'empty_ai_reply' };

			return { ok: true, model, reply };
		}
	}
};

return { 'luci.zwrt_ai': methods };
