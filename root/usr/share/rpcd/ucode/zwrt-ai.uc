'use strict';

import { readfile, writefile, unlink, popen, access } from 'fs';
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

function collectSanitizedSnapshot() {
	let c = cursor();
	let snap = {
		device: {
			board: readTrim('/tmp/sysinfo/board_name') || 'generic',
			model: readTrim('/tmp/sysinfo/model') || 'ZWRT Router',
			uptime: readTrim('/proc/uptime'),
			loadavg: readTrim('/proc/loadavg')
		},
		memory: {},
		conntrack: {
			count: int(readTrim('/proc/sys/net/netfilter/nf_conntrack_count') || '0'),
			max: int(readTrim('/proc/sys/net/netfilter/nf_conntrack_max') || '0')
		},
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
				version: '1.0.0',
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
