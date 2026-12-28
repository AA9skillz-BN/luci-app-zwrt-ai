'use strict';
'require baseclass';
'require rpc';

/*
 * ZWRT Ultra-Light AI Ops Slide-Over Drawer (baseclass — never wipes #view)
 * Zero Python, zero SQLite, zero resident daemon; sanitized snapshot injection.
 * SPDX-License-Identifier: MIT
 */

var callGetConfig = rpc.declare({ object: 'luci.zwrt_ai', method: 'get_config', expect: {} });
var callSnapshot = rpc.declare({ object: 'luci.zwrt_ai', method: 'snapshot', expect: {} });
var callChat = rpc.declare({ object: 'luci.zwrt_ai', method: 'chat', params: [ 'messages', 'attach_snapshot' ], expect: {} });
var callChatStart = rpc.declare({ object: 'luci.zwrt_ai', method: 'chat_start', params: [ 'messages', 'attach_snapshot' ], expect: {} });
var callChatPoll = rpc.declare({ object: 'luci.zwrt_ai', method: 'chat_poll', params: [ 'job_id' ], expect: {} });
var callChatCancel = rpc.declare({ object: 'luci.zwrt_ai', method: 'chat_cancel', params: [ 'job_id' ], expect: {} });

var QUICK_PROMPTS = [
	{ label: '网络掉线与延迟体检', text: '请结合当前路由器脱敏诊断快照，检查网络负载、conntrack、加速模式与近期错误日志，给出排查建议。' },
	{ label: '5G 信号与频段优化', text: '请分析快照中的 FM350 5G 射频参数（RSRP/SINR/RSRQ/频段/温度），判断是否需要调整频段或散热。' },
	{ label: 'TurboACC 与防火墙检查', text: '请检查当前 TurboACC 加速、BBR、FullCone 与内存/ZRAM 配置是否处于最佳状态。' },
	{ label: '分析内核报错日志', text: '请逐条解读快照里的 dmesg 警告/错误日志，区分可忽略项与需处理隐患。' }
];

function escHtml(s) {
	return String(s == null ? '' : s)
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;')
		.replace(/'/g, '&#39;');
}

function clamp(v, lo, hi) {
	return Math.max(lo, Math.min(hi, v));
}

function toFiniteNum(v) {
	if (v == null || typeof v === 'boolean') return null;
	if (typeof v === 'string' && v.trim() === '') return null;
	var n = Number(v);
	return isFinite(n) ? n : null;
}

function scoreStatus(sc) {
	if (sc == null || !isFinite(sc)) return 'na';
	if (sc >= 80) return 'ok';
	if (sc >= 50) return 'warn';
	return 'bad';
}

function fmtKbAi(kb) {
	var n = Number(kb || 0);
	if (!isFinite(n) || n < 0) n = 0;
	if (n >= 1048576) return (n / 1048576).toFixed(2) + ' GB';
	if (n >= 1024) return (n / 1024).toFixed(1) + ' MB';
	return Math.round(n) + ' KB';
}

function copyTextSafe(text, btn) {
	var str = String(text == null ? '' : text);
	function done() {
		if (!btn) return;
		var orig = btn.getAttribute ? (btn.getAttribute('data-label') || btn.textContent) : btn.textContent;
		if (btn.setAttribute && !btn.getAttribute('data-label')) btn.setAttribute('data-label', orig);
		btn.textContent = '已复制';
		setTimeout(function() { btn.textContent = orig; }, 1500);
	}
	try {
		if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(str).then(done).catch(function() {
				fallbackCopy(str, done);
			});
			return;
		}
	} catch (e) {}
	fallbackCopy(str, done);
}

function fallbackCopy(str, cb) {
	if (typeof document === 'undefined' || !document.body) return;
	try {
		var ta = document.createElement('textarea');
		ta.value = str;
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild(ta);
		ta.focus();
		ta.select();
		document.execCommand('copy');
		document.body.removeChild(ta);
		if (cb) cb();
	} catch (e) {}
}

function parseInlineMarkdown(line) {
	var out = [];
	var str = String(line == null ? '' : line);
	var re = /(\*\*[^*\n]+\*\*|`[^`\n]+`|\[[^\]\n]+\]\(([^)\s]+)\))/g;
	var last = 0;
	var m;
	while ((m = re.exec(str)) !== null) {
		if (m.index > last) out.push(str.slice(last, m.index));
		var tok = m[0];
		if (tok.slice(0, 2) === '**' && tok.slice(-2) === '**') {
			out.push(E('strong', {}, tok.slice(2, -2)));
		} else if (tok.charAt(0) === '`' && tok.charAt(tok.length - 1) === '`') {
			out.push(E('code', { 'class': 'zai-md-inline-code' }, tok.slice(1, -1)));
		} else if (tok.charAt(0) === '[') {
			var closeIdx = tok.indexOf('](');
			var label = closeIdx > 1 ? tok.slice(1, closeIdx) : tok;
			var url = m[2] || '';
			if (/^https?:\/\//i.test(url)) {
				out.push(E('a', {
					'class': 'zai-md-link',
					'href': url,
					'target': '_blank',
					'rel': 'noopener noreferrer'
				}, label));
			} else {
				out.push(label);
			}
		} else {
			out.push(tok);
		}
		last = re.lastIndex;
	}
	if (last < str.length) out.push(str.slice(last));
	return out.length ? out : [ '' ];
}

function renderMarkdownNodes(text) {
	var lines = String(text == null ? '' : text).replace(/\r\n?/g, '\n').split('\n');
	var nodes = [];
	var i = 0;
	var para = [];

	function flushPara() {
		if (!para.length) return;
		var children = [];
		for (var p = 0; p < para.length; p++) {
			if (p > 0) children.push(E('br', {}));
			var inl = parseInlineMarkdown(para[p]);
			for (var k = 0; k < inl.length; k++) children.push(inl[k]);
		}
		nodes.push(E('p', { 'class': 'zai-md-p' }, children));
		para = [];
	}

	while (i < lines.length) {
		var line = lines[i];
		var fence = line.match(/^```([A-Za-z0-9_+-]*)\s*$/);
		if (fence) {
			flushPara();
			var lang = fence[1] || 'text';
			var codeLines = [];
			i++;
			while (i < lines.length && !/^```\s*$/.test(lines[i])) {
				codeLines.push(lines[i]);
				i++;
			}
			if (i < lines.length) i++;
			var codeText = codeLines.join('\n');
			var copyBtn = E('button', {
				'type': 'button',
				'class': 'zai-copy-btn',
				'click': (function(ct) {
					return function(ev) { copyTextSafe(ct, ev && ev.currentTarget); };
				})(codeText)
			}, '复制');
			nodes.push(E('div', { 'class': 'zai-md-code-wrap' }, [
				E('div', { 'class': 'zai-md-code-head' }, [
					E('span', { 'class': 'zai-md-code-lang' }, lang),
					copyBtn
				]),
				E('pre', { 'class': 'zai-md-code' }, [
					E('code', {}, codeText)
				])
			]));
			continue;
		}

		if (/^\s*$/.test(line)) {
			flushPara();
			i++;
			continue;
		}

		var heading = line.match(/^(#{1,4})\s+(.+)$/);
		if (heading) {
			flushPara();
			var lvl = Math.min(6, heading[1].length + 2);
			nodes.push(E('h' + lvl, { 'class': 'zai-md-h is-l' + heading[1].length }, parseInlineMarkdown(heading[2])));
			i++;
			continue;
		}

		if (/^\s*[-*•]\s+/.test(line)) {
			flushPara();
			var ulItems = [];
			while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
				ulItems.push(E('li', {}, parseInlineMarkdown(lines[i].replace(/^\s*[-*•]\s+/, ''))));
				i++;
			}
			nodes.push(E('ul', { 'class': 'zai-md-list' }, ulItems));
			continue;
		}

		if (/^\s*\d+\.\s+/.test(line)) {
			flushPara();
			var olItems = [];
			while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
				olItems.push(E('li', {}, parseInlineMarkdown(lines[i].replace(/^\s*\d+\.\s+/, ''))));
				i++;
			}
			nodes.push(E('ol', { 'class': 'zai-md-list' }, olItems));
			continue;
		}

		para.push(line);
		i++;
	}
	flushPara();
	return nodes;
}

function buildApiMessages(history) {
	if (!Array.isArray(history)) return [];
	var filtered = [];
	for (var i = 0; i < history.length; i++) {
		var m = history[i];
		if (!m || m.uiOnly === true) continue;
		var role = (m.role === 'user' || m.role === 'assistant') ? m.role : null;
		var content = String(m.content == null ? '' : m.content).trim();
		if (!role || !content) continue;
		filtered.push({ role: role, content: content.slice(0, 4000) });
	}
	var sliced = filtered.slice(-16);
	while (sliced.length && sliced[0].role !== 'user') sliced.shift();
	var out = [];
	for (var j = 0; j < sliced.length; j++) {
		var cur = sliced[j];
		if (out.length && out[out.length - 1].role === cur.role) {
			out[out.length - 1].content = (out[out.length - 1].content + '\n\n' + cur.content).slice(0, 4000);
		} else {
			out.push({ role: cur.role, content: cur.content });
		}
	}
	return out;
}

function computeHealthScores(snap) {
	var s = (snap && typeof snap === 'object') ? snap : {};
	var axes = [];

	function pushAxis(key, label, score, detail) {
		var sc = (score != null && isFinite(score)) ? clamp(Math.round(score), 0, 100) : null;
		var st = scoreStatus(sc);
		var prompt = '本地健康体检显示「' + label + '」' +
			(sc != null ? ('得分 ' + sc + '/100') : '暂无采集数据') +
			'（' + detail + '），请结合当前脱敏快照给出具体排查与优化建议。';
		axes.push({ key: key, label: label, score: sc, status: st, detail: detail, prompt: prompt });
	}

	// 1. WAN / 5G
	var fm = (s.modem_5g && typeof s.modem_5g === 'object') ? s.modem_5g : null;
	var wan = (s.wan && typeof s.wan === 'object') ? s.wan : null;
	var v6Tag = (wan && wan.v6_default_route) ? ' · IPv6' : '';
	if (fm) {
		if (fm.pdp_active) {
			var wSc = 100;
			var sinr = toFiniteNum(fm.sinr);
			var rsrp = toFiniteNum(fm.rsrp);
			if (sinr != null) {
				if (sinr < 3) wSc -= 40;
				else if (sinr < 10) wSc -= 18;
			}
			if (rsrp != null) {
				if (rsrp < -112) wSc -= 35;
				else if (rsrp < -100) wSc -= 15;
				else if (rsrp < -90) wSc -= 5;
			}
			var wDet = '5G' + (fm.band ? (' ' + fm.band) : '') +
				(rsrp != null ? (' · RSRP ' + rsrp + ' dBm') : '') +
				(sinr != null ? (' · SINR ' + sinr + ' dB') : '') + v6Tag;
			pushAxis('wan_5g', 'WAN / 5G', wSc, wDet);
		} else if (wan && wan.probed !== false && wan.default_route) {
			if (wan.carrier_up === false)
				pushAxis('wan_5g', 'WAN / 5G', 55, '5G 待机 · 默认口载波断开' + (wan.default_iface ? (' (' + wan.default_iface + ')') : ''));
			else
				pushAxis('wan_5g', 'WAN / 5G', 92, '5G 待机 · 有线主用' + (wan.default_iface ? (' (' + wan.default_iface + ')') : '') + v6Tag);
		} else {
			pushAxis('wan_5g', 'WAN / 5G', 25, '5G 链路未激活且无默认路由');
		}
	} else if (wan && wan.probed !== false) {
		if (wan.default_route && wan.carrier_up !== false)
			pushAxis('wan_5g', 'WAN / 5G', 95, '默认路由正常' + (wan.default_iface ? (' (' + wan.default_iface + ')') : '') + v6Tag);
		else if (wan.default_route && wan.carrier_up === false)
			pushAxis('wan_5g', 'WAN / 5G', 55, '默认口载波断开' + (wan.default_iface ? (' (' + wan.default_iface + ')') : ''));
		else
			pushAxis('wan_5g', 'WAN / 5G', 25, '未检测到默认出口路由');
	} else {
		pushAxis('wan_5g', 'WAN / 5G', null, '未采集');
	}

	// 2. DNS
	var dns = (s.dns && typeof s.dns === 'object') ? s.dns : null;
	if (!dns || dns.probed === false) {
		pushAxis('dns', 'DNS 解析', null, '未采集');
	} else if (dns.port_enabled === false) {
		pushAxis('dns', 'DNS 解析', 75, '本地 dnsmasq 已旁路 / 外部接管');
	} else if (!dns.running) {
		pushAxis('dns', 'DNS 解析', 20, 'dnsmasq 进程未运行');
	} else {
		var upCnt = toFiniteNum(dns.upstream_count);
		if (upCnt == null) pushAxis('dns', 'DNS 解析', null, '运行中 · 上游状态未探测');
		else if (upCnt <= 0) pushAxis('dns', 'DNS 解析', 45, '运行中 · 无可用上游 DNS');
		else if (upCnt === 1) pushAxis('dns', 'DNS 解析', 85, 'dnsmasq 正常 · 1 个上游');
		else pushAxis('dns', 'DNS 解析', 100, 'dnsmasq 正常 · ' + upCnt + ' 个上游');
	}

	// 3. Firewall & Conntrack
	var fw = (s.firewall && typeof s.firewall === 'object') ? s.firewall : null;
	var ct = (s.conntrack && typeof s.conntrack === 'object') ? s.conntrack : null;
	var ctMax = toFiniteNum(ct && ct.max);
	var ctCnt = toFiniteNum(ct && ct.count);
	var hasCt = (ctMax != null && ctMax > 0 && ctCnt != null && ctCnt >= 0);
	if ((!fw || fw.probed === false) && !hasCt) {
		pushAxis('firewall', '防火墙', null, '未采集');
	} else {
		var fSc = 100;
		var ctPct = hasCt ? Math.round((ctCnt / ctMax) * 100) : 0;
		var fParts = [];
		if (fw && fw.fw4_present === false) { fSc -= 40; fParts.push('未检测到 fw4'); }
		if (fw && fw.syn_flood === false) { fSc -= 10; fParts.push('SYN 防护关'); }
		else if (fw && fw.syn_flood === true) { fParts.push('SYN 防护开'); }
		if (hasCt) {
			if (ctPct >= 90) fSc -= 45;
			else if (ctPct >= 75) fSc -= 20;
			else if (ctPct >= 50) fSc -= 8;
		}
		var fwErrs = 0;
		if (Array.isArray(s.dmesg_errors)) {
			for (var di = 0; di < s.dmesg_errors.length; di++) {
				if (/(nf_conntrack|netfilter|xt_|nft|iptables|firewall|syn[-_ ]?flood)/i.test(String(s.dmesg_errors[di] || '')))
					fwErrs++;
			}
		}
		if (fwErrs >= 3) {
			fSc -= 10;
			fParts.push('防火墙内核告警 ' + fwErrs + ' 条');
		}
		if (hasCt) fParts.unshift('流表 ' + ctCnt + '/' + ctMax + ' (' + ctPct + '%)');
		pushAxis('firewall', '防火墙', fSc, fParts.join(' · ') || '基础规则正常');
	}

	// 4. TurboACC
	var ta = (s.turboacc && typeof s.turboacc === 'object' && Object.keys(s.turboacc).length > 0) ? s.turboacc : null;
	if (!ta) {
		pushAxis('turboacc', 'TurboACC', null, '未采集');
	} else {
		var fp = String(ta.fastpath || 'disabled');
		var fc = String(ta.fullcone || '0');
		var cc = String(ta.tcp_cc || 'cubic');
		var isBbr = (cc === 'bbr' || cc === 'bbr2' || cc === 'bbr3');
		var isFullcone = (fc === '1' || fc === '2');
		var isEnabledFp = (fp === 'flow_offloading' || fp === 'fast_classifier' || fp === 'shortcut_fe_cm' ||
			fp === 'mediatek_hnat' || fp === 'qca_nss_ecm' || fp === 'shortcut_fe');
		var isHw = !!ta.hw_offload || fp === 'shortcut_fe_cm' || fp === 'mediatek_hnat' || fp === 'qca_nss_ecm';
		var tSc = isEnabledFp ? 80 : 55;
		if (isEnabledFp) {
			if (isHw) tSc += 10;
			if (isBbr) tSc += 5;
			if (isFullcone) tSc += 5;
		} else {
			if (isBbr) tSc += 10;
			if (isFullcone) tSc += 5;
		}
		var fpLabel = !isEnabledFp ? '加速未启用' : (isHw ? (fp + ' (硬件/内核)') : fp);
		var tDet = fpLabel + ' · ' + cc.toUpperCase() + (isFullcone ? ' · FullCone' : '');
		pushAxis('turboacc', 'TurboACC', tSc, tDet);
	}

	// 5. Thermal
	var cpuT = toFiniteNum(s.fan && s.fan.cpu_temp_c);
	var modT = toFiniteNum(fm && fm.modem_temp_c);
	var peakT = null;
	if (cpuT != null && modT != null) peakT = Math.max(cpuT, modT);
	else if (cpuT != null) peakT = cpuT;
	else if (modT != null) peakT = modT;

	if (peakT == null) {
		pushAxis('thermal', '温控', null, '无温度传感器');
	} else {
		var thSc = 20;
		if (peakT <= 55) thSc = 100;
		else if (peakT <= 65) thSc = 88;
		else if (peakT <= 75) thSc = 72;
		else if (peakT <= 85) thSc = 48;
		var thParts = [];
		if (cpuT != null) thParts.push('CPU ' + cpuT.toFixed(1) + '°C');
		if (modT != null) thParts.push('5G ' + modT.toFixed(1) + '°C');
		if (s.fan && s.fan.mode && s.fan.mode !== 'n/a') thParts.push('风扇 ' + s.fan.mode);
		var fanRpm = toFiniteNum(s.fan && s.fan.rpm);
		if (fanRpm != null && fanRpm > 0) thParts.push(Math.round(fanRpm) + ' RPM');
		pushAxis('thermal', '温控', thSc, thParts.join(' · '));
	}

	// 6. Storage & Memory
	var stg = (s.storage && typeof s.storage === 'object') ? s.storage : null;
	var mem = (s.memory && typeof s.memory === 'object') ? s.memory : null;
	var totKb = toFiniteNum(stg && stg.total_kb);
	var fkb = toFiniteNum(stg && stg.free_kb);
	var upct = toFiniteNum(stg && stg.used_pct);
	var hasOv = (fkb != null || upct != null);
	var memTot = toFiniteNum(mem && mem.MemTotal);
	var memAvail = toFiniteNum(mem && mem.MemAvailable);
	var hasMem = (memTot != null && memTot > 0 && memAvail != null && memAvail >= 0);
	if (!hasOv && !hasMem) {
		pushAxis('storage', '存储与内存', null, '未采集');
	} else {
		var stSc = 100;
		var stParts = [];
		if (hasOv) {
			if (totKb != null && totKb > 0 && totKb < 32768 && fkb != null) {
				var freePct = (fkb / totKb) * 100;
				if (freePct < 10) stSc -= 55;
				else if (freePct < 20) stSc -= 35;
				else if (freePct < 30) stSc -= 15;
			} else {
				if (fkb != null && fkb < 5120) stSc -= 55;
				else if (fkb != null && fkb < 15360) stSc -= 35;
				else if (upct != null && upct >= 90) stSc -= 25;
				else if (upct != null && upct >= 80) stSc -= 12;
			}
			if (fkb != null) stParts.push('Overlay 剩 ' + fmtKbAi(fkb));
			else if (upct != null) stParts.push('Overlay 已用 ' + upct + '%');
		}
		if (hasMem) {
			var memUsedPct = clamp(Math.round(((memTot - memAvail) / memTot) * 100), 0, 100);
			if (memUsedPct >= 92) stSc -= 35;
			else if (memUsedPct >= 82) stSc -= 18;
			else if (memUsedPct >= 72) stSc -= 8;
			stParts.push('内存已用 ' + memUsedPct + '%');
		}
		pushAxis('storage', '存储与内存', stSc, stParts.join(' · '));
	}

	var sum = 0;
	var cnt = 0;
	for (var i = 0; i < axes.length; i++) {
		if (axes[i].score != null) {
			sum += axes[i].score;
			cnt++;
		}
	}
	var overall = cnt > 0 ? Math.round(sum / cnt) : null;
	return {
		overall: overall,
		status: scoreStatus(overall),
		probedCount: cnt,
		axes: axes
	};
}

function renderHealthRadarSvg(model, opts) {
	var m = model || computeHealthScores({});
	var cx = 152;
	var cy = 120;
	var R = 74;
	var rings = [ 0.33, 0.66, 1.0 ];
	var grid = '';
	var axisLines = '';
	var polyPts = [];
	var vertices = '';

	function ptAt(idx, ratio) {
		var ang = (-Math.PI / 2) + (idx * Math.PI * 2 / 6);
		return {
			x: cx + Math.cos(ang) * R * ratio,
			y: cy + Math.sin(ang) * R * ratio,
			ang: ang
		};
	}

	for (var rIdx = 0; rIdx < rings.length; rIdx++) {
		var rPts = [];
		for (var k = 0; k < 6; k++) {
			var rp = ptAt(k, rings[rIdx]);
			rPts.push(rp.x.toFixed(1) + ',' + rp.y.toFixed(1));
		}
		grid += '<polygon points="' + rPts.join(' ') + '" class="zai-radar-ring"/>';
	}

	for (var i = 0; i < m.axes.length; i++) {
		var ax = m.axes[i];
		var outer = ptAt(i, 1.0);
		axisLines += '<line x1="' + cx + '" y1="' + cy + '" x2="' + outer.x.toFixed(1) + '" y2="' + outer.y.toFixed(1) + '" class="zai-radar-axis"/>';
		var ratio = ax.score != null ? clamp(ax.score / 100, 0.12, 1.0) : 0.2;
		var p = ptAt(i, ratio);
		polyPts.push(p.x.toFixed(1) + ',' + p.y.toFixed(1));

		var lp = ptAt(i, 1.24);
		var anchor = Math.abs(Math.cos(lp.ang)) < 0.25 ? 'middle' : (Math.cos(lp.ang) > 0 ? 'start' : 'end');
		var lx = clamp(lp.x, 6, 298);
		var ly = clamp(lp.y + 4, 14, 232);
		var aria = ax.label + '：' + (ax.score != null ? (ax.score + '分') : '未采集') + '，' + ax.detail + '，按回车向 AI 提问';
		vertices += '<g class="zai-radar-pt is-' + escHtml(ax.status) + '" tabindex="0" role="button" data-axis="' + escHtml(ax.key) + '" aria-label="' + escHtml(aria) + '">' +
			'<circle cx="' + p.x.toFixed(1) + '" cy="' + p.y.toFixed(1) + '" r="5" class="zai-radar-dot"/>' +
			'<text x="' + lx.toFixed(1) + '" y="' + ly.toFixed(1) + '" text-anchor="' + anchor + '" class="zai-radar-lbl">' + escHtml(ax.label) + '</text>' +
			'</g>';
	}

	var scoreTxt = m.overall != null ? String(m.overall) : '--';
	var subTxt = m.overall != null ? '综合健康' : '未采集';
	var titleTxt = (opts && opts.title) ? String(opts.title) : '6 维本地健康雷达图';
	return '<svg class="zai-radar-svg is-' + escHtml(m.status) + '" viewBox="0 0 304 240" role="img" aria-label="' + escHtml(titleTxt + '：综合 ' + scoreTxt) + '">' +
		grid + axisLines +
		'<polygon points="' + polyPts.join(' ') + '" class="zai-radar-poly is-' + escHtml(m.status) + '"/>' +
		'<text x="' + cx + '" y="' + (cy + 3) + '" text-anchor="middle" class="zai-radar-score is-' + escHtml(m.status) + '">' + escHtml(scoreTxt) + '</text>' +
		'<text x="' + cx + '" y="' + (cy + 18) + '" text-anchor="middle" class="zai-radar-sub">' + escHtml(subTxt) + '</text>' +
		vertices +
		'</svg>';
}

function renderHealthPanel(snap, opts) {
	opts = opts || {};
	var compact = opts.mode === 'compact';
	var m = computeHealthScores(snap);
	var byKey = {};
	m.axes.forEach(function(a) { byKey[a.key] = a; });

	var radarHost = E('div', { 'class': 'zai-radar-host' });
	radarHost.innerHTML = renderHealthRadarSvg(m, { title: 'ZWRT 6 维本地健康雷达' });

	function triggerAxis(key) {
		var ax = byKey[key];
		if (ax && typeof opts.onAskAxis === 'function')
			opts.onAskAxis(ax);
	}

	var pts = radarHost.querySelectorAll ? radarHost.querySelectorAll('.zai-radar-pt') : [];
	for (var i = 0; i < pts.length; i++) {
		(function(pt) {
			var k = pt.getAttribute('data-axis');
			pt.addEventListener('click', function() { triggerAxis(k); });
			pt.addEventListener('keydown', function(ev) {
				if (ev.key === 'Enter' || ev.key === ' ') {
					ev.preventDefault();
					triggerAxis(k);
				}
			});
		})(pts[i]);
	}

	var bullets = E('div', { 'class': 'zai-bullets' }, m.axes.map(function(ax) {
		var ico = ax.status === 'ok' ? '✓' : (ax.status === 'warn' ? '!' : (ax.status === 'bad' ? '✕' : '—'));
		var pct = ax.score != null ? clamp(ax.score, 0, 100) : 0;
		var rowChildren = [
			E('div', { 'class': 'zai-b-head' }, [
				E('span', { 'class': 'zai-b-name' }, [
					E('i', { 'class': 'zai-b-ico is-' + ax.status, 'aria-hidden': 'true' }, ico),
					ax.label
				]),
				E('span', { 'class': 'zai-b-score is-' + ax.status }, ax.score != null ? (ax.score + ' 分') : 'N/A')
			]),
			E('div', { 'class': 'zai-b-track', 'aria-hidden': 'true' }, [
				E('span', { 'class': 'zai-b-zone is-z1' }),
				E('span', { 'class': 'zai-b-zone is-z2' }),
				E('span', { 'class': 'zai-b-zone is-z3' }),
				E('span', { 'class': 'zai-b-target' }),
				ax.score != null ? E('span', { 'class': 'zai-b-fill is-' + ax.status, 'style': 'width:' + pct + '%' }) : ''
			]),
			E('div', { 'class': 'zai-b-foot' }, [
				E('span', { 'class': 'zai-b-det' }, ax.detail),
				typeof opts.onAskAxis === 'function'
					? E('button', {
						'type': 'button',
						'class': 'zai-b-ask',
						'click': function() { triggerAxis(ax.key); }
					}, '问 AI')
					: ''
			])
		];
		return E('div', { 'class': 'zai-b-row is-' + ax.status }, rowChildren);
	}));

	var stLabel = m.status === 'ok' ? '健康' : (m.status === 'warn' ? '需关注' : (m.status === 'bad' ? '存在异常' : '暂无快照'));
	var headActs = [];
	if (typeof opts.onRefresh === 'function') {
		headActs.push(E('button', {
			'type': 'button',
			'class': 'zai-icon-btn',
			'click': opts.onRefresh
		}, '重新体检'));
	}

	var bodyNode = E('div', { 'class': 'zai-health-body' + (compact ? ' is-compact' : '') }, [
		radarHost,
		bullets
	]);

	if (compact) {
		var collapsed = !!opts.collapsed;
		var togBtn = E('button', {
			'type': 'button',
			'class': 'zai-icon-btn',
			'aria-expanded': collapsed ? 'false' : 'true',
			'click': function() {
				collapsed = !collapsed;
				bodyNode.style.display = collapsed ? 'none' : '';
				togBtn.textContent = collapsed ? '展开体检' : '收起';
				if (togBtn.setAttribute) togBtn.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
				if (typeof opts.onToggleCollapsed === 'function') opts.onToggleCollapsed(collapsed);
			}
		}, collapsed ? '展开体检' : '收起');
		if (collapsed) bodyNode.style.display = 'none';
		headActs.push(togBtn);
	}

	return E('section', { 'class': 'zai-health' + (compact ? ' is-compact' : '') }, [
		E('div', { 'class': 'zai-health-head' }, [
			E('div', { 'class': 'zai-health-title' }, [
				E('strong', {}, '6 维本地健康体检（零 Token）'),
				E('span', { 'class': 'zai-health-pill is-' + m.status },
					(m.overall != null ? (m.overall + ' 分 · ') : '') + stLabel + ' · ' + m.probedCount + '/6 项已检')
			]),
			E('div', { 'class': 'zai-head-acts' }, headActs)
		]),
		bodyNode
	]);
}

function exportReport(format, snap, history, modelName) {
	if (typeof document === 'undefined' || typeof Blob === 'undefined' || typeof URL === 'undefined') return;
	var health = computeHealthScores(snap || {});
	var stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
	var content, mime, ext;
	if (format === 'json') {
		content = JSON.stringify({
			exported_at: new Date().toISOString(),
			model: modelName || '',
			health: health,
			snapshot: snap || {},
			conversation: (history || []).filter(function(m) { return m && !m.uiOnly; })
		}, null, 2);
		mime = 'application/json;charset=utf-8';
		ext = 'json';
	} else {
		var md = [
			'# ZWRT AI 诊断报告',
			'',
			'- 导出时间：' + new Date().toISOString(),
			'- 当前模型：' + (modelName || '未配置'),
			'- 综合健康评分：' + (health.overall != null ? (health.overall + '/100') : 'N/A') + '（' + health.probedCount + '/6 项已检）',
			'',
			'## 6 维本地健康体检',
			''
		];
		health.axes.forEach(function(ax) {
			md.push('- **' + ax.label + '**：' + (ax.score != null ? (ax.score + ' 分') : 'N/A') + ' — ' + ax.detail);
		});
		md.push('', '## 对话记录', '');
		(history || []).forEach(function(m) {
			if (!m || m.uiOnly) return;
			md.push('### ' + (m.role === 'user' ? '用户' : 'AI 诊断建议'), '', String(m.content || ''), '');
		});
		md.push('## 脱敏系统快照', '', '```json', JSON.stringify(snap || {}, null, 2), '```', '');
		content = md.join('\n');
		mime = 'text/markdown;charset=utf-8';
		ext = 'md';
	}
	var blob = new Blob([ content ], { type: mime });
	var url = URL.createObjectURL(blob);
	var a = document.createElement('a');
	a.href = url;
	a.download = 'zwrt-ai-report-' + stamp + '.' + ext;
	document.body.appendChild(a);
	a.click();
	document.body.removeChild(a);
	setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
}

function ensureStyle() {
	if (typeof document === 'undefined' || document.getElementById('zwrt-ai-css'))
		return;
	var link = document.createElement('link');
	link.id = 'zwrt-ai-css';
	link.rel = 'stylesheet';
	link.href = L.resource('zwrt-ai/ai.css') + '?v=1.2.1';
	document.head.appendChild(link);
}

var instance = baseclass.extend({
	_root: null,
	_opening: false,
	_onKey: null,
	_prevFocus: null,
	_prevBodyOverflow: '',
	_pollTimer: null,
	_tickTimer: null,
	_activeJobId: null,
	_history: [],

	escHtml: escHtml,
	renderMarkdownNodes: renderMarkdownNodes,
	buildApiMessages: buildApiMessages,
	computeHealthScores: computeHealthScores,
	renderHealthRadarSvg: renderHealthRadarSvg,
	renderHealthPanel: renderHealthPanel,
	exportReport: exportReport,

	_clearAsyncTimers: function() {
		if (this._pollTimer) { clearTimeout(this._pollTimer); this._pollTimer = null; }
		if (this._tickTimer) { clearInterval(this._tickTimer); this._tickTimer = null; }
	},

	close: function() {
		this._clearAsyncTimers();
		if (this._activeJobId) {
			var jid = this._activeJobId;
			this._activeJobId = null;
			callChatCancel(jid).catch(function() {});
		}
		if (this._onKey) {
			document.removeEventListener('keydown', this._onKey);
			this._onKey = null;
		}
		if (this._root && this._root.parentNode)
			this._root.parentNode.removeChild(this._root);
		this._root = null;
		this._opening = false;
		if (typeof document !== 'undefined' && document.body) {
			document.body.style.overflow = this._prevBodyOverflow || '';
		}
		if (this._prevFocus && typeof this._prevFocus.focus === 'function') {
			try { this._prevFocus.focus(); } catch (e) {}
		}
		this._prevFocus = null;
	},

	open: function(initialPrompt) {
		var self = this;
		ensureStyle();
		if (this._root) {
			if (initialPrompt) this._sendPrompt(initialPrompt);
			return Promise.resolve();
		}
		if (this._opening)
			return Promise.resolve();
		this._opening = true;

		return callGetConfig().then(function(cfg) {
			self._opening = false;
			if (!self._root) self._mount(cfg || {}, initialPrompt);
		}).catch(function() {
			self._opening = false;
			if (!self._root) self._mount({}, initialPrompt);
		});
	},

	_mount: function(cfg, initialPrompt) {
		var self = this;
		var attachSnap = cfg.include_snapshot !== false;
		var sending = false;
		var healthCollapsed = !!initialPrompt || self._history.length >= 2;
		var latestSnap = null;
		var startTs = 0;

		if (typeof document !== 'undefined') {
			this._prevFocus = document.activeElement;
			if (document.body) {
				this._prevBodyOverflow = document.body.style.overflow || '';
				document.body.style.overflow = 'hidden';
			}
		}

		var backdrop = E('div', { 'class': 'zai-backdrop', 'role': 'dialog', 'aria-modal': 'true', 'aria-label': 'ZWRT AI 运维诊断抽屉' });
		var panel = E('aside', { 'class': 'zai-drawer' });
		var healthHost = E('div', { 'class': 'zai-drawer-health' });
		var feed = E('div', { 'class': 'zai-feed' });
		var snapCb = E('input', { 'type': 'checkbox', 'checked': attachSnap ? 'checked' : null });
		snapCb.addEventListener('change', function() { attachSnap = !!snapCb.checked; });

		function loadDrawerHealth(preserveCollapse) {
			callSnapshot().then(function(r) {
				if (r && r.ok && r.snapshot) {
					latestSnap = r.snapshot;
					if (preserveCollapse === true) healthCollapsed = true;
					paintDrawerHealth();
				}
			}).catch(function() {});
		}

		function paintDrawerHealth() {
			healthHost.innerHTML = '';
			if (!latestSnap) return;
			healthHost.appendChild(renderHealthPanel(latestSnap, {
				mode: 'compact',
				collapsed: healthCollapsed,
				onToggleCollapsed: function(next) { healthCollapsed = !!next; },
				onRefresh: function() { loadDrawerHealth(false); },
				onAskAxis: function(ax) { sendPrompt(ax.prompt); }
			}));
		}

		var inp = E('textarea', {
			'class': 'zai-input',
			'rows': '2',
			'placeholder': '描述网络或路由器问题（Enter 发送，Shift+Enter 换行，Alt+A 呼出）…'
		});
		var sendBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button-apply' }, '发送');
		var cancelBtn = E('button', {
			'type': 'button',
			'class': 'btn zai-cancel-btn',
			'style': 'display:none',
			'click': function() { cancelActiveJob(); }
		}, '中止生成');

		function setBusy(busy) {
			sending = busy;
			sendBtn.disabled = busy;
			cancelBtn.style.display = busy ? '' : 'none';
			if (!busy) {
				self._clearAsyncTimers();
				self._activeJobId = null;
				sendBtn.textContent = '发送';
			}
		}

		function cancelActiveJob() {
			var jid = self._activeJobId;
			setBusy(false);
			if (jid) callChatCancel(jid).catch(function() {});
			self._history.push({ role: 'assistant', content: '已中止本次生成', uiOnly: true, isError: true });
			renderFeed();
		}

		function renderFeed() {
			feed.innerHTML = '';
			if (!self._history.length) {
				feed.appendChild(E('div', { 'class': 'zai-welcome' }, [
					E('strong', {}, '零 Python 极薄 AI 运维医生'),
					E('p', {}, '自动采集脱敏快照（绝不发送 Wi-Fi 密码、API Key、IMEI/IMSI 等隐私字段）。点选下方快捷诊断或直接提问：'),
					E('div', { 'class': 'zai-presets' }, QUICK_PROMPTS.map(function(qp) {
						return E('button', {
							'type': 'button',
							'class': 'zai-preset',
							'click': function() { sendPrompt(qp.text); }
						}, qp.label);
					}))
				]));
				return;
			}
			self._history.forEach(function(m) {
				var cls = 'zai-bubble is-' + m.role + (m.isError ? ' is-error' : '');
				var headActs = [];
				if (m.role === 'assistant' && !m.isError) {
					headActs.push(E('button', {
						'type': 'button',
						'class': 'zai-copy-btn',
						'click': function(ev) { copyTextSafe(m.content, ev && ev.currentTarget); }
					}, '复制回答'));
				}
				var bubbleKids = [
					E('div', { 'class': 'zai-bubble-head' }, [
						E('div', { 'class': 'zai-role' }, m.role === 'user' ? '你' : ('AI · ' + (m.model || cfg.model || 'assistant'))),
						E('div', { 'class': 'zai-bubble-acts' }, headActs)
					])
				];
				if (m.reasoning) {
					bubbleKids.push(E('details', { 'class': 'zai-reasoning' }, [
						E('summary', {}, '查看推理过程'),
						E('pre', { 'class': 'zai-text' }, m.reasoning)
					]));
				}
				if (m.role === 'user' || m.isRaw || m.isError) {
					bubbleKids.push(E('pre', { 'class': 'zai-text' }, m.content));
				} else {
					bubbleKids.push(E('div', { 'class': 'zai-md' }, renderMarkdownNodes(m.content)));
					if (String(m.content || '').indexOf('```') >= 0) {
						bubbleKids.push(E('div', { 'class': 'zai-hitl-note' },
							'⚠ 命令仅供参考，请核对后再于 SSH / LuCI 中人工执行，AI 不会自动修改路由器配置。'));
					}
				}
				feed.appendChild(E('div', { 'class': cls }, bubbleKids));
			});
			feed.scrollTop = feed.scrollHeight;
		}

		function handleReplyResult(res) {
			setBusy(false);
			if (res && res.ok && res.reply) {
				self._history.push({
					role: 'assistant',
					content: res.reply,
					reasoning: res.reasoning || null,
					model: res.model || cfg.model || ''
				});
			} else {
				var errMsg = (res && (res.detail || res.error)) || '请求失败，请检查「系统 → AI 运维诊断」中的 API 配置';
				self._history.push({ role: 'assistant', content: '⚠ ' + errMsg, uiOnly: true, isError: true });
			}
			renderFeed();
		}

		function pollJob(jobId) {
			if (!self._root || self._activeJobId !== jobId) return;
			callChatPoll(jobId).then(function(res) {
				if (!self._root || self._activeJobId !== jobId) return;
				if (!res || res.status === 'running') {
					self._pollTimer = setTimeout(function() { pollJob(jobId); }, 800);
					return;
				}
				handleReplyResult(res);
			}).catch(function() {
				if (!self._root || self._activeJobId !== jobId) return;
				setBusy(false);
				self._history.push({ role: 'assistant', content: '⚠ 状态轮询失败，请重试', uiOnly: true, isError: true });
				renderFeed();
			});
		}

		function sendPrompt(text) {
			text = String(text || '').trim();
			if (!text || sending) return;
			setBusy(true);
			startTs = Date.now();
			sendBtn.textContent = '思考中 0s…';
			self._tickTimer = setInterval(function() {
				var sec = Math.max(0, Math.floor((Date.now() - startTs) / 1000));
				sendBtn.textContent = '思考中 ' + sec + 's…';
			}, 1000);

			self._history.push({ role: 'user', content: text });
			if (self._history.length >= 2 && latestSnap && !healthCollapsed) {
				healthCollapsed = true;
				paintDrawerHealth();
			}
			renderFeed();

			var apiMsgs = buildApiMessages(self._history);
			callChatStart(apiMsgs, attachSnap).then(function(res) {
				if (!self._root || !sending) {
					if (res && res.job_id) callChatCancel(res.job_id).catch(function() {});
					return;
				}
				if (res && res.ok && res.reply) {
					handleReplyResult(res);
				} else if (res && res.ok && res.job_id) {
					self._activeJobId = res.job_id;
					self._pollTimer = setTimeout(function() { pollJob(res.job_id); }, 400);
				} else {
					handleReplyResult(res);
				}
			}).catch(function() {
				// Graceful fallback to synchronous chat for older backends
				if (!self._root || !sending) return;
				callChat(apiMsgs, attachSnap).then(function(res) {
					if (!self._root || !sending) return;
					handleReplyResult(res);
				}).catch(function() {
					if (!self._root || !sending) return;
					setBusy(false);
					self._history.push({ role: 'assistant', content: '⚠ RPC 调用超时或失败', uiOnly: true, isError: true });
					renderFeed();
				});
			});
		}
		this._sendPrompt = sendPrompt;

		sendBtn.addEventListener('click', function() {
			var v = inp.value;
			inp.value = '';
			sendPrompt(v);
		});
		inp.addEventListener('keydown', function(ev) {
			if (ev.isComposing || ev.keyCode === 229) return;
			if (ev.key === 'Enter' && !ev.shiftKey) {
				ev.preventDefault();
				var v = inp.value;
				inp.value = '';
				sendPrompt(v);
			}
		});

		var header = E('div', { 'class': 'zai-head' }, [
			E('div', {}, [
				E('strong', {}, 'ZWRT AI 运维助手'),
				E('span', { 'class': 'zai-model-tag' }, cfg.model || '未配置模型')
			]),
			E('div', { 'class': 'zai-head-acts' }, [
				E('button', {
					'type': 'button',
					'class': 'zai-icon-btn',
					'title': '导出 Markdown 诊断报告',
					'click': function() { exportReport('md', latestSnap, self._history, cfg.model); }
				}, '导出MD'),
				E('button', {
					'type': 'button',
					'class': 'zai-icon-btn',
					'title': '导出 JSON 诊断报告',
					'click': function() { exportReport('json', latestSnap, self._history, cfg.model); }
				}, 'JSON'),
				E('button', {
					'type': 'button',
					'class': 'zai-icon-btn',
					'title': '清空对话',
					'click': function() { self._history = []; renderFeed(); }
				}, '清空'),
				E('a', {
					'class': 'zai-icon-btn',
					'href': L.url('admin/system/zwrt-ai'),
					'title': '模型与 API 设置'
				}, '设置'),
				E('button', {
					'type': 'button',
					'class': 'zai-icon-btn',
					'aria-label': '关闭 AI 抽屉',
					'click': function() { self.close(); }
				}, '✕')
			])
		]);

		var composer = E('div', { 'class': 'zai-composer' }, [
			E('div', { 'class': 'zai-comp-opts' }, [
				E('label', { 'class': 'cbi-checkbox' }, [ snapCb, E('span', {}, '附带脱敏系统快照') ]),
				E('button', {
					'type': 'button',
					'class': 'zai-link-btn',
					'click': function() {
						callSnapshot().then(function(r) {
							if (r && r.ok) {
								latestSnap = r.snapshot;
								self._history.push({
									role: 'assistant',
									content: '当前脱敏快照预览：\n' + JSON.stringify(r.snapshot, null, 2),
									uiOnly: true,
									isRaw: true
								});
								renderFeed();
							}
						}).catch(function() {});
					}
				}, '预览快照')
			]),
			E('div', { 'class': 'zai-comp-row' }, [ inp, cancelBtn, sendBtn ])
		]);

		panel.appendChild(header);
		panel.appendChild(healthHost);
		panel.appendChild(feed);
		panel.appendChild(composer);
		backdrop.appendChild(panel);
		backdrop.addEventListener('click', function(ev) {
			if (ev.target === backdrop) self.close();
		});
		document.body.appendChild(backdrop);
		this._root = backdrop;

		this._onKey = function(ev) {
			if (ev.key === 'Escape') self.close();
		};
		document.addEventListener('keydown', this._onKey);

		renderFeed();
		loadDrawerHealth(!!initialPrompt);
		if (initialPrompt) sendPrompt(initialPrompt);
		if (inp && typeof inp.focus === 'function') {
			try { inp.focus(); } catch (e) {}
		}
	}
});

if (typeof window !== 'undefined') {
	window.zwrtAi = instance;
	window.addEventListener('zwrt:open-ai', function(ev) {
		var p = ev && ev.detail && ev.detail.prompt;
		instance.open(p);
	});
	window.addEventListener('keydown', function(ev) {
		if (!ev || !ev.altKey || ev.ctrlKey || ev.metaKey) return;
		if (String(ev.key || '').toLowerCase() !== 'a' && ev.code !== 'KeyA') return;
		var t = ev.target;
		if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable))
			return;
		ev.preventDefault();
		if (instance._root) instance.close();
		else instance.open();
	});
}

return instance;
