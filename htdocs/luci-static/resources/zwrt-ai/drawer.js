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

var QUICK_PROMPTS = [
	{ label: '网络掉线与延迟体检', text: '请结合当前路由器脱敏诊断快照，检查网络负载、conntrack、加速模式与近期错误日志，给出排查建议。' },
	{ label: '5G 信号与频段优化', text: '请分析快照中的 FM350 5G 射频参数（RSRP/SINR/RSRQ/频段/温度），判断是否需要调整频段或散热。' },
	{ label: 'TurboACC 与防火墙检查', text: '请检查当前 TurboACC 加速、BBR、FullCone 与内存/ZRAM 配置是否处于最佳状态。' },
	{ label: '分析内核报错日志', text: '请逐条解读快照里的 dmesg 警告/错误日志，区分可忽略项与需处理隐患。' }
];

function ensureStyle() {
	if (typeof document === 'undefined' || document.getElementById('zwrt-ai-css'))
		return;
	var link = document.createElement('link');
	link.id = 'zwrt-ai-css';
	link.rel = 'stylesheet';
	link.href = L.resource('zwrt-ai/ai.css') + '?v=1.0.0';
	document.head.appendChild(link);
}

var instance = baseclass.extend({
	_root: null,
	_onKey: null,
	_history: [],

	close: function() {
		if (this._onKey) {
			document.removeEventListener('keydown', this._onKey);
			this._onKey = null;
		}
		if (this._root && this._root.parentNode)
			this._root.parentNode.removeChild(this._root);
		this._root = null;
	},

	open: function(initialPrompt) {
		var self = this;
		ensureStyle();
		if (this._root) {
			if (initialPrompt) this._sendPrompt(initialPrompt);
			return Promise.resolve();
		}

		return callGetConfig().then(function(cfg) {
			self._mount(cfg || {}, initialPrompt);
		}).catch(function() {
			self._mount({}, initialPrompt);
		});
	},

	_mount: function(cfg, initialPrompt) {
		var self = this;
		var attachSnap = cfg.include_snapshot !== false;
		var sending = false;

		var backdrop = E('div', { 'class': 'zai-backdrop', 'role': 'dialog', 'aria-modal': 'true', 'aria-label': 'ZWRT AI 运维诊断抽屉' });
		var panel = E('aside', { 'class': 'zai-drawer' });
		var feed = E('div', { 'class': 'zai-feed' });
		var snapCb = E('input', { 'type': 'checkbox', 'checked': attachSnap ? 'checked' : null });
		snapCb.addEventListener('change', function() { attachSnap = !!snapCb.checked; });

		var inp = E('textarea', {
			'class': 'zai-input',
			'rows': '2',
			'placeholder': '描述网络或路由器问题（Enter 发送，Shift+Enter 换行）…'
		});
		var sendBtn = E('button', { 'type': 'button', 'class': 'btn cbi-button-apply' }, '发送');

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
				feed.appendChild(E('div', { 'class': 'zai-bubble is-' + m.role }, [
					E('div', { 'class': 'zai-role' }, m.role === 'user' ? '你' : ('AI · ' + (cfg.model || 'assistant'))),
					E('pre', { 'class': 'zai-text' }, m.content)
				]));
			});
			feed.scrollTop = feed.scrollHeight;
		}

		function sendPrompt(text) {
			text = String(text || '').trim();
			if (!text || sending) return;
			sending = true;
			sendBtn.disabled = true;
			sendBtn.textContent = '思考中…';
			self._history.push({ role: 'user', content: text });
			renderFeed();

			callChat(self._history, attachSnap).then(function(res) {
				sending = false;
				sendBtn.disabled = false;
				sendBtn.textContent = '发送';
				if (res && res.ok && res.reply) {
					self._history.push({ role: 'assistant', content: res.reply });
				} else {
					var errMsg = (res && (res.detail || res.error)) || '请求失败，请检查「系统 → AI 运维诊断」中的 API 配置';
					self._history.push({ role: 'assistant', content: '⚠ ' + errMsg });
				}
				renderFeed();
			}).catch(function() {
				sending = false;
				sendBtn.disabled = false;
				sendBtn.textContent = '发送';
				self._history.push({ role: 'assistant', content: '⚠ RPC 调用超时或失败' });
				renderFeed();
			});
		}
		this._sendPrompt = sendPrompt;

		sendBtn.addEventListener('click', function() {
			var v = inp.value;
			inp.value = '';
			sendPrompt(v);
		});
		inp.addEventListener('keydown', function(ev) {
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
								self._history.push({ role: 'assistant', content: '当前脱敏快照预览：\n' + JSON.stringify(r.snapshot, null, 2) });
								renderFeed();
							}
						});
					}
				}, '预览快照')
			]),
			E('div', { 'class': 'zai-comp-row' }, [ inp, sendBtn ])
		]);

		panel.appendChild(header);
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
		if (initialPrompt) sendPrompt(initialPrompt);
	}
});

if (typeof window !== 'undefined') {
	window.zwrtAi = instance;
	window.addEventListener('zwrt:open-ai', function(ev) {
		var p = ev && ev.detail && ev.detail.prompt;
		instance.open(p);
	});
}

return instance;
