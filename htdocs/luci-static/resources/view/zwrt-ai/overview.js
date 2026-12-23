'use strict';
'require view';
'require rpc';
'require zwrt-ai.drawer as aiDrawer';

var callGetConfig = rpc.declare({ object: 'luci.zwrt_ai', method: 'get_config', expect: {} });
var callSaveConfig = rpc.declare({ object: 'luci.zwrt_ai', method: 'save_config', params: [ 'preset', 'endpoint', 'model', 'api_key', 'clear_key', 'timeout_sec', 'include_snapshot' ], expect: {} });
var callSnapshot = rpc.declare({ object: 'luci.zwrt_ai', method: 'snapshot', expect: {} });

var PRESETS = {
	deepseek: { endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-chat', label: 'DeepSeek (官方兼容接口)' },
	openai: { endpoint: 'https://api.openai.com/v1/chat/completions', model: 'gpt-4o-mini', label: 'OpenAI (GPT-4o / mini)' },
	gemini: { endpoint: 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions', model: 'gemini-2.5-flash', label: 'Google Gemini (OpenAI 兼容端点)' },
	ollama: { endpoint: 'http://192.168.10.100:11434/v1/chat/completions', model: 'qwen2.5:7b', label: '局域网 Ollama / 本地推理' },
	custom: { endpoint: '', model: '', label: '自定义 OpenAI 兼容端点' }
};

return view.extend({
	load: function() {
		return Promise.all([
			callGetConfig().catch(function() { return { ok: false }; }),
			callSnapshot().catch(function() { return { ok: false }; })
		]);
	},

	render: function(loaded) {
		if (!document.getElementById('zwrt-ai-css')) {
			var link = document.createElement('link');
			link.id = 'zwrt-ai-css';
			link.rel = 'stylesheet';
			link.href = L.resource('zwrt-ai/ai.css') + '?v=1.1.0';
			document.head.appendChild(link);
		}

		var cfg = (loaded && loaded[0]) || {};
		var snapRes = (loaded && loaded[1]) || {};
		var curSnap = (snapRes && snapRes.snapshot) || {};
		var snapPre = E('pre', { 'class': 'zai-snap-pre' }, JSON.stringify(curSnap, null, 2));
		var healthHost = E('div', { 'class': 'zai-card zai-health-card' });

		function paintHealth() {
			healthHost.innerHTML = '';
			healthHost.appendChild(aiDrawer.renderHealthPanel(curSnap, {
				mode: 'full',
				onAskAxis: function(ax) { aiDrawer.open(ax.prompt); },
				onRefresh: function() {
					callSnapshot().then(function(r) {
						if (r && r.ok && r.snapshot) {
							curSnap = r.snapshot;
							snapPre.textContent = JSON.stringify(curSnap, null, 2);
							paintHealth();
							if (window.zwToast) window.zwToast('已刷新本地 6 维健康快照', 'ok');
						}
					}).catch(function() {});
				}
			}));
		}
		paintHealth();

		var presetSel = E('select', { 'class': 'cbi-input-select' }, Object.keys(PRESETS).map(function(k) {
			return E('option', { 'value': k, 'selected': k === (cfg.preset || 'deepseek') ? 'selected' : null }, PRESETS[k].label);
		}));
		var epInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': cfg.endpoint || PRESETS.deepseek.endpoint });
		var modInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': cfg.model || PRESETS.deepseek.model });
		var keyInp = E('input', {
			'type': 'password',
			'class': 'cbi-input-text',
			'autocomplete': 'new-password',
			'placeholder': cfg.has_api_key ? ('已保存密钥：' + (cfg.api_key_masked || '***') + '（留空保持不变）') : '输入 API Key（本地 Ollama 可留空）'
		});
		var toutInp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'min': '5', 'max': '120', 'value': String(cfg.timeout_sec || 45) });
		var snapCb = E('input', { 'type': 'checkbox', 'checked': cfg.include_snapshot !== false ? 'checked' : null });

		presetSel.addEventListener('change', function() {
			var p = PRESETS[presetSel.value];
			if (p && p.endpoint) {
				epInp.value = p.endpoint;
				modInp.value = p.model;
			}
		});

		var saveBtn = E('button', {
			'type': 'button',
			'class': 'btn cbi-button-apply',
			'click': function() {
				saveBtn.disabled = true;
				callSaveConfig(presetSel.value, epInp.value.trim(), modInp.value.trim(), keyInp.value, false, Number(toutInp.value || 45), !!snapCb.checked).then(function(r) {
					saveBtn.disabled = false;
					if (r && r.ok) {
						keyInp.value = '';
						if (window.zwToast) window.zwToast('AI 运维配置已保存', 'ok');
					} else if (window.zwToast) {
						window.zwToast('保存失败：' + ((r && r.error) || '参数错误'), 'error');
					}
				});
			}
		}, '保存接口配置');

		return E('div', { 'class': 'zai-page' }, [
			E('header', { 'class': 'zai-hero' }, [
				E('div', {}, [
					E('h2', {}, 'ZWRT 极薄 AI 运维诊断助手'),
					E('p', {}, '零 Python、零 SQLite、零后台常驻进程（<40KB）。自动脱敏采集系统与 5G 状态快照，在任意页面按 ⌘K 即可呼出抽屉。')
				]),
				E('div', { 'class': 'zai-acts' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button-apply',
						'click': function() { aiDrawer.open(); }
					}, '打开 AI 诊断抽屉')
				])
			]),

			healthHost,

			E('section', { 'class': 'zai-grid' }, [
				E('article', { 'class': 'zai-card' }, [
					E('h4', {}, '模型与 API 端点配置'),
					E('div', { 'class': 'zai-form' }, [
						E('div', { 'class': 'zai-field' }, [ E('label', {}, '快速预设'), presetSel ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, 'Chat Completions API URL'), epInp ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, '模型名称'), modInp ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, 'API Key（安全存储于 0600 UCI，不回传明文）'), keyInp ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, '请求超时（秒）'), toutInp ]),
						E('label', { 'class': 'cbi-checkbox' }, [ snapCb, E('span', {}, '提问时默认附带脱敏系统快照') ]),
						E('div', { 'class': 'zai-acts' }, [
							saveBtn,
							cfg.has_api_key ? E('button', {
								'type': 'button',
								'class': 'btn',
								'click': function() {
									callSaveConfig(presetSel.value, epInp.value.trim(), modInp.value.trim(), '', true, Number(toutInp.value || 45), !!snapCb.checked).then(function() {
										if (window.zwToast) window.zwToast('已清除保存的 API Key', 'ok');
										window.location.reload();
									});
								}
							}, '清除密钥') : ''
						])
					])
				]),

				E('article', { 'class': 'zai-card' }, [
					E('h4', {}, '当前脱敏诊断快照预览（发送给 AI 的精确数据）'),
					snapPre
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
