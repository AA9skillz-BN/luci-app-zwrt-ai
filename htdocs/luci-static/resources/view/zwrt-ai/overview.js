'use strict';
'require view';
'require rpc';
'require ui';
'require zwrt-ai.drawer as aiDrawer';

var callGetConfig = rpc.declare({ object: 'luci.zwrt_ai', method: 'get_config', expect: {} });
var callSaveConfig = rpc.declare({ object: 'luci.zwrt_ai', method: 'save_config', params: [ 'preset', 'endpoint', 'model', 'api_key', 'clear_key', 'timeout_sec', 'include_snapshot' ], expect: {} });
var callSnapshot = rpc.declare({ object: 'luci.zwrt_ai', method: 'snapshot', expect: {} });
var callTestConnection = rpc.declare({ object: 'luci.zwrt_ai', method: 'test_connection', expect: {} });

var PRESETS = {
	deepseek: { endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-chat', label: 'DeepSeek Chat (官方接口)' },
	deepseek_r1: { endpoint: 'https://api.deepseek.com/v1/chat/completions', model: 'deepseek-reasoner', label: 'DeepSeek-R1 推理模型' },
	anthropic: { endpoint: 'https://api.anthropic.com/v1/messages', model: 'claude-sonnet-4-20250514', label: 'Anthropic Claude (原生 /v1/messages)' },
	openai: { endpoint: 'https://api.openai.com/v1/chat/completions', model: 'gpt-4o-mini', label: 'OpenAI (GPT-4o / o3)' },
	gemini: { endpoint: 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions', model: 'gemini-2.5-flash', label: 'Google Gemini (OpenAI 兼容端点)' },
	siliconflow: { endpoint: 'https://api.siliconflow.cn/v1/chat/completions', model: 'Qwen/Qwen2.5-72B-Instruct', label: '硅基流动 SiliconFlow' },
	openrouter: { endpoint: 'https://openrouter.ai/api/v1/chat/completions', model: 'anthropic/claude-sonnet-4', label: 'OpenRouter 多模型聚合' },
	qwen: { endpoint: 'https://dashscope.aliyuncs.com/compatible-mode/v1/chat/completions', model: 'qwen-plus', label: '通义千问 DashScope' },
	moonshot: { endpoint: 'https://api.moonshot.cn/v1/chat/completions', model: 'moonshot-v1-8k', label: 'Moonshot Kimi' },
	ollama: { endpoint: 'http://127.0.0.1:11434/v1/chat/completions', model: 'qwen2.5:7b', label: 'Ollama / 本地局域网推理' },
	custom: { endpoint: '', model: '', label: '自定义兼容端点' }
};

function notify(msg, type) {
	if (typeof window !== 'undefined' && typeof window.zwToast === 'function') {
		window.zwToast(msg, type || 'info');
	} else if (ui && typeof ui.addNotification === 'function') {
		ui.addNotification(null, E('p', {}, msg), type === 'error' ? 'danger' : 'info');
	}
}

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
			link.href = L.resource('zwrt-ai/ai.css') + '?v=1.2.1';
			document.head.appendChild(link);
		}

		var cfg = (loaded && loaded[0]) || {};
		var snapRes = (loaded && loaded[1]) || {};
		var curSnap = (snapRes && snapRes.snapshot) || {};
		var hasApiKey = !!cfg.has_api_key;
		var maskedKey = cfg.api_key_masked || '';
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
							notify('已刷新本地 6 维健康快照', 'ok');
						}
					}).catch(function() {
						notify('刷新快照失败，请稍后重试', 'error');
					});
				}
			}));
		}
		paintHealth();

		var activePreset = PRESETS[cfg.preset] ? cfg.preset : 'deepseek';
		var presetSel = E('select', { 'class': 'cbi-input-select' }, Object.keys(PRESETS).map(function(k) {
			return E('option', { 'value': k, 'selected': k === activePreset ? 'selected' : null }, PRESETS[k].label);
		}));
		var epInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': cfg.endpoint || PRESETS.deepseek.endpoint });
		var modInp = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': cfg.model || PRESETS.deepseek.model });
		var keyInp = E('input', {
			'type': 'password',
			'class': 'cbi-input-text',
			'autocomplete': 'new-password',
			'placeholder': ''
		});
		var toutInp = E('input', { 'type': 'number', 'class': 'cbi-input-text', 'min': '5', 'max': '120', 'value': String(cfg.timeout_sec || 45) });
		var snapCb = E('input', { 'type': 'checkbox', 'checked': cfg.include_snapshot !== false ? 'checked' : null });
		var testBadge = E('div', { 'class': 'zai-test-res', 'style': 'display:none' });

		var clearBtn = E('button', {
			'type': 'button',
			'class': 'btn',
			'click': function() {
				ui.showModal('确认清除 API Key', [
					E('p', {}, '确定清除已保存的 API Key 吗？清除后云端模型请求需重新填写密钥。'),
					E('div', { 'class': 'right' }, [
						E('button', { 'type': 'button', 'class': 'btn', 'click': ui.hideModal }, '取消'),
						' ',
						E('button', {
							'type': 'button',
							'class': 'btn cbi-button-negative',
							'click': function() {
								ui.hideModal();
								clearBtn.disabled = true;
								callSaveConfig(presetSel.value, epInp.value.trim(), modInp.value.trim(), '', true, Number(toutInp.value || 45), !!snapCb.checked).then(function(r) {
									clearBtn.disabled = false;
									if (r && r.ok) {
										hasApiKey = false;
										maskedKey = '';
										keyInp.value = '';
										syncKeyUi();
										notify('已清除保存的 API Key', 'ok');
									} else {
										notify('清除失败：' + ((r && r.error) || '未知错误'), 'error');
									}
								}).catch(function() {
									clearBtn.disabled = false;
									notify('清除请求失败，请检查网络连接', 'error');
								});
							}
						}, '确认清除')
					])
				]);
			}
		}, '清除密钥');

		function syncKeyUi() {
			keyInp.placeholder = hasApiKey
				? ('已保存密钥：' + (maskedKey || '***') + '（留空保持不变）')
				: '输入 API Key（本地 Ollama 可留空）';
			clearBtn.style.display = hasApiKey ? '' : 'none';
		}
		syncKeyUi();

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
						if (typeof r.has_api_key === 'boolean') hasApiKey = r.has_api_key;
						if (typeof r.api_key_masked === 'string') maskedKey = r.api_key_masked;
						syncKeyUi();
						notify('AI 运维配置已保存', 'ok');
					} else {
						notify('保存失败：' + ((r && r.error) || '参数错误'), 'error');
					}
				}).catch(function() {
					saveBtn.disabled = false;
					notify('保存请求失败，请检查路由器连接', 'error');
				});
			}
		}, '保存接口配置');

		var testBtn = E('button', {
			'type': 'button',
			'class': 'btn',
			'click': function() {
				testBtn.disabled = true;
				testBadge.style.display = '';
				testBadge.className = 'zai-test-res';
				testBadge.textContent = '正在测试已保存端点的连通性…';
				callTestConnection().then(function(r) {
					testBtn.disabled = false;
					if (r && r.ok) {
						testBadge.className = 'zai-test-res is-ok';
						testBadge.textContent = '✓ 连接成功 · HTTP ' + (r.http_code || 200) + ' · 耗时 ' + (r.latency_ms || 0) + 'ms · 模型 ' + (r.model || modInp.value);
						notify('AI 端点连接测试通过', 'ok');
					} else {
						var detail = (r && (r.detail || r.error)) || '连接失败';
						testBadge.className = 'zai-test-res is-bad';
						testBadge.textContent = '✕ 测试失败：' + detail;
						notify('连接测试失败：' + detail, 'error');
					}
				}).catch(function() {
					testBtn.disabled = false;
					testBadge.className = 'zai-test-res is-bad';
					testBadge.textContent = '✕ RPC 调用超时或失败';
					notify('测试请求失败', 'error');
				});
			}
		}, '测试连接');

		return E('div', { 'class': 'zai-page' }, [
			E('header', { 'class': 'zai-hero' }, [
				E('div', {}, [
					E('h2', {}, 'ZWRT 极薄 AI 运维诊断助手'),
					E('p', {}, '零 Python、零 SQLite、零后台常驻进程（<40KB）。自动脱敏采集系统与 5G 状态快照，在任意页面按 Alt+A 或 ⌘K 即可呼出抽屉。')
				]),
				E('div', { 'class': 'zai-acts' }, [
					E('button', {
						'type': 'button',
						'class': 'btn',
						'click': function() { aiDrawer.exportReport('md', curSnap, [], modInp.value); }
					}, '导出体检报告'),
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
						E('div', { 'class': 'zai-field' }, [ E('label', {}, '快速预设（支持 OpenAI 兼容 / Anthropic / DeepSeek-R1）'), presetSel ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, 'API 端点 URL（公网强制 HTTPS，本地 Ollama 允许 HTTP）'), epInp ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, '模型名称'), modInp ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, 'API Key（0600 权限受控存储于 UCI，不回传明文）'), keyInp ]),
						E('div', { 'class': 'zai-field' }, [ E('label', {}, '请求超时（秒，5–120）'), toutInp ]),
						E('label', { 'class': 'cbi-checkbox' }, [ snapCb, E('span', {}, '提问时默认附带脱敏系统快照') ]),
						E('div', { 'class': 'zai-acts' }, [ saveBtn, testBtn, clearBtn ]),
						testBadge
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
