# luci-app-zwrt-ai

ZWRT 零 Python、零 SQLite、零常驻进程的极薄 AI 运维诊断助手（总包体积 <40KB）。

## 核心特性
- **极薄架构**：纯 LuCI `baseclass` 右侧滑出抽屉 + `ucode` RPC 转发代理，完全摆脱重型 Python/SQLite 运行时。
- **隐私与密钥隔离**：API Key 存于 `0600` UCI 配置且永不回传明文；调用 `curl -K <0600_cfg>` 零命令行泄漏；自动脱敏快照屏蔽 Wi-Fi 密码、IMEI/IMSI/ICCID、MAC 地址与公网 IP。
- **任意页面 `⌘K` 呼出**：监听 `zwrt:open-ai` 事件，随时在不刷新当前页面的前提下开展故障诊断。
- **兼容主流与本地模型**：内置 DeepSeek、OpenAI、Gemini OpenAI-compat、局域网 Ollama 与自定义端点。
