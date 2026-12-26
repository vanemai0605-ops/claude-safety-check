---
name: claude-safety-check
description: 检查 Windows 上的 ClaudeSafe Firefox、DigiLink 代理、DNS、WebRTC 和程序防火墙。适用于首次配置 Claude、恢复专用入口、查看七类三色安心灯、排查断线直连和更新后复核。支持按需核对公网出口地区、按程序预演防火墙、独立断线实测与回退。
---

# Claude 安心检查

先区分用户要求的是检查、修复、实测还是登录引导。使用用户已有的目标环境。描述每条结论的证据和有效范围，按风险、待核对、未知、已确认的顺序汇报。不要为了点亮绿灯修改无关配置。

## 先看本机

以下命令在包含本文件的目录中运行。Codex 根据当前 Skill 的实际位置解析脚本路径。Windows PowerShell 5.1 可运行全部入口，PowerShell 7 可用于命令行。快捷方式和系统跟踪使用系统自带的 Windows PowerShell。

```powershell
.\scripts\Collect-ClaudeSafety.ps1
.\scripts\Open-ClaudeSafe.ps1 -DesktopEntry -CheckOnly
```

- 常规检查保持离线。一个检查请求不包含打开网站、关闭程序、断开代理、修改系统设置或登录。需要图形界面时执行 `.\scripts\Show-ClaudeSafetyDashboard.ps1`，加 `-Full` 直接看完整界面。
- 检查前确认目标是网页、桌面版还是 Claude Code。网页窗口在地址栏输入 `about:support` 核对配置目录。不能靠锁文件、进程名或其他浏览器的检测结果判定当前标签页。
- 按[检查模型](references/check-model.md)解释七类结果。明确区分自动检查、独立实测、人工确认、纯说明和不适用。灰色保留未知。网络代理、DNS、WebRTC、系统定位、网页授权分别判断。
- 仅在用户需要保存报告时用 `-OutputPath` 并选择新的私人路径。`-Json` 供本机界面使用，含内部标识。不要分享原始日志、付款资料、账号、令牌、完整地址、对话或用户目录。区分授权能力、实际调用及传入对话的内容。

## 按需核对公网出口

- 默认离线。仅在用户明确要求外部查询时使用 `.\scripts\Collect-ClaudeSafety.ps1 -CheckEgress`。先说明 Cloudflare 会收到出口 IP。用户指定预期地区时再加 `-ExpectedCountry US` 等地区代码，未指定时仅显示，不判通过。
- 界面入口为「网络链路 → 公网出口 → 检查一次」。预期地区默认美国 US，可改选或选「仅显示」。单次授权不包含定时查询。仅在用户明确要求时同时开启「本次运行自动检查」和「每 60 秒自动复查」。出口自动检查默认关闭，重启后不保留。
- 先核实专用配置、DigiLink、网络环境与 Firefox 防火墙。条件不足时保留未知，不改用直连。按[检查模型](references/check-model.md#公网出口检查)说明地区、IP 协议版本、时间与比较结果。结果仅适用于相同环境下最多 180 秒内的这次代理请求，不能证明 Claude 的实际路由、浏览器出口、DNS、WebRTC 或账号安全。

## 首次配置与入口修复

1. 按[首次流程和流程图](references/first-use-guide.md)核对实际使用资格、时区、语言和键盘。只按真实使用需要调整设备，不根据 IP 数据库伪装所在位置。
2. 从 Mozilla 官方来源安装 Firefox。先核实 DigiLink 本机 HTTP 代理端口，再按用户要求创建独立配置。`.\scripts\Install-ClaudeFirefox.ps1 -ProxyPort 7892 -WhatIf` 用于预演。端口以实际值为准。写入前说明对专用配置和桌面入口的影响。不关闭正在使用的窗口。
3. 缺少入口或旧版入口直开网页时使用 `-ShortcutOnly` 保留偏好。已有 Firefox 防火墙保护时保留 `-RequireFirewall`。用 `-CheckOnly -DesktopEntry` 验证入口，`-LocalCheck` 用于专用配置空闲时打开本机自检页。自检页只检查 WebRTC 接口。
4. 询问用户是否需要调整 IPv6，先说明可能影响。没有授权时保留原设置。仅经用户同意，在目标 Firefox 中进行第三方出口、DNS 和 WebRTC 检测，提醒站点会收到请求。第三方评分不能判定账号资格。
5. 使用专用入口前先说明红灯和关键未知项。确认官方支持范围后引导用户亲自完成登录、验证码和付款。不要收取、转录或保存这些内容。

## 防火墙与断线验收

先读[操作说明](references/AUDIT-GUIDE.md)和[适用边界](references/THREAT-MODEL.md)。桌面版还需查[独立程序与助手示例](examples/claude-desktop-example.md)。

- 按程序列出实际路径、辅助进程、网络接口和影响范围。Firefox 同一程序的所有配置都会受影响。排除代理核心、共享系统进程和无关程序。先确认回环代理可用，透明隧道可能需要不同方案。
- `Install-ProxyOnly.ps1` 和 `Remove-ProxyOnly.ps1` 默认预演。只有具体变更已获同意才使用 `-Apply`。替换时逐个核对 `-RetirePaths`。先禁用再考虑永久删除。核对备份、有效策略、正常连接和可关联拦截事件。不要自动导入整机策略。
- `.\scripts\Test-ClaudeSafeDisconnect.ps1 -Preview` 仅预检。实际测试需要用户保存工作、关闭 Claude、同意短时系统跟踪和访问示例站点。由用户手动断开和重连 DigiLink。仅采样器临时提权。未实测、超时、取消、缺失对照或路径改变时保留未知。
- 观察到代理端口消失和代理上游不可用是不同场景。网页失败不能证明 DNS 没有外发。不要把测试结果扩展到其他配置、整台电脑或未来的所有请求。切换节点、代理模式、账号或授权后主动重新核实。不要自动勾选人工项目或强制结束用户程序。
