---
name: claude-safety-check
description: 检查 Windows 上的 ClaudeSafe Firefox、DigiLink、DNS、WebRTC 和防火墙。适用于首次配置 Claude、恢复专用入口、查看三色安心灯、排查断线直连和更新后复核。支持按需核对多站点出口、IPv4、IPv6 和 DNS 解析器，按程序预演防火墙、独立断线实测与回退。
---

# Claude 安心检查

先区分用户要求的是检查、修复、实测还是登录引导。使用用户已有的目标环境。描述每条结论的证据和有效范围，按风险、待核对、未知、已确认的顺序汇报。不要为了点亮绿灯修改无关配置。

## 先看本机

以下命令在包含本文件的目录中运行。Codex 根据当前 Skill 的实际位置解析脚本路径。Windows PowerShell 5.1 可运行全部入口，PowerShell 7 可用于命令行。快捷方式和系统跟踪使用系统自带的 Windows PowerShell。

```powershell
.\scripts\Collect-ClaudeSafety.ps1
.\scripts\Open-ClaudeSafe.ps1 -DesktopEntry -CheckOnly
```

- 对明确只从专用 Firefox 进入、只使用网页聊天的用户，用 `Collect-ClaudeSafety.ps1 -ChatOnly`，需要断线预检也加 `-ChatOnly`。勾选安心灯完整界面右上角的「只用网页聊天」后，悬浮窗和主界面只显示设备、浏览器、网络、隐私四类，本机会记住选择。跳过的类别不计入灯色统计，不要求为它们改变系统设置。用到邮件链接、账号付款、连接器或开发工具时再取消勾选，恢复七类完整检查。
- 常规检查保持离线。一个检查请求不包含打开网站、关闭程序、断开代理、修改系统设置或登录。需要图形界面时执行 `.\scripts\Show-ClaudeSafetyDashboard.ps1`，加 `-Full` 直接看完整界面。
- 检查前确认目标是网页、桌面版还是 Claude Code。网页窗口在地址栏输入 `about:support` 核对配置目录。不能靠锁文件、进程名或其他浏览器的检测结果判定当前标签页。
- 离线检查会核对防火墙、最近校时、当前 Firefox 保护、扩展代理权限和保存的站点定位授权。WebRTC 运行检查可自动启动隐藏的临时 Firefox，用本机回环测试，保留用户窗口和人工确认。不要据此断言已安装最新版本、当前时钟准确或已登录页面没有泄露。
- 用户主动选择时可在「设备环境 → 系统时区」保存或清除本机语言和时区预设。指定 `-ConfigPath` 时停用本机预设。只比较期望值，不修改 Windows。
- 按[检查模型](references/check-model.md)解释当前模式下的结果。明确区分自动检查、独立实测、人工确认、纯说明和不适用。灰色保留未知。网络代理、DNS、WebRTC、系统定位、网页授权分别判断。
- 仅在用户需要保存报告时用 `-OutputPath` 并选择新的私人路径。`-Json` 供本机界面使用，含内部标识。不要分享原始日志、付款资料、账号、令牌、完整地址、对话或用户目录。区分授权能力、实际调用及传入对话的内容。

## 解释容易混淆的结果

- 先用一句话说清需要用户做什么。打开完整界面点「使用前后」查看步骤。不要要求用户为了全绿更改默认浏览器、系统语言、时区或整机 IPv6。
- 完整检查时核对 HTTP 和 HTTPS 的默认程序、Firefox 的默认配置、专用进程和网页语言。实际窗口需另查。用户主动点「打开本机测试链接」才启动一次性本机 HTTP 测试页。不要索取或代点登录链接。普通测试页不能代表邮件程序或登录站点。
- 定位总开关以 Windows「位置」页面为准。不要凭保存的允许记录宣称已开启，也不要把检查程序被拒绝当作整台电脑关闭。分别报告检查程序的权限、Firefox 默认设置和网站授权。若用户已确认总开关为关，无需重复操作。
- 分开看五类代理设置、例外范围、本机 IPv6 和实测出口。异常例外只提示用户核对，不证明已发生直连。不要清空代理规则。系统、Firefox 和 DigiLink 变化后，检查原有保护和实测有效期。
- 第三方项目分别核对连接器授权、插件权限和分享内容。无相关使用时由用户自行确认。不要代填。

## 按需核对公网出口

- 默认离线。先核对专用配置、DigiLink、网络环境和 Firefox 防火墙。仅在用户要求联网检查时运行 `.\scripts\Collect-ClaudeSafety.ps1 -CheckEgress`。这会向 Cloudflare 发送一次代理请求，对方可见出口 IP。
- **深度检测另行授权**。`.\scripts\Collect-ClaudeSafety.ps1 -CheckBrowserNetwork -ExpectedCountry US` 包含 Cloudflare 查询，还用临时 Firefox 查询 IP.SB 和 bash.ws。两者可见测试出口 IP，bash.ws 还可见 DNS 解析器地址。仅在用户指定预期地区时保留对应的 `-ExpectedCountry` 参数。
- 「网络链路 → 公网出口」可选「Cloudflare 检查一次」或「Firefox 深度检测」。预期地区默认美国 US，也可选「仅显示」。两个定时开关独立，单次查询不授权定时检测。两项同时开启时合并，依赖顶部「每 60 秒自动复查」，重启后均关闭。
- 按[检查模型](references/check-model.md#公网出口检查)说明样本、时间和对比结果。首次建立地址指纹仅作说明，变化需复核。结果最多有效 180 秒。不要推断 Claude 标签页的实际路由、运营商、DNS 泄露或账号安全。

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
- 网页和 DNS 断线只采信独立实测记录。端口仍开着、上游中断要单独验证，不能确认则保留灰色。网页失败不能证明 DNS 没有外发。不要把测试结果扩展到其他配置、整台电脑或未来的所有请求。切换节点、代理模式、账号或授权后主动重新核实。不要自动勾选人工项目或强制结束用户程序。
