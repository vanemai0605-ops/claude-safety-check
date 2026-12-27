# Claude 安心检查

Windows 版 · v1.8.1 · [首次使用流程图](claude-safety-check/references/first-use-guide.md) · [检查说明](claude-safety-check/references/check-model.md) · [更新记录](CHANGELOG.md)

把 Claude 网页版的 **专用 Firefox 入口** 与 **安心灯悬浮窗** 装在同一台电脑上。安心灯首次安装默认只自动检查本机。可开启每 5 分钟联网检测，安心灯会记住选择。断线实测和防火墙变更需单独操作。项目由社区维护，无法预测账号处理结果。

| 桌面图标 | 用途 |
| --- | --- |
| Claude 安心检查 | 网页聊天显示四盏灯，完整检查显示七盏灯。按住标题拖动，点灯查看详情 |
| Claude 安心使用 | 先在本机核对专用配置、DigiLink 和适用的防火墙规则。通过后，专用 Firefox 默认只打开 IP 检测页 |

**绿灯**有通过依据，详情区分自动检查、独立实测与人工确认。**红灯**需要处理或复核。**灰灯**有未验证项目，或整类仅作说明、不适用。无需追求全绿。

## 每次怎样进入 Claude

1. 连接 DigiLink，查看安心灯，再双击桌面的「Claude 安心使用」。
2. 查看专用 Firefox 打开的 `https://ip.net.coffee/claude/`。专用主页也设为这个地址。核对出口地区、DNS 和 WebRTC，有疑问先停下排查。
3. 确认后，在**同一个专用窗口**按 Ctrl+L，亲自输入 `claude.ai` 并回车。核对网址后再登录。无需勾选，启动器不会自动跳转到 Claude。

**检测页属于第三方。** 打开时网站能看到出口 IP 和浏览器信息，还可能请求 Claude 相关站点检测可用性。不要在检测页输入账号、密码或验证码。关闭安心灯的定时联网选项不会阻止浏览器加载这个主页。

## 只用网页聊天

如果你只从「Claude 安心使用」进入网页聊天，点安心灯完整界面标题栏的齿轮，进入「设置」，勾选「只用网页聊天」。悬浮窗会缩短，两个界面都只显示 **设备、浏览器、网络、隐私** 四类。下次打开会记住选择。

账号与付款、Claude Code、第三方内容会隐藏，不计入灯色统计。默认浏览器、Firefox 默认配置和外部链接测试也会跳过。需要从邮箱打开链接、更换付款方式或连接工具时，取消勾选即可恢复七盏灯。

切换后先在本机复查。两种模式都会检查专用代理、防火墙、DNS、WebRTC 和网页授权。命令行使用 `Collect-ClaudeSafety.ps1 -ChatOnly`，省略参数则完整检查。

## 安装或升级

下载 [GitHub ZIP](https://github.com/vanemai0605-ops/claude-safety-check/archive/refs/heads/main.zip) 并完整解压，或使用本地发布包。核对来源和脚本后，在含 `Install-ClaudeSafety.ps1` 的目录打开普通 Windows PowerShell。系统自带的 5.1 即可，已有 PowerShell 7 也可以保留。若系统阻止运行，请先核实来源并遵循本机执行策略。

```powershell
.\Install-ClaudeSafety.ps1
.\Install-ClaudeSafety.ps1 -Apply -DesktopShortcut
```

第一行只预览。第二行校验文件、安装 Skill，并在缺少同名入口时创建「Claude 安心检查」。默认目标为 `$HOME\.codex\skills\claude-safety-check`，设置了 `CODEX_HOME` 时优先使用该路径。安装器按清单逐文件核对 SHA-256，清单本身不能证明作者身份。安装不会下载浏览器、修改防火墙、切换代理、登录或更改系统时区。

重新打开 Codex 会话后可直接说「用 $claude-safety-check 做一次本机检查，列出红灯原因和灰灯中还缺的证据」。也可以不用 Codex，直接运行桌面安心灯。

## 准备专用入口

先按[首次使用说明](claude-safety-check/references/first-use-guide.md)核对使用条件、系统设置和 Firefox 来源。进入**安装后的** Skill 文件夹。

```powershell
$root = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME '.codex' }
Set-Location -LiteralPath (Join-Path $root 'skills\claude-safety-check')
.\scripts\Install-ClaudeFirefox.ps1 -ProxyPort 7892 -WhatIf
```

`7892` 是示例，先核对实际 HTTP 代理端口。首次创建专用配置时，确认预演结果后去掉 `-WhatIf`。新版会设置检测页为专用主页并创建桌面入口。

**已有 ClaudeSafe 时**，升级 Skill 后，建议先保存工作并关闭专用 Firefox。下面第一行仅预览，确认目标正确后运行第二行。第三行仅做本机预检。

```powershell
.\scripts\Install-ClaudeFirefox.ps1 -StartupOnly -WhatIf
.\scripts\Install-ClaudeFirefox.ps1 -StartupOnly
.\scripts\Open-ClaudeSafe.ps1 -DesktopEntry -CheckOnly
```

`-StartupOnly` 也可在专用 Firefox 开着时执行。它只更新本工具管理的旧版 `user.js` 中的启动设置，保留注释、其他设置和会话数据，不改当前网页。**完全退出专用 Firefox，再从「Claude 安心使用」打开，新主页才会生效。**

若入口缺失或旧快捷方式直接打开 Claude，另用 `.\scripts\Install-ClaudeFirefox.ps1 -ShortcutOnly` 修复入口。需要强制检查 Firefox 防火墙时加 `-RequireFirewall`。`-ShortcutOnly` 不会迁移主页。遇到自定义配置时先核对差异，避免覆盖。详见[旧版升级说明](claude-safety-check/references/first-use-guide.md#3-准备-claudesafe)。

## 新增检查在哪里

第一次用，点完整界面底栏的「使用前后」。点首页任意卡片或悬浮窗上的灯查看详情。需要处理和待核对的项目排在前面，点一行展开原因和操作。标题栏的「重新检查」可立即复查本机。

- **外部链接**打开「浏览器隔离 → 实际打开链接的窗口 → 打开本机测试链接」。如果跳到其他浏览器，请关掉测试页，从「Claude 安心使用」进入。普通链接、邮箱和登录窗口可能各有打开方式。
- **电脑定位**若安心灯无法判断且未发现检查程序可访问定位，先看 Windows「设置 → 隐私和安全性 → 位置」。确认第一项显示「关」，再到「隐私权限 → Windows 定位权限」勾选“我已在 Windows 设置中确认「定位服务」总开关为关”。可随时取消，最长保留 30 天。定位权限检测结果变化或更换专用配置后需重新核对。勾选不会更改定位设置，也不影响其他检查。
- **代理例外**查看哪些规则的范围可能过宽。发现例外时先核对来源，不能凭例外表认定流量已经外泄。
- **更新提醒**Windows、Firefox 或 DigiLink 变化后，检查本地保护并按需重做断线实测。

- **设备环境**显示上次成功校时的时间。即使服务已正常停止，安心灯也会核对 Windows 本机日志。无需开启定位。在「系统时区」下点「用当前语言和时区作预设」可保存比较标准，不会更改 Windows 设置。
- **浏览器隔离和隐私权限**查看 Firefox 当前版本的保护、扩展代理权限、已保存的站点定位许可和 WebRTC 运行结果。离线复查可能短暂启动隐藏的临时 Firefox，仅使用本机回环测试。运行测试需 Codex 配套的 Python 3.10 或以上版本。
- **网络链路**查看 Windows 防火墙状态。展开「公网出口」，预期地区默认「美国 US」。需要更改时点「其他地区」，无需比较时选「仅显示」。

## 怎样自动检测网络

在「网络链路 → 公网出口」勾选 **每 5 分钟自动深度检测**，并保留「设置 → 每 60 秒自动复查」。首次勾选或下次打开安心灯时会先检测一次，此后每 5 分钟检查代理上游、公网 IP 变化、IPv4、IPv6 和 DNS。无需再勾选 Cloudflare。

**联网前请注意**，Cloudflare、IP.SB 和 bash.ws 可见测试出口 IP，bash.ws 还可见 DNS 解析器地址。工具不保存明文 IP。深度检测使用临时 Firefox，结果无法代表已登录的 Claude 标签页。

| 操作 | 查询内容 |
| --- | --- |
| Cloudflare 检查一次 | 经 DigiLink 查询代理上游和出口地区，比较地址变化 |
| Firefox 深度检测 | 包含 Cloudflare 查询，另用临时 Firefox 访问 IP.SB 和 bash.ws，比较多站点、IPv4、IPv6 出口并观察 DNS 解析器 |

两个按钮都只查一次。单独勾选「本次运行自动检查 Cloudflare」时每分钟查询一次，重开安心灯后关闭。开启自动深度检测后，Cloudflare 已包含在内，每分钟的单独查询会关闭。在「设置」中暂停自动复查后，新的定时出口查询会暂停，已开始的检查会完成。断线自动关窗有独立的联网开关。详见[检测时间与结果有效期](claude-safety-check/references/check-model.md#检测时间与结果有效期)。

## 断线时自动关闭专用 Firefox

在安心灯打开 **网络链路 → 断线自动关窗**，勾选 **断线时关闭专用 Firefox**。默认关闭，本机会记住选择。先保存工作并退出已有的专用窗口，下次从桌面「Claude 安心使用」启动时生效。取消勾选会停止当前监控。暂停安心灯复查、关闭深度检测或退出安心灯都不会停止这项独立监控。

开启后，启动器会先核对 Firefox 防火墙规则、DigiLink 本机端口和一次 Cloudflare 连接。通过后，专用 Firefox 仍只打开 IP 检测页。使用期间，启动器在后台做两件事。

| 检查 | 何时请求关窗 |
| --- | --- |
| 约每秒核对本机端口和原监听程序 | 发现监听消失或程序更换时 |
| 约每 5 秒经 DigiLink 向 Cloudflare 发一次 HTTPS HEAD 请求，Cloudflare 可见出口 IP | 连续 3 次连接失败或超时时。Cloudflare 单独故障也可能误关 |

**请及时保存草稿。** 启动时断线，如果专用窗口还没出现，监控最多等 10 秒，每次重试都核对身份。它只请求正常关闭。遇到保存提示、身份无法核实或窗口仍在，请手动处理。关窗不保证瞬时完成，程序不会强制结束进程、关闭普通浏览器、修改防火墙、注销账号或重连后自动重开。

**升级后**，重新打开安心灯以加载新界面。已在运行的关窗监控会继续守护原窗口。保存工作、退出专用 Firefox 再从「Claude 安心使用」打开，才会用上新版启动器。若需断线实测，请先让专用窗口保持关闭。

## 日常复查与断线测试

- 在「设置」中开启「紧凑悬浮窗」，点底栏「灯色记录」查看最近 30 次灯色变化。人工确认可在各项详情中撤销。默认每 60 秒复查本机设置和 DigiLink。本机复查失败或超过 3 分钟没有新结果时清除旧结论。
- 安心灯约每 2 秒核对一次本机代理端口和进程。发现监听消失会亮红灯，恢复后重新采集。端口正常也可能遇到上游故障。检测结果不足时保留灰色。
- 需要程序级限制时先读[防火墙预演、验收和回退](claude-safety-check/references/AUDIT-GUIDE.md)。同一 Firefox 程序路径的所有窗口都会受影响。桌面版和命令行需单独评估。
- 点底栏 **断线实测**，按提示手动断开并重连 DigiLink，分别核对本机代理端口关闭时的网页和 DNS 行为。首次实测后，环境一致就保留上次记录，无需每天断网。网络、程序、代理进程或保护设置变化后请重测。若端口仍开着、只有上游线路中断，请单独核对，无法重现就留灰。
- 运行断线实测需已通过的 Firefox 防火墙检查、普通用户会话、带 tkinter 的 Python 3.10 或以上版本。优先使用本机 Codex 配套 Python。无配套运行时可在命令行用 `-PythonPath` 指定完整路径。`.\scripts\Test-ClaudeSafeDisconnect.ps1 -Preview` 只做预检。实际测试由用户启动，临时管理员采样器会收集系统级 DNS 和网络事件，独立 Firefox 会访问示例域名。请先保存工作并关闭所有专用 Firefox 窗口。
- [适用边界](claude-safety-check/references/THREAT-MODEL.md)介绍了回环代理、上游解析、手动确认和真实流量的区别。

## 回退一个版本

关闭旧安心灯，回到升级时使用的解压目录。把升级输出中的 `BackupId` 交给同一版安装器。以下命令先预演再执行。若升级后的文件又被改动，请先保存差异。

```powershell
$backup = Read-Host '请输入升级时保存的 BackupId'
.\Install-ClaudeSafety.ps1 -Rollback $backup
.\Install-ClaudeSafety.ps1 -Rollback $backup -Apply
```

回退只恢复 Skill 文件。专用 Firefox 偏好、桌面入口、个人确认及防火墙分别管理。回退后先检查快捷方式与旧版启动脚本的兼容性。备份位于 Codex 主目录的 `backups\claude-safety-check` 下。

## 隐私与测试

离线报告不查询公网 IP。涉及公网出口、节点变化、账号、付款与连接器的项目需要另行核对。请勿将个人配置、日志、实测原始文件和备份发布到仓库。仓库中的 `tests` 提供回归用例，[验证清单](CHANGELOG.md)区分离线、回环和需要实际设备的场景。

[MIT 许可证](LICENSE)
