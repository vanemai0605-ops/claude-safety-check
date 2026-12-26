# Claude 安心检查

Windows 版 · v1.2.0 · [首次使用流程图](claude-safety-check/references/first-use-guide.md) · [七类检查说明](claude-safety-check/references/check-model.md) · [更新记录](CHANGELOG.md)

把 Claude 网页版的 **专用 Firefox 入口** 与 **七灯悬浮窗** 装在同一台电脑上。日常复查默认离线。公网出口查询、真实断线测试和防火墙变更均按需单独开启。项目由社区维护，无法预测账号处理结果。

| 桌面图标 | 用途 |
| --- | --- |
| Claude 安心检查 | 查看账号、设备、浏览器、网络、隐私、Claude Code 和第三方授权。按住标题拖动，点灯查看详情 |
| Claude 安心使用 | 先核对专用配置与 DigiLink 进程，再打开专用 Firefox。可要求 Firefox 防火墙规则通过 |

**绿灯**有通过依据，详情区分自动检查、独立实测与人工确认。**红灯**需要处理或复核。**灰灯**有未验证项目，或整类仅作说明、不适用。无需追求七灯全绿。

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

`7892` 是示例，先核对实际 HTTP 代理端口。首次创建专用配置时，确认预演结果后去掉 `-WhatIf`。已有 ClaudeSafe 时使用下面的命令保留偏好并升级入口。已部署 Firefox 防火墙且要求强制检查时，在第一行追加 `-RequireFirewall`。

```powershell
.\scripts\Install-ClaudeFirefox.ps1 -ShortcutOnly
.\scripts\Open-ClaudeSafe.ps1 -DesktopEntry -CheckOnly
```

## 可选的公网出口检查

进入「网络链路 → 公网出口」，选择预期地区（默认美国 US），点「检查一次」。选「仅显示」可查看出口地区，不判定通过。需要持续复查时，同时勾选「本次运行自动检查」和顶部的「每 60 秒自动复查」。出口自动检查默认关闭，重启安心灯后需重新开启。

专用配置、DigiLink、网络环境和 Firefox 防火墙均核验通过后，工具才会经本机代理向 Cloudflare 发出 HTTPS 请求。对方可见出口 IP，工具不显示或保存完整 IP。地区匹配只适用于这次请求，Claude 网页、DNS 和 WebRTC 仍要单独核实。详见[命令行用法与结果时效](claude-safety-check/references/check-model.md#公网出口检查)。

## 日常复查与断线测试

- 完整界面可开启紧凑模式、查看最近 30 次灯色变化，或逐项撤销人工确认。默认 60 秒复查一次，检查失败或超过 3 分钟没有新结果时清除旧结论。
- 监听检查约每 2 秒核对一次本机代理端口和进程。掉线时提醒，恢复后重新采集。它无法识别全部上游故障，不会强制关闭正在工作的 Firefox。
- 需要程序级限制时先读[防火墙预演、验收和回退](claude-safety-check/references/AUDIT-GUIDE.md)。同一 Firefox 程序路径的所有窗口都会受影响。桌面版和命令行需单独评估。
- **断线实测**需已通过的 Firefox 防火墙检查、普通用户会话、带 tkinter 的 Python 3.10 或以上版本。优先使用本机 Codex 配套 Python。无配套运行时可在命令行用 `-PythonPath` 指定完整路径。`.\scripts\Test-ClaudeSafeDisconnect.ps1 -Preview` 只做预检。实际测试由用户启动，临时管理员采样器会收集系统级 DNS 和网络事件，独立 Firefox 会访问示例域名。请先保存工作并关闭 Claude 页面。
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
