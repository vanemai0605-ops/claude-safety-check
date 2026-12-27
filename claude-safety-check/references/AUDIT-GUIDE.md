# 程序断线保护操作说明

在 Windows 10/11 的 Skill 目录（含 `SKILL.md`）运行以下命令。Windows PowerShell 5.1（`powershell.exe`）和 PowerShell 7（`pwsh.exe`）可分别使用，系统自带的 5.1 可用于快捷方式、界面及 Windows 管理模块。遇到模块缺失时可在 5.1 中复查。执行受限时核对脚本来源并遵循本机或组织策略。安装 Skill、检查、修改规则和断线实测需要分别决定。

## 1. 确认目标和共用范围

检查 Windows 防火墙时同时核对排除的网卡。当前出口网卡被排除时请先处理，排除项无法核实或与当前出口无关时保留待核对状态。不要为消除提醒而随意修改系统规则。

断线实测前请退出专用 Firefox。预览就绪只说明当时本机条件满足，开始采样前还会复查。实测期间专用入口暂停启动。网页仍有响应或发现异常 DNS 记录时，即使重连失败也要检查异常提示和发生时间。环境变化后请重新验证。

先在专用窗口按 Ctrl+L，输入 `about:support`。核对「应用程序二进制文件」和「配置文件夹」。普通 Firefox 与 ClaudeSafe 若共用同一程序，安装规则会同时限制两者。需要保留普通窗口直连能力时，跳过共用程序的防火墙部署或先规划独立安装。桌面版、商店应用见[示例](../examples/claude-desktop-example.md)。

以下只读命令中的路径和 7892 端口要按已核实的实际值填写。

```powershell
$target = @{
    AppId = 'Firefox'
    ExecutablePaths = @('C:\Program Files\Mozilla Firefox\firefox.exe')
}
.\scripts\Open-ClaudeSafe.ps1 -CheckOnly
$audit = .\scripts\Test-ProxyOnly.ps1 @target -ProxyPort 7892
$audit | Select-Object Configuration, RuntimeStatus, Reasons, MissingOrUnreadable, Uncovered
$audit.Snapshot
```

核对端口归属、正在使用的路径、独立助手和后台服务。仅将已核实且本身可用显式本机代理的程序加入列表。排除代理核心、共享宿主和系统组件。仅靠 TUN 转发的应用可能完全断网。先看[保护范围](THREAT-MODEL.md)。

## 2. 预演安装或替换

```powershell
$preview = .\scripts\Install-ProxyOnly.ps1 @target -WhatIf
$preview | Select-Object Existing, ExistingPrograms, ExistingNames, Programs, RetiringPrograms
$preview.Plan | Format-Table Program, Kind, RemoteAddress, InterfaceAlias -Wrap
```

目录联接可能同时列出原路径和实际路径。可选 `-PhysicalInterfaceAliases @('WLAN')` 只接受实际物理接口名，通常省略。遇到 `Existing=unknown` 或归属不清，先解决读取问题。

已有同组规则时，`-ReplaceExisting` 会替换整个组。把仍需保护的程序和助手都放入新计划，再逐条核对将失去保护的旧路径。

```powershell
$update = .\scripts\Install-ProxyOnly.ps1 @target -ReplaceExisting -WhatIf
$update.ExistingPrograms
$update.Programs
$update.RetiringPrograms
```

若 `RetiringPrograms` 非空，先确认旧程序已停用且用户明确同意撤掉相应保护。将逐一批准的旧路径完整写入 `-RetirePaths`，再预演。例如只有一个获准移除的路径时使用以下形式。不要自动把预演输出传给该参数。漏项、多项、路径已变化都会阻止写入。

```powershell
.\scripts\Install-ProxyOnly.ps1 @target -ReplaceExisting -RetirePaths @('D:\OldApps\Firefox\firefox.exe') -WhatIf
```

## 3. 授权后变更与入口检查

先说明受影响的程序、网络中断风险、备份和回退。获得针对本次规则的明确授权后，在同一账户的管理员窗口重新核对参数。仅把选定的 `Install-ProxyOnly.ps1` 命令中 `-WhatIf` 换为 `-Apply`。安装和撤销防火墙脚本缺少 `-Apply` 时只预演，附带 `-WhatIf` 时始终预演。

写入前导出整机策略至 `%LOCALAPPDATA%\ClaudeSafety\FirewallBackups` 下的独立 `.wfw` 文件。导出失败会停止。替换先生成并核对新组的有效策略，再移除旧组。新组核对失败会尝试清理新增项并保留旧组。移除旧组中途失败可能留下多批规则，此时保留已验证的新组，重新盘点后再处理。

要让专用入口在 `Firefox` 规则组缺失时也阻止打开新网页，可单独预演以下入口更新。它保留已有专用偏好。用户同意更新快捷方式后仅去掉 `-WhatIf`，此脚本不使用 `-Apply`。目标存在冲突时先核实旧入口，再决定是否允许 `-ReplaceShortcut`。

```powershell
.\scripts\Install-ClaudeFirefox.ps1 -ShortcutOnly -RequireFirewall -WhatIf
.\scripts\Open-ClaudeSafe.ps1 -CheckOnly -RequireFirewall
```

## 4. 分开验收

```powershell
$r = .\scripts\Test-ProxyOnly.ps1 @target -ProxyPort 7892 -SinceMinutes 60
$r | Select-Object Configuration, RuntimeStatus, Reasons, MissingOrUnreadable, Uncovered
$r.Snapshot
$r.Blocks5157
```

- `Configuration` 为 `pass` 仅表示所列路径的有效规则满足要求。`absent` 表示找不到该组，`unknown` 表示证据不足，`review` 表示有缺项、冲突或路径待核对。
- `RuntimeStatus` 另查正在运行的副本。`idle` 表示未见目标运行，`not-read` 表示未采集此快照。查看 `OtherCopies`、`UnreadableCopies`、`Candidates` 和 `RunningServices`，特别注意升级后换目录和同名副本。
- 核对正常使用时的 `ToProxyPort` 和 `EstablishedRemote`。已有连接可能早于规则，保存工作后再重启目标程序复查。UDP 端点数量无法说明流量去向。
- 最近 60 分钟最多读取 2048 条 5157 事件。只统计出站、非回环、程序路径和规则归属均匹配的记录。检查 `ReadStatus`、`Truncated`、`MissingOrigin` 和设备路径映射状态。无记录、缺字段或权限不足都不能证明没有风险。工具不会开启系统审计。`Tcp443`、`Dns53`、`Udp` 可能重叠。

## 5. 自愿实测断线

先预演，或在完整界面查看测试提示。需要指定 Python 时，给 `-PythonPath` 传入可信的本机解释器完整路径。

```powershell
.\scripts\Test-ClaudeSafeDisconnect.ps1 -Preview
```

1. 仅在用户同意访问外部测试站点、进行本机跟踪和中断连接后启动交互测试。保存工作，关闭 Claude 和专用窗口。远程控制依赖这条网络时不要断开。
2. 点安心灯完整界面底栏的「断线实测」，或运行 `.\scripts\Test-ClaudeSafeDisconnect.ps1`。按提示核对测试配置、浏览器和端口。临时 Firefox 使用隔离配置，匹配受检的关键设置。管理员权限用于本机 ETW 事件监测。
3. 正常访问后由用户手动断开 DigiLink。核实监听是否已消失，观察普通新页面、独立测试域名和网络事件，然后由用户重连并验证恢复。监听仍在时无法证明端口已关闭。另行核对代理仍监听但上游中断的情形。
4. 网页断线和 DNS 断线分别判定。仅看到网页打不开，不能确认 DNS 查询路径。取消、跟踪不完整或测试环境变化时以实际记录为准，证据不足保留未知。详见[检查模型](check-model.md)。

**排查向导启动失败**。如果看见「Windows 事件记录启动失败」，请保持 DigiLink 连接，先看网络详情。1.1.0 的采样命令存在参数冲突，升级到 1.1.1 可修复。若提示权限不足，请检查管理员授权与组织策略。网页和 DNS 都会保留未知。向导、结果提示关闭并完成复查后即可重试。

## 6. 回退和恢复

关闭敏感会话。禁用或删除保护可能恢复应用直连。以下为三种操作的预演。

```powershell
.\scripts\Remove-ProxyOnly.ps1 -AppId $target.AppId -WhatIf
.\scripts\Remove-ProxyOnly.ps1 -AppId $target.AppId -Enable -WhatIf
.\scripts\Remove-ProxyOnly.ps1 -AppId $target.AppId -Delete -WhatIf
```

- **临时禁用**优先用第一条。用户批准后只将对应命令的 `-WhatIf` 换为 `-Apply`。强制要求防火墙的入口会继续拒绝未受保护的新会话。
- **重新启用**先检查 `CanEnable`。缺失、混合或残缺的规则批次需重新规划。启用会核对 `ActiveStore` 双栈覆盖，已启用也要检查。部分禁用或启用失败会尝试还原原状态，请再做独立审计。
- **永久删除**须单独授权。`RequiresDisableFirst` 为真时先禁用整组并核实，再预演删除。删除中断时核对残留的禁用规则，勿盲目重启。不要自动导入整机备份。

回退 Skill 文件版本不会回退防火墙或 Firefox 配置。任何变更后重新核对入口、双栈策略、正常连接和实测结果。

参考 [Microsoft 5157 与 FilterOrigin 说明](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation)和[策略导出说明](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-advfirewall)。
