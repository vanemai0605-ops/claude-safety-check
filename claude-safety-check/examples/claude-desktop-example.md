# 网页版与桌面应用如何选目标

示例均在 Skill 目录中用 Windows PowerShell 5.1 或 PowerShell 7 运行。命令只读或预演。路径、包名和端口均为示例，请按本机核实值替换。

## 只使用网页

在 ClaudeSafe 窗口地址栏输入 `about:support`，确认专用配置目录和程序完整路径。规则组使用 `Firefox`。若普通火狐与专用火狐共用一个 `firefox.exe`，启用程序防火墙会限制所有共用窗口。只需要专用配置时，保留浏览器内代理与 DNS 设置，跳过共用程序的防火墙部署，并保留未验证项。

```powershell
.\scripts\Open-ClaudeSafe.ps1 -CheckOnly
.\scripts\Test-ProxyOnly.ps1 -AppId Firefox -ExecutablePaths @('C:\Program Files\Mozilla Firefox\firefox.exe') -ProxyPort 7892
```

## 使用独立桌面应用

Claude 桌面版、网页版和 Claude Code 可以使用不同的程序和网络路径。先用任务管理器的「打开文件所在的位置」并对照下列只读清单。遇到路径为空、同名或多版本程序时先核实来源。不要把清单直接传给安装命令。

```powershell
Get-Process -Name Claude -ErrorAction Stop | Select-Object Id, ProcessName, Path
```

确认主程序和每个助手都可使用显式本机代理后，单独填写目标。助手名称仅作占位，不要把无关程序、共享宿主或代理核心加入列表。

```powershell
$app = @{
    AppId = 'ClaudeDesktop'
    ExecutablePaths = @('D:\Apps\Desktop\Claude.exe', 'D:\Apps\Desktop\helper.exe')
}
$audit = .\scripts\Test-ProxyOnly.ps1 @app -ProxyPort 7892
$audit | Select-Object Configuration, RuntimeStatus, Uncovered, MissingOrUnreadable
$audit.Snapshot
$plan = .\scripts\Install-ProxyOnly.ps1 @app -WhatIf
$plan.Plan
$plan.RetiringPrograms
```

## Microsoft Store 安装

使用当前用户已安装的确切包名和包内相对路径。预演后将解析出的绝对路径与运行中的文件核对。

```powershell
$store = @{
    AppId = 'MyDesktopApp'
    AppxName = 'Vendor.App'
    AppxRelativePaths = @('app\MyApp.exe', 'app\resources\helper.exe')
}
$plan = .\scripts\Install-ProxyOnly.ps1 @store -WhatIf
$plan.Plan
.\scripts\Test-ProxyOnly.ps1 -AppId $store.AppId -ExecutablePaths $plan.Programs -ProxyPort 7892
```

## 更新与验收

- 看 `Snapshot` 中的独立助手、监听进程和后台服务。若仅靠 TUN 联网，先停止部署。Cowork、容器或虚拟机要单独核对。
- 软件升级后重新解析路径。用 `-ReplaceExisting -WhatIf` 查看仍需保留的程序和 `RetiringPrograms`。如确需放弃旧路径，逐一授权并用 `-RetirePaths` 精确列出，详见[操作和回退](../references/AUDIT-GUIDE.md)。
- 安心灯默认检查 Firefox。要同时检查桌面版，可在[私有配置](../references/check-model.md)的 `firewall.appIds` 中列出 `Firefox` 和实际桌面组名，在 `executablePaths` 中填入预期完整路径。断线向导使用隔离 Firefox，桌面应用仍需另做独立验证。
