# 更新记录

## 1.1.0

| 阶段 | 变化 |
| --- | --- |
| 1 · 结果可靠性 | 修正未知项目误绿、单配置读取和统计异常。区分确认与自动通过。减少代理、路径、地址及活动明细暴露。核对规则生效范围与运行程序 |
| 2 · 断线实测 | 新增自愿启动的独立 Firefox 测试，分别判断断开前、端口关闭时、恢复后的网页响应与 Windows DNS 事件。异常跟踪和缺失对照不能作为通过证据 |
| 3 · 启动和提醒 | 桌面入口核对专用配置、Firefox 签名、DigiLink 监听路径和防火墙要求。监听消失时展开提示。网络确认与实测最多 24 小时，其他人工确认最多 30 天 |
| 4 · 安装与界面 | 悬浮窗支持拖动、记忆位置、紧凑模式和灯色历史。新增清单安装、升级前备份、写入异常恢复和按备份编号回退 |
| 5 · 发布与验证 | 公开源码和分发包使用同一份校验清单。提供全新目录安装、升级、回退和双版本离线回归用例 |

### 从旧版升级

1. 先保存工作并关闭旧安心灯。使用根目录安装器预览、升级，记录 `BackupId`。
2. 已有专用配置时只升级入口。若启用了 Firefox 防火墙规则，使用 `-ShortcutOnly -RequireFirewall`。
3. 再打开安心灯。旧版没有绑定环境的勾选不自动继承，逐条重新核对。原有防火墙保持原状，更新路径时先预演。
4. 已打开的 Firefox 不会被自动关闭。配置有变更时请保存工作，再手动退出并重开。

### 验证清单

开发者在仓库根目录运行下列离线用例。请分别用 Windows PowerShell 5.1 和安装的 PowerShell 7 运行。Python 用例使用 Windows 版 Python 3.10 以上。

```powershell
$ErrorActionPreference = 'Stop'
Get-ChildItem .\tests\Test-*.ps1 | Where-Object Name -ne 'Test-FirefoxDnsLoopback.ps1' | ForEach-Object { & $_.FullName }
python -I -B .\tests\test_disconnect_guide.py
```

- **离线回归**覆盖采集、三色灯、证据配对、启动条件、规则替换、安装、文件锁和回退。用空目录与独立 Codex 目录检查安装。启用 `Show-ClaudeSafetyDashboard.ps1 -SelfTest` 可在本机进行隐藏界面自检。
- **本机回环**可单独运行 `tests\Test-FirefoxDnsLoopback.ps1`。它用临时配置检查 Firefox 是否向本机代理交付随机域名，只能证明该次交付。
- **真实场景**按[首次流程](claude-safety-check/references/first-use-guide.md)在目标设备执行。分别记录断开代理、端口保持但上游中断、睡眠唤醒、切换热点、浏览器升级、切换节点和重启。测试前先保存工作。未实测的场景请保留未知。
