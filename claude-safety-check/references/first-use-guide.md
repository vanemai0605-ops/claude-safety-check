# 第一次使用 Claude 安心检查

适用于 Windows 上的 Firefox 网页版。先按仓库首页安装 Skill。下文命令都在包含 `SKILL.md` 的文件夹中运行。电脑已装旧版时，先看第 3 步的「保留已有配置」。

## 流程图

```mermaid
flowchart TD
    A{实际使用地区和账号符合官方要求吗} -->|不确定| B[先核实官方说明]
    A -->|是| C[核对电脑时间 语言 键盘]
    C --> D[安装官方 Firefox]
    D --> E[确认 DigiLink 端口并配置专用入口]
    E --> F{需要程序级断线保护吗}
    F -->|需要| G[预演并核准防火墙范围]
    G --> H[验证规则并要求入口检查]
    F -->|不需要| I[保留未实测状态]
    H --> J{是否调整 IPv6}
    I --> J
    J --> K[按选择处理后打开安心灯]
    K --> L{启动条件是否通过}
    L -->|否或未知| M[查详情 处理后复查]
    M --> K
    L -->|是| N[可选断线实测 恢复后复查]
    N --> O{同意联网检查吗}
    O -->|是| T[按需核对代理出口 另查浏览器 DNS 与 WebRTC]
    O -->|否| U[保留未测状态]
    T --> P{关键问题已解决吗}
    U --> P
    P -->|否| M
    P -->|是| Q[从专用入口打开官网并亲自登录]
```

## 1. 确认使用条件和电脑设置

先查 [Claude 官方支持地区](https://support.claude.com/en/articles/8461763-where-can-i-access-claude)。有账号限制时先核实原因，使用官方支持渠道。Windows「设置 → 时间和语言」里核对日期、时间、时区、显示语言和键盘。以实际需求为准。检测网站的城市或时区估算可能与实际地点不同。

## 2. 安装并确认 Firefox

从 [Mozilla 官方网站](https://www.mozilla.org/firefox/windows/) 下载，核对文件来源后安装。以下示例使用常规桌面版安装路径。其他路径可在安装脚本加 `-FirefoxPath` 指定 Mozilla 签名的本地 `firefox.exe`。

## 3. 准备 ClaudeSafe

在 DigiLink 中查看本机 HTTP 代理端口。下面以 `7892` 为例。先保存工作，关闭专用 Firefox 窗口。普通火狐的用户目录不要选作专用配置。

```powershell
.\scripts\Install-ClaudeFirefox.ps1 -ProxyPort 7892 -WhatIf
```

确认预演项后，去掉 `-WhatIf` 执行。脚本创建独立目录和「Claude 安心使用」桌面入口。模板固定本机 HTTP 与 HTTPS 代理，关闭直连回退、DNS 预取、WebRTC 和定位，默认拒绝摄像头、麦克风与通知。部分视频通话、内网域名、登录自动填充可能不可用。

**保留已有配置**。仅修复或升级旧入口时运行 `.\scripts\Install-ClaudeFirefox.ps1 -ShortcutOnly`。已部署 Firefox 规则并需要强制检查时加 `-RequireFirewall`。同名快捷方式指向其他程序时先查明原因。替换前的快捷方式副本位于 `%LOCALAPPDATA%\ClaudeSafety\ShortcutBackups`。完整安装会替换专用 `user.js`，原文件在旁边备份。还原前退出专用窗口，恢复原文件后再检查 `about:config` 中 Firefox 已保存的偏好。

## 4. 确认正在使用哪个窗口

在目标 Firefox 中按 Ctrl+L，输入 `about:support`，按回车。默认专用配置文件夹末尾为 `ClaudeSafe`。高级偏好页为 `about:config`，中间没有空格。可以将 `assets/firefox/check.html` 拖入该窗口，或退出专用窗口后运行 `.\scripts\Open-ClaudeSafe.ps1 -LocalCheck`。本地页只检查 WebRTC 接口，不探测公网。

## 5. 建立断线保护

专用配置会把网页域名交给本机代理，使用 `network.dns.disabled` 限制新解析。[Firefox 解析器实现](https://github.com/mozilla-firefox/firefox/blob/main/netwerk/dns/nsHostResolver.cpp)可用于核对相关偏好。缓存、数字 IP、代理自己的 DNS 和其他程序需分别判断。

需要程序级限制时先看[预演、部署和撤销](AUDIT-GUIDE.md)。同一 `firefox.exe` 下的普通浏览器也会受影响。规则不限制到单一回环端口。确认普通窗口的需求后再部署，并用 `-ShortcutOnly -RequireFirewall` 升级入口。桌面版另见[程序选择示例](../examples/claude-desktop-example.md)。

## 6. 选择是否调整 IPv6

保留默认设置，或先查证当前出口是否符合需要再决定。调整 DigiLink 与修改 Windows 网卡的影响范围不同。工具不自动修改两者。配置变更后重新测试 IPv4、IPv6 和 DNS。

## 7. 打开安心灯

连接 DigiLink，双击「Claude 安心检查」。按住拖动区移动，双击或点「详情」打开完整界面。红灯先查原因，灰灯看缺少什么证据。仅人工核实过的项目才勾选。网页用户的 Claude Code 可以保持灰色。见[灯色、时效与记录位置](check-model.md)。

```powershell
.\scripts\Open-ClaudeSafe.ps1 -DesktopEntry -CheckOnly
```

这条命令只检查启动条件，不打开网站。检查失败时先核对入口、程序签名、偏好冲突、监听程序及规则。已有窗口需要手动切回。安心灯发现端口异常时提醒，不强制退出应用。

## 8. 可选的真实断线测试

仅在已配置 Firefox 防火墙、DigiLink 已连接且有带 tkinter 的 Python 3.10 或以上版本时使用。请先保存工作，关闭 Claude 页面。其他应用可能短暂中断网络。预检不打开网站。

```powershell
.\scripts\Test-ClaudeSafeDisconnect.ps1 -Preview
```

在完整界面点「断线实测」，按提示确认后只给采样器临时管理员权限。独立 Firefox 会访问 `example.com`、`example.org` 及子域名，可能跟随网站重定向。等待提示，保持 Wi-Fi 或网线连接，手动断开 DigiLink，再按提示立即重连。提示卡住时优先重连。测试不会自行切换代理或登录账号。

短时系统级跟踪可能涉及其他程序的 DNS 和网络活动。脚本尝试清除原始记录，只保留本机结论。拒绝、取消、超时、监测证据不足时不能判为通过。该实测覆盖代理端口关闭，上游中断但端口仍在的情况须另外验证。详见[验收步骤](AUDIT-GUIDE.md)。

## 9. 按需检查公网出口

默认不联网。需要核对代理出口时，先确认 ClaudeSafe 配置、DigiLink、网络环境和 Firefox 防火墙均通过检查。缺少防火墙保护时可跳过此项。

1. 在安心灯打开「网络链路 → 公网出口」。预期地区默认美国 US，按实际期望改选。不需要比较时选「仅显示」。
2. 同意向 Cloudflare 发送请求后点「检查一次」。对方会看到出口 IP。工具只展示地区、IPv4 或 IPv6、时间和比较结果，不保存完整 IP。
3. 如果想每分钟复查，同时勾选「本次运行自动检查」和顶部「每 60 秒自动复查」。取消前者即可停止定时出口查询并保留本机复查。下次打开安心灯，出口自动查询仍默认关闭。

**浏览器需单独核对。** 同意访问其他第三方网站后，可在专用窗口查看 [Claude AI IP 检测页](https://ip.net.coffee/claude/)，分别查看浏览器出口、DNS 和 WebRTC。代理到 Cloudflare 的路径可能与 Claude 网站不同。地区库冲突、IPv6 提醒或第三方分数都不能单独判断账号是否可用。切换节点后撤销旧确认，重新检测。

## 10. 登录和日常使用

处理红灯和关键未知项，确认满足使用条件。双击「Claude 安心使用」打开专用窗口，核对 [Claude 官网](https://claude.ai/) 域名。本人完成密码、邮件、验证码和付款。先试一句不含隐私的问题。上传文件和启用连接器前核对授权范围。

日常先连接 DigiLink，再检查安心灯，最后打开专用入口。用完先关 Claude 页面，再更改网络。程序、代理模式、节点、系统或规则更新后复查。
