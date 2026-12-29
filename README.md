# CampusNetGuard

Windows 校园网守护工具，支持武汉理工大学 **WHUT-WLAN** 和 **WHUT-1X**。它在指定的无线网卡上检查公网是否可用。开启双网切换后，当前网络失效时会尝试另一条，只有通过同一接口的 HTTPS 验证才确认恢复。健康连接会继续使用，包括已经恢复上网的备用网。

**[下载 v1.2.0 · Windows x64](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.0/CampusNetGuard-1.2.0-windows-x64.zip)** · [SHA-256](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.0/CampusNetGuard-1.2.0-windows-x64.sha256) · [更新与构建](RELEASE.md) · [验收报告](ACCEPTANCE.md)

本项目由社区维护，与学校无隶属关系。需具备合法校园网使用权限，并在 Windows 中保存目标网络配置。程序沿用 Windows 认证和证书验证。校方要求重新输入凭据或处理账号状态时，可能仍需人工操作。

## 安装与首次检查

需要 Windows x64、Windows PowerShell 5.1 和可用的无线网卡。推荐下载上方 Windows 包，内含 Python 运行时。GitHub 自动提供的 Source code 压缩包适合开发者。

1. 将 ZIP 和校验文件放在同一文件夹。在该文件夹打开 PowerShell，核对文件完整性。发行文件未做代码签名。

```powershell
$file = 'CampusNetGuard-1.2.0-windows-x64'
$expected = ((Get-Content -LiteralPath ".\$file.sha256" -Raw) -split '\s+')[0]
if ((Get-FileHash -LiteralPath ".\$file.zip" -Algorithm SHA256).Hash -ne $expected) {
    throw 'SHA-256 mismatch'
}
```

2. 把 ZIP 完整解压到固定目录，保留 `_internal`、程序和脚本的相对位置。在解压后的程序目录执行预检。以下命令不会切换网络。默认目标为 `WHUT-1X`，当前连接其他网络时，诊断可能显示未连接目标。

```powershell
.\CampusNetGuard.exe --version
.\install.ps1 -ValidateOnly
.\CampusNetGuard.exe --diagnose --verify
```

3. 以日常使用校园网的同一位 Windows 用户打开管理员 PowerShell，在程序目录运行安装脚本。**默认安装为观察模式**，只采样、记录和告警。仅想临时观察可直接运行 `.\CampusNetGuard.exe --observe`。

```powershell
.\install.ps1
.\CampusNetGuard.exe --status
```

安装器注册 `CampusNetGuard` 和 `CampusNetGuardKeeper`。当前用户登录后约 15 秒启动，锁屏可继续运行。注销、睡眠及开机后尚未登录期间不提供后台联网保障。唤醒后会重新检测。托盘正常退出会保留停止标记，异常退出由监督程序处理。

## 启用双网切换

先分别通过 Windows 正常连接并保存两个网络，确认都能独立上网。切换会改变当前无线连接，可能中断依赖该链路的 SSH、VPN 或下载。请在允许切换时启用。首次安装只观察单网，旧版升级也不会自动获得双网许可。

在程序目录打开管理员 PowerShell。以下示例将 `WHUT-WLAN` 设为首选，将 `WHUT-1X` 设为备用。输入本机实际的无线网卡名称，脚本会在本机读取其 GUID。请勿公开配置文件或命令输出。

```powershell
Get-NetAdapter -Physical | Select-Object Name, Status
$name = Read-Host 'Wi-Fi adapter name'
$wifi = @(Get-NetAdapter -Physical | Where-Object { $_.Name -eq $name })
if ($wifi.Count -ne 1) { throw 'Select exactly one Wi-Fi adapter' }
$path = Join-Path $env:ProgramData 'CampusNetGuard\config.json'
$cfg = Get-Content -LiteralPath $path -Encoding UTF8 -Raw -ErrorAction Stop | ConvertFrom-Json
$cfg | Add-Member -NotePropertyMembers @{
    ssid = 'WHUT-WLAN'
    fallback_ssid = 'WHUT-1X'
    interface_guid = ([guid]$wifi[0].InterfaceGuid).ToString('B').ToUpperInvariant()
} -Force
$cfg | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $path -Encoding UTF8 -ErrorAction Stop
.\CampusNetGuard.exe --diagnose --verify
if ($LASTEXITCODE -ne 0) { throw 'Verify the selected Wi-Fi before enabling recovery' }
.\CampusNetGuard.exe --enable-failover
if ($LASTEXITCODE -ne 0) { throw 'Check the WLAN settings' }
.\install.ps1 -EnableRecovery
.\CampusNetGuard.exe --status
```

查看状态中的故障切换许可和最近采样模式。旧配置如曾手动关闭 `automatic_recovery` 或 `enforce_ssid`，需明确将两者恢复为 `true` 才能启用切换。更改网络顺序或更换网卡后需要重新授权。运行中修改配置后，重新运行相应模式的安装命令加载配置。

**随时撤销**可在托盘选择“关闭自动修复，切换纯观察”，或执行以下命令。它会清空切换、直接修复及无感认证试验许可，继续采样。

```powershell
.\CampusNetGuard.exe --observe-now
```

## 掉线时会发生什么

| 情况 | 启用双网切换后的处理 |
|---|---|
| 无线已关联且有 IPv4，网页仍打不开 | 交叉核对网关、DNS、TCP、HTTPS、门户和 Windows 认证事件。单个探测目标失败会再复核。 |
| 当前校园网失效 | 默认连续两次异常后复查，等待指定网卡的 Windows 扫描完成，再尝试另一条。若未恢复，原网络可用时尝试切回并复验。 |
| 两条网都搜不到，或扫描失败 | 约 30 秒后重新扫描。超时和空结果分别记录，不用旧缓存判定不可见。 |
| 只有一条可见但没有公网 | 继续寻找另一条。单条网络连接失败达到短期次数上限后，进入冷却，仍会重扫。 |
| 两条都可见但都没有公网 | 按默认 10、20、40、80、120 秒的间隔轮流复验，此后上限为 120 秒。当前连接仍会采样，恢复后停止切换。 |
| Windows 自动连上其他无公网 Wi-Fi | 仅在同一接口的自动连接事件、系统连通性记录和连续失败相互印证时尝试切回。手动选网、网络可用或证据不足时保持原连接。 |
| 明确的凭据拒绝 | 暂停对被拒网络的重复认证并告警，检查 Windows 登录提示或联系学校网络服务。 |

默认每 10 秒采样，健康期间约每 30 秒复核一次公网 HTTPS。探测绑定接口和 IPv4 源地址，校验证书、主机名及响应内容。接口或关联在操作中发生变化时，放弃原判断。服务端故障、接入点不可见、退避及认证要求可能使恢复超过 60 秒。

### 两项独立的可选许可

- **直接重连和 DHCP 续约**需要本机对应网络、接口和故障类型的实网证据。用 `--enable-verified <证据目录> --enable-fault wifi_disconnected --enable-fault no_ip` 导入通过复核的项目。默认每次故障每类最多尝试 3 次。双网轮流复验独立计数。安装包不附带实网授权。
- **WHUT-WLAN 无感认证试验**需要先确认学校已绑定该设备、无线配置符合要求且未启用随机硬件地址。启用双网后可执行 `.\CampusNetGuard.exe --arm-native-portal-trial`，等待下一次符合条件的自然门户故障。通过本机重新关联及 HTTPS 验证后，才允许以后每次故障最多一次该操作。程序不会代填网页登录表单。自然过期后的恢复仍待实测。

## 状态、报告与隐私

| 命令 | 用途 |
|---|---|
| `.\CampusNetGuard.exe --status` | 最近采样、运行模式、许可、扫描结果、下次复验和待处理告警 |
| `.\CampusNetGuard.exe --diagnose --verify` | 对当前目标执行一次只读诊断与公网 HTTPS 验证 |
| `.\CampusNetGuard.exe --auth-report` | 查看筛选后的无线配置字段和 Windows 认证事件 |
| `.\CampusNetGuard.exe --report 24` | 汇总近 24 小时检测、故障、修复、扫描与复验，可替换为其他小时数 |
| `Get-ScheduledTask -TaskName CampusNetGuard,CampusNetGuardKeeper` | 查看登录任务及监督任务 |

配置、状态和证据默认保存在 `%ProgramData%\CampusNetGuard`。主日志每份默认 5 MiB，保留 5 个备份。认证事件、扫描及切换复验另按月归档，每次故障单独生成报告。连续采样达到 24 小时、72 小时、7 天、14 天、30 天后保存相应快照。运行数据保留在本机，长期使用请关注归档占用。

公网探测会向配置的 DNS、公共 HTTPS 服务和门户检测端点发送联网请求。程序不会将本机报告、账号或网卡清单上传至 GitHub。Windows 管理原生 802.1X 凭据，日常使用无需在程序中输入密码。**请勿将原始日志、故障报告、认证输出、网卡 GUID、MAC、IP、个人 SSID 或配置截图贴到 Issue。** 反馈问题时只需提供程序版本、故障类别、脱敏错误码和复现步骤。

## 升级与卸载

升级前在旧目录运行 `.\uninstall.ps1 -WhatIf` 预览，再执行 `.\uninstall.ps1`。默认保留配置、许可、凭据和本机证据。将新包完整解压后在新目录安装。源码与打包版共用任务名，请勿并排注册。如需回退，按相同步骤重新安装保留的旧版本。

[MIT 许可证](LICENSE) · [第三方组件](THIRD_PARTY_NOTICES.md) · [GitHub Releases](https://github.com/aerospaceboy/campusnet/releases)
