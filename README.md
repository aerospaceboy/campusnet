# CampusNetGuard

面向 Windows 的校园网守护工具，支持武汉理工大学 **WHUT-WLAN** 和 **WHUT-1X**。它通过指定无线网卡检查公网是否可用。启用双网切换后，当前网络失效时会尝试另一条。只有同一网卡通过公网 HTTPS 验证才确认恢复。备用网络可用时会继续使用，避免无故切回。

**[下载 v1.2.4 · Windows x64](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.4/CampusNetGuard-1.2.4-windows-x64.zip)** · [SHA-256 校验文件](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.4/CampusNetGuard-1.2.4-windows-x64.sha256) · [升级与构建](RELEASE.md) · [验收报告](ACCEPTANCE.md)

本项目由社区维护，与学校无隶属关系。需具备合法校园网使用权限，并在 Windows 中保存目标网络配置。程序沿用 Windows 认证和证书验证。校方要求重新输入凭据或处理账号状态时，可能仍需人工操作。

## v1.2.4 更新

**WHUT-1X 重认证后失去 IPv4 时，守护可以在 5 秒后加查一次。** 正常联网仍按默认 10 秒采样。5 秒是下一次检查的间隔，完整恢复还需要扫描、接入、取得地址和公网验证。

- 仅在已授权的双网自动模式下生效。守护会核对同一连接的重认证、DHCP 续约超时和 Windows 无地址事件，并确认原网确实没有可用的 IPv4。
- 保留两次有效故障确认。切换前再次核对原网和操作权限。若原网已自行取得地址，取消这次提前切换。
- 用 `--report 24` 的 `fast_rechecks` 查看复查记录。失联重扫、双网退避、单网冷却和直接修复上限沿用原规则。

**首次安装默认为观察模式。** 自动切换、直接修复和无感认证试验分别授权。自然认证过期后的无人值守恢复仍待真实事件验证。

## 安装与首次检查

需要 Windows x64、Windows PowerShell 5.1 和可用的无线网卡。推荐下载上方 Windows 包，内含 Python 运行时。GitHub 自动提供的 Source code 压缩包适合开发者。

1. 将 ZIP 和校验文件放在同一文件夹。在该文件夹打开 PowerShell，核对文件完整性。发行文件未做代码签名。

```powershell
$ErrorActionPreference = 'Stop'
Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1') -Force
$file = 'CampusNetGuard-1.2.4-windows-x64'
$expected = ((Get-Content -LiteralPath ".\$file.sha256" -Raw) -split '\s+')[0]
if ((Get-FileHash -LiteralPath ".\$file.zip" -Algorithm SHA256).Hash -ne $expected) {
    throw 'SHA-256 mismatch'
}
Write-Output 'SHA-256 OK'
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
| WHUT-1X 重认证成功后无可用 IPv4 | 满足下方全部条件时，将本次故障的下一次检查提前到 5 秒后。证据不足时按常规间隔复查。 |
| 当前校园网失效 | 默认连续两次异常后复查，等待指定网卡的 Windows 扫描完成，再尝试另一条。若未恢复，原网络可用时尝试切回并复验。 |
| 两条网都搜不到，或扫描失败 | 约 30 秒后重新扫描。超时和空结果分别记录，不用旧缓存判定不可见。 |
| 只有一条可见但没有公网 | 继续寻找另一条。单条网络连接失败达到短期次数上限后，进入冷却，仍会重扫。 |
| 两条都可见但都没有公网 | 按默认 10、20、40、80、120 秒退避轮流复验。120 秒是退避设置上限，实际间隔还包含采样和状态确认时间。当前连接恢复后停止切换。 |
| Windows 自动连上其他无公网 Wi-Fi | 仅在同一接口的自动连接事件、系统连通性记录和连续失败相互印证时尝试切回。手动选网、网络可用或证据不足时保持原连接。 |
| 明确的凭据拒绝 | 暂停对被拒网络的重复认证并告警，检查 Windows 登录提示或联系学校网络服务。 |

默认每 10 秒采样，健康期间约每 30 秒复核一次公网 HTTPS。探测绑定接口和 IPv4 源地址，校验证书、主机名及响应内容。接口或关联在操作中发生变化时，放弃原判断。服务端故障、接入点不可见、退避及认证要求可能使恢复超过 60 秒。

### WHUT-1X 的 5 秒复查

适用于 `WHUT-1X` 与 `WHUT-WLAN` 的双网自动切换，要求故障确认门槛为 2，常规间隔大于 5 秒。首选和备用的顺序可以互换。只有当前连接为 `WHUT-1X`，且以下证据同时成立时，才会安排一次提前复查。

1. 当前 802.1X 连接出现 Windows 标记为“MSM 启动”的重认证，并收到认证成功事件 12012。
2. 同一无线网卡随后出现 DHCP 续约失败事件 1003，状态码为 121。
3. Windows 网络连接状态指示器（NCSI）报告 IPv4 无地址，守护也确认该网卡启用了 DHCP 且没有可用 IPv4。

重认证成功、单次 Ping 超时、单个 DHCP 错误或经过固定时长都不会单独触发提前切换。日志不可读、事件过期或缺少匹配关系时，守护继续使用常规检测流程。

提前复查仍须确认原网故障并等待 Windows 完成扫描。复查时恢复、连接改变或许可撤销都会阻止提前切换。备用网未确认可用时，不会因此提前续约 DHCP。启动切换命令前，守护还会核对接口、DHCP 和当前地址。原网若在命令发出之后才恢复，仍可能发生一次切换。

### 双网退避期间失去关联

双网轮换期间，默认连续两次确认原无线关联已丢失后，守护会提前重扫一次。即使是轮换尝试失败导致原关联丢失，也按同一规则处理。关联未变时，继续遵守原退避时间。每次扫描都等待 Windows 确认，检查网卡、连接和操作许可后才执行切换。

- 两条校园网都可连接时，这次重扫可以先后验证两个符合条件的目标。任一目标通过同接口 HTTPS 就停止。两条仍失败时保留双网退避轮次。
- 仅一条可连接时，按单网规则持续扫描。连续 3 次未能连接并获得地址后，默认等待 900 秒再次尝试该网络。另一条网络恢复后仍可接入。已经关联并获得地址的网络即便暂时没有公网，也不会因此消耗连接失败次数。
- 冷却期间可以查看 `--status`。报告中的 `link_loss_searches` 记录触发原因、原退避剩余秒数 `previous_wait_s`、扫描编号和扫描状态。该数值表示确认失联时还要等多久，不能直接当作恢复耗时。单次故障文件保留重扫总次数和最近一次记录。

### 两项独立的可选许可

- **直接重连和 DHCP 续约**需要本机对应网络、接口和故障类型的实网证据。用 `--enable-verified <证据目录> --enable-fault wifi_disconnected --enable-fault no_ip` 导入通过复核的项目。默认每次故障每类最多尝试 3 次。双网轮流复验独立计数。安装包不附带实网授权。
- **WHUT-WLAN 无感认证试验**需要先确认学校已绑定该设备、无线配置符合要求且未启用随机硬件地址。启用双网后可执行 `.\CampusNetGuard.exe --arm-native-portal-trial`，等待下一次符合条件的自然门户故障。通过本机重新关联及 HTTPS 验证后，才允许以后每次故障最多一次该操作。程序不会代填网页登录表单。自然过期后的恢复仍待实测。

## 状态、报告与隐私

`--status` 同时显示程序版本和最近采样进程的版本。`--report 24` 的 `fast_rechecks` 可按 `incident` 关联同一次故障。`scheduled` 表示已安排复查，`confirmed` 表示复查时仍无地址，`healthy` 表示原网已恢复，`deferred` 表示回到常规流程，`backup_unconfirmed` 表示未确认备用网可连接。一次故障可能包含多条记录。判断是否切换及恢复，请继续核对 `failover_prechecks`、`failover_checks` 和最终公网 HTTPS 结果。

核对报告时请区分三种计数。

- `automatic_attempts` 统计滚动日志中实际下发的直接修复尝试。被跳过的动作不计入。
- `failover_summary` 按单次连接命令统计成功率。`checks` 包含跳过的复验，`attempts` 仅含实际连接尝试。日志轮转后可从月度归档和故障文件补回记录，`restored_from_incidents` 给出从故障文件补回的条数。
- `outage_summary` 按故障开始时间选取记录。一次故障可能包含多条命令，只记一次最终结果。`automatic_verified` 要求自动动作和最终公网 HTTPS 均有证据，`automatic_within_60s` 使用完整故障耗时。`observed` 表示仅观察到恢复，`open` 表示缺少结束记录。旧文件未结案时请结合最近采样判断当前网络。采样覆盖范围以报告内首尾时间为准。

| 命令 | 用途 |
|---|---|
| `.\CampusNetGuard.exe --status` | 最近采样、运行模式、许可、下次扫描或轮换复验时间、单网冷却和告警 |
| `.\CampusNetGuard.exe --diagnose --verify` | 对当前目标执行一次只读诊断与公网 HTTPS 验证 |
| `.\CampusNetGuard.exe --auth-report` | 查看筛选后的无线配置字段和 Windows 认证事件 |
| `.\CampusNetGuard.exe --report 24` | 汇总近 24 小时检测、故障、修复、扫描与复验，可替换为其他小时数 |
| `Get-ScheduledTask -TaskName CampusNetGuard,CampusNetGuardKeeper` | 查看登录任务及监督任务 |

配置、状态和证据默认保存在 `%ProgramData%\CampusNetGuard`。主日志每份默认 5 MiB，保留 5 个备份。认证事件、扫描及切换复验另按月归档，每次故障单独生成报告。连续采样达到 24 小时、72 小时、7 天、14 天、30 天后保存相应快照。运行数据保留在本机，长期使用请关注归档占用。

公网探测会向配置的 DNS、公共 HTTPS 服务和门户检测端点发送联网请求。程序不会将本机报告、账号或网卡清单上传至 GitHub。Windows 管理原生 802.1X 凭据，日常使用无需在程序中输入密码。**请勿将原始日志、故障报告、认证输出、网卡 GUID、MAC、IP、个人 SSID 或配置截图贴到 Issue。** 反馈问题时只需提供程序版本、故障类别、脱敏错误码和复现步骤。

### 网关 Ping 明细

运行 `.\CampusNetGuard.exe --diagnose --verify` 可以查看一次新的探测。以下命令仅读取本机最近 24 小时的记录，不会发起网络请求。

```powershell
$report = & .\CampusNetGuard.exe --report 24 | Out-String | ConvertFrom-Json
$report.fast_rechecks | Select-Object -Last 5
$report.link_loss_searches | Select-Object -Last 5
$ping = $report.gateway_ping
$ping | Select-Object probes, measured, failed, unknown_timeout_probes
$ping.by_timeout_ms | ConvertTo-Json -Depth 4
$ping.latest | ConvertTo-Json -Depth 4
$ping.recent_failures | Select-Object -First 5 | ConvertTo-Json -Depth 4
```

`latest` 显示最近一次有明确结果的探测。`recent_failures` 按时间倒序最多保留 20 条失败明细，附带同轮 DNS、TCP 和 HTTPS 结果。`https` 为 `null` 时，该轮没有确认 HTTPS 结果。`time` 是采样记录时间，失败明细里的 `gateway_ping.started_ts` 是探测开始时间。

| 字段 | 含义 |
|---|---|
| `probes` / `measured` / `failed` | 有明确成败的探测次数、带计时的次数、失败次数。未探测或已作废的采样不计入。 |
| `elapsed_ms` | 本机以单调时钟测得的单次 Ping 耗时，单位为毫秒，不含排队或其他网络探测。 |
| `rtt_ms` | 成功回包的 Windows 往返时延。0 毫秒是有效读数。 |
| `status` / `win_error` | `gateway_ping.status` 是回包的 IP_STATUS。创建句柄失败或未收到回包时，`win_error` 保存 Windows 提供的错误码。外层 `status` 表示整轮网络诊断结果。 |
| `timeout_ms` | 传给 Windows 的等待上限。默认 1000 毫秒，有效探测无论成败都会记录。旧样本保留原值，缺失字段不回填。 |
| `reason` / `started_ts` | 失败原因和失败探测开始时的 Unix 时间。 |

失败原因包括 `timeout`（11010）、`reply_error`（回包状态异常）、`unexpected_reply`（回复地址不符）、`send_error`（调用返回错误）、`open_error`（句柄不可用）、`no_reply`（无回包且无错误码）和 `invalid_address`（地址无效）。旧版只记录成败的样本仍参与统计，缺失的明细显示为 `null`。新增的 Ping 字段不包含 IP 地址或设备标识。

例如，`reason` 为 `timeout` 且 `win_error` 为 `11010` 时，表示本次 Ping 超时。要判断是否真的掉线，还需结合本轮 DNS、TCP 和前后 HTTPS 结果。网关探测本身无法证明某个应用的会话一直在线。

报告会按实际记录的等待上限分组。`gateway_ping.by_timeout_ms` 中的 `reported_11010` 为超时码出现次数，`early_11010` 为其中实测耗时小于等待上限的次数。这只描述返回时机，无法据此判定是否丢包。旧版有些成功记录缺少等待上限，归入 `unknown_timeout_probes`，不强行推算或比较不同版本的失败率。

## 升级与卸载

升级前在旧目录运行 `.\uninstall.ps1 -WhatIf` 预览，再执行 `.\uninstall.ps1`。默认保留配置、许可、凭据和本机证据。将新包完整解压后在新目录安装。源码与打包版共用任务名，请勿并排注册。如需回退，按相同步骤重新安装保留的旧版本。

[MIT 许可证](LICENSE) · [第三方组件](THIRD_PARTY_NOTICES.md) · [GitHub Releases](https://github.com/aerospaceboy/campusnet/releases)
