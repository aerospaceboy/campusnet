# CampusNetGuard

在 Windows 上观察并恢复武汉理工大学 `WHUT-1X` 的 IPv4 连通性。当前机器使用用户级 WPA2-Enterprise，外层 PEAP，内层 MSCHAPv2。程序通过 Windows 已保存的无线配置发起正常认证，使用同一无线接口验证公网恢复。

## Windows x64 软件包

解压 Windows ZIP 到自己可写的固定目录，保持 `CampusNetGuard.exe` 与 `_internal` 同目录。软件包包含 Python 运行时和托盘依赖。需要 Windows x64、PowerShell 5.1 及以上，以及已经保存的目标 Wi-Fi 配置。默认目标为 `WHUT-1X`，其他 SSID 可通过 `config.json` 修改。

先在解压目录进行只读检查。

```powershell
.\CampusNetGuard.exe --version
.\CampusNetGuard.exe --diagnose --verify
.\install.ps1 -ValidateOnly
```

通过检查后，在管理员 PowerShell 中运行安装命令。安装默认启动观察模式。直接运行 `CampusNetGuard.exe --observe` 可在当前用户会话临时观察。

发布内容、迁移步骤和构建命令见 [1.1.0 发布说明](RELEASE.md)。源码按 [MIT](LICENSE) 授权。

## 从源码安装

源码运行需要 Python 3.9 或更高版本，使用项目内独立的 `.venv`。从源码或解压的软件目录运行以下安装命令。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1
```

默认注册观察模式。该模式采集无线状态、认证事件和公网探测。正式模式由 `install.ps1 -EnableRecovery` 启动，且只接受已通过实网复核的故障许可。任务在配置所属的 Windows 用户登录后等待 15 秒再启动。当前方案以已经登录的用户会话为前提。

任务计划程序运行 `CampusNetGuard` 和独立的 `CampusNetGuardKeeper`。两者相互复查，启动监督程序负责拉起工作进程。后台线程卡死或启动监督进程丢失时，工作进程结束，由监督任务重新接管。托盘正常退出创建停止标记，独立看守会尊重该标记。计划任务使用忽略并发实例策略，程序也用 Windows 命名互斥体保护同一用户会话。

## 常用命令

```powershell
$app = ".\CampusNetGuard.exe"
& $app --status
& $app --observe-now
& $app --diagnose --verify
& $app --auth-report
& $app --report 24
& $app --report 72
Get-ScheduledTask -TaskName CampusNetGuard -TaskPath '\'
```

源码运行时，将 `CampusNetGuard.exe` 替换为 `.venv\Scripts\python.exe -B main.py`。状态命令显示最近采样、PID、运行模式、停止原因和是否需要人工处理凭据。诊断命令只发送探测请求，`--verify` 追加 HTTPS 证书、主机名和响应校验。认证命令只导出白名单配置和 Windows 事件号、时间、错误码。运行报告按滚动日志汇总观察时长、采样间隔、故障、动作、用时和经过 HTTPS 验证的成功率。

配置、状态与日志位于 `C:\ProgramData\CampusNetGuard`。日志使用轮转文件 `logs\guard.log`，默认 5 MiB 每份，保留 5 个备份。认证账号、密码、事件中的身份字段和无线配置原始 XML 均无需由守护程序持有。Windows 自行管理原生 EAP 凭据。历史网页门户功能在守护流程中只报告状态，旧的 `--set-cred` 与 `--clear-cred` 针对历史网页门户凭据。

运行时每 30 分钟检查一次连续采样时长。达到 24、72、168、336 或 720 小时后，快照自动保存在数据目录的 `evidence\observation-<小时>h.json`。进程重启、休眠、暂停或长采样间隔会结束当前连续段。脱敏认证事件和资源计数按月归档，真实掉线的证据链写入 `evidence\incidents`。

使用托盘「关闭自动修复，切换纯观察」或 `--observe-now` 即时清空恢复许可。同一进程会继续采样。恢复正式运行时，用 `main.py --enable-verified <真实验收目录> --enable-fault no_ip --enable-fault wifi_disconnected` 导入对应的实网证据。

## 故障处理

| 判定 | 判断依据 | 自动模式动作 |
|---|---|---|
| `wifi_disconnected` / `wrong_ssid` | 目标 WLAN 未连接或连接其他网络，且目标 SSID 可见 | 通过指定网卡连接现有 WLAN 配置 |
| `auth_failed` | 同一 SSID 和 GUID 的近期事件 12013，且其后无认证成功记录 | 触发一次原生认证。明确的凭据错误在失败后进入待人工处理状态 |
| `no_ip` | 已关联目标 SSID，缺少可用 IPv4，或 DHCP 启用且公网失败并缺少默认路由 | 该接口直接续约，必要时重连后再续约 |
| `dns_fail` | 指定 WLAN 的 DNS 查询失败 | 尝试该接口 DHCP 续约 |
| `upstream_down` / `portal` | DNS 通过而公网 TCP 失败，或检测到门户 | 记录并继续观察 |
| `link_fail` | 网关、DNS 和公网 TCP 均未证实可达 | 在同一接口上逐步尝试重连和续约 |
| `off_target` / `unknown` | 缺少目标、状态或接口证据 | 保持现有连接 |

故障表的动作描述恢复逻辑。正式部署仅许可已验证的 `wifi_disconnected` 和缺少可用 IPv4 的 `no_ip`。其他状态继续观察，出口失败放缓探测。处理前复查，网卡已关联或已恢复 IPv4 时跳过相应动作。每次动作后重新确认原 GUID，并通过绑定 WLAN 的公网 HTTPS 复验才记录修复成功。

新配置的默认采样为 10 秒，连续 2 次异常后尝试处理。现有配置继续使用自身的采样间隔和阈值。重试状态跨进程保存，默认每轮最多 3 次，指数退避，达到上限后冷却 15 分钟。凭据错误在原生重试失败后进入人工处理状态，采样继续，恢复正常后自动清除。检测到系统从休眠恢复时立即执行诊断。多无线网卡无法唯一确定目标时，请用 `Get-NetAdapter | Format-Table Name,InterfaceGuid` 核实并设置 `interface_guid`。

## 卸载

```powershell
.\uninstall.ps1 -WhatIf
.\uninstall.ps1
```

默认仅停止并注销本项目的计划任务和匹配的进程。可用 `-PurgeData` 删除运行配置和证据，`-RemoveLegacyCredential` 删除历史网页凭据。Windows 的 WLAN 配置和 EAP 凭据由 Windows 管理。

本轮 Wi-Fi 断连、DHCP 租约丢失和原生认证的实际记录，见 [真实验收与运行记录](ACCEPTANCE.md)。

## 诊断与告警

WLAN 仍关联时，守护约每两分钟用实际 HTTPS 检查公网。HTTPS 失败会结合同一 SSID 和 GUID 的 Windows 认证事件判断原因。仅有 TCP 或 DNS 可达时，已有故障报告会继续保留直到 HTTPS 复验通过。凭据拒绝及持续未恢复等状态会显示在托盘和 `--status`，故障证据保存到本机。

