# CampusNetGuard v1.2.2

[下载 Windows x64 发行包](https://github.com/aerospaceboy/campusnet/releases/tag/v1.2.2) · [安装与双网配置](README.md) · [验收报告](ACCEPTANCE.md) · [与 v1.2.1 比较](https://github.com/aerospaceboy/campusnet/compare/v1.2.1...v1.2.2)

## 网关 Ping 诊断

v1.2.2 兼容 v1.2.1 的配置和已有日志。新安装仍采用观察模式，升级不会自动授予新的网络操作权限。自动恢复判定、重试次数和退避间隔保持不变。

- 单次探测增加本机实测耗时。成功回包同时显示 Windows RTT。回包异常时记录 IP_STATUS，未收到回包或句柄创建失败时读取 Windows 错误码。
- `--diagnose --verify` 显示本次探测明细。`--report 24` 中的 `gateway_ping` 汇总最近 24 小时的记录，各轮失败可与同轮 DNS、TCP 和 HTTPS 结果对照。报告最多列出最近 20 条失败，仍统计窗口内所有有效探测。
- 旧版样本只保留当时的成败结果，错误码和耗时不作推算。测试时间窗内没有发起的 HTTPS 检查也不记为失败。
- 保留原先的网卡绑定和 900 毫秒默认等待上限。新增诊断不会为一次检测额外发送 Ping，也不会因网关单次未应答而切换公网正常的连接。

## 延续的双网能力

- 在同一无线网卡上切换双网。切换前确认原连接仍有故障，切换后绑定目标接口复验公网 HTTPS。能上网的备用网络可以一直使用。
- 通过 Windows WLAN 通知确认扫描完成。区分未发现、不可连接、超时和系统错误。两个网络都不可见时持续重扫。
- 两条网络都可见但都无法上网时，采用有上限的指数退避持续轮流复验。保存下次检查时间，避免进程重启后密集尝试。直接重连、DHCP 续约和明确凭据拒绝仍有独立限制。
- 识别 Windows 自动接入无公网网络的特定情形。手动选网、其他网络可用或事件不足时保持原连接。
- 本地保存扫描与切换记录及故障报告。WHUT-WLAN 无感认证试验需要先在校方完成设备绑定并单独授权，再等待符合条件的自然事件。

## 安装和迁移

发行文件包括 [CampusNetGuard-1.2.2-windows-x64.zip](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.2/CampusNetGuard-1.2.2-windows-x64.zip) 和[对应的 SHA-256 校验文件](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.2/CampusNetGuard-1.2.2-windows-x64.sha256)。校验后完整解压，无需另装 Python。二进制未签名。

旧版升级时保留旧目录和本机数据备份。先在旧目录卸载任务，默认保留数据。在新目录运行 `.\install.ps1 -ValidateOnly` 预检，再以原用户安装。不要在守护程序运行时覆盖文件，也不要同时注册源码版和打包版。回滚时先卸载新目录的任务，再从原目录安装旧版。

默认安装采用观察模式。空的 `fallback_ssid` 表示单网。双网配置需指定两个不同的 SSID 和同一网卡的有效 GUID。原有直接修复许可只对原 SSID、网卡和故障类型有效。要启用双网切换，请按 [README](README.md) 单独授权并使用 `-EnableRecovery`。切回纯观察可运行 `.\CampusNetGuard.exe --observe-now`。

## 从源码构建

使用 Windows 和 CPython 3.12.10 x64。以下命令在源码根目录执行。构建环境与日常运行环境分离。

```powershell
py -3.12 -m venv .venv-build
$python = '.\.venv-build\Scripts\python.exe'
& $python -m pip install -r requirements-build.txt
& $python -m pip check
& $python -B -m unittest discover -s tests -v
& $python -B tools/build_windows.py
Get-FileHash -Algorithm SHA256 .\dist\CampusNetGuard-1.2.2-windows-x64.zip
```

打包脚本从上游下载第三方许可文本及 pystray 源码，在临时目录构建，检查版本、托盘模块和 ZIP 完整性，输出 ZIP 与校验文件。详见 [第三方组件说明](THIRD_PARTY_NOTICES.md)。不同构建的文件时间等元数据可能不同，校验文件对应同一次构建。

源码安装也可在准备好 Python 后运行 `.\install.ps1`，安装器会在项目目录创建运行环境。源码命令使用 `.\.venv\Scripts\python.exe -B main.py` 替换 `.\CampusNetGuard.exe`。

## 发布检查

1. 在独立目录从确认过的源码构建。检查 Git 暂存清单、提交署名和发布文档。配置、恢复许可、原始证据、运行日志与测试输出均留在本机。
2. 完整解压到含中文和空格的路径，核验 SHA-256、版本、托盘依赖、安装预检、只读诊断和实例互斥。使用临时的 `CAMPUSNET_TEST_DATA` 可以隔离观察进程的数据和互斥体。正式运行前移除该环境变量。
3. 确认 Windows CI 通过，发布 ZIP 和校验文件。公开下载后重新比对散列。GitHub 自动生成的源码压缩包与 Windows 可运行包用途不同。

普通回归测试不注入网络故障。`tools/live_acceptance.py` 是会中断连接的专项工具，仅在具备授权和安全断网窗口时使用。禁止将其输出提交到公开仓库。
