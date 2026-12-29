# CampusNetGuard v1.2.3

[下载 Windows x64 发行包](https://github.com/aerospaceboy/campusnet/releases/tag/v1.2.3) · [安装与双网配置](README.md) · [验收报告](ACCEPTANCE.md) · [与 v1.2.2 比较](https://github.com/aerospaceboy/campusnet/compare/v1.2.2...v1.2.3)

## 失联后提前重扫

v1.2.3 兼容 v1.2.2 的配置和已有日志。新安装默认观察，升级不自动授予新的网络操作权限。

- 两条校园网都无公网、正在等待下一轮复验时，如果确认原无线关联已经丢失，守护会提前重新搜网。这也覆盖轮换连接失败后丢失原网络的情况。
- Windows 自动接入无公网网络时，仍需同一网卡的事件与持续离线证据。用户手动选网、网络已恢复或证据不足时保留当前连接。
- 只剩一条网络可连接时，持续扫描与单网连接冷却分别计时。已经关联并获得 IPv4 的操作不会因为公网复验失败而扣减单网连接失败次数。
- 暂停后恢复、休眠唤醒和系统时钟回拨后，重新收集连续故障证据。唤醒后立即复查公网 HTTPS。已有修复次数和凭据拒绝保护继续有效。
- `--status` 增加预计下次扫描时间与单网冷却截止时间。`--report 24` 中的 `link_loss_searches` 可核对失联原因、原定等待时间和实际扫描结果。

## 网关 ICMP 诊断

默认 Ping 等待上限由 900 毫秒调整为 1000 毫秒，每轮只发送一次。成功和失败均记录等待参数。`gateway_ping.by_timeout_ms` 按已有参数分组统计 11010 错误和提前返回次数，旧样本缺少的参数单列。这个设置与单网连接失败后默认 900 **秒**的冷却时间相互独立。

## 延续的双网能力

- 在同一无线网卡上切换双网。切换前确认原连接仍有故障，切换后绑定目标接口复验公网 HTTPS。能上网的备用网络可以一直使用。
- 通过 Windows WLAN 通知确认扫描完成。区分未发现、不可连接、超时和系统错误。两个网络都不可见时持续重扫。
- 两条网络都可见但都无法上网时，采用有上限的指数退避持续轮流复验。保存下次检查时间，避免进程重启后密集尝试。直接重连、DHCP 续约和明确凭据拒绝仍有独立限制。
- 识别 Windows 自动接入无公网网络的特定情形。手动选网、其他网络可用或事件不足时保持原连接。
- 本地保存扫描与切换记录及故障报告。WHUT-WLAN 无感认证试验需要先在校方完成设备绑定并单独授权，再等待符合条件的自然事件。

## 安装和迁移

发行文件包括 [CampusNetGuard-1.2.3-windows-x64.zip](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.3/CampusNetGuard-1.2.3-windows-x64.zip) 和[对应的 SHA-256 校验文件](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.3/CampusNetGuard-1.2.3-windows-x64.sha256)。校验后完整解压，无需另装 Python。二进制未签名。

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
Get-FileHash -Algorithm SHA256 .\dist\CampusNetGuard-1.2.3-windows-x64.zip
```

打包脚本从上游下载第三方许可文本及 pystray 源码，在临时目录构建，检查版本、托盘模块和 ZIP 完整性，输出 ZIP 与校验文件。详见 [第三方组件说明](THIRD_PARTY_NOTICES.md)。不同构建的文件时间等元数据可能不同，校验文件对应同一次构建。

源码安装也可在准备好 Python 后运行 `.\install.ps1`，安装器会在项目目录创建运行环境。源码命令使用 `.\.venv\Scripts\python.exe -B main.py` 替换 `.\CampusNetGuard.exe`。

## 发布检查

1. 在独立目录从确认过的源码构建。检查 Git 暂存清单、提交署名和发布文档。配置、恢复许可、原始证据、运行日志与测试输出均留在本机。
2. 完整解压到含中文和空格的路径，核验 SHA-256、版本、托盘依赖、安装预检、只读诊断和实例互斥。使用临时的 `CAMPUSNET_TEST_DATA` 可以隔离观察进程的数据和互斥体。正式运行前移除该环境变量。
3. 确认 Windows CI 通过，发布 ZIP 和校验文件。公开下载后重新比对散列。GitHub 自动生成的源码压缩包与 Windows 可运行包用途不同。

普通回归测试不注入网络故障。`tools/live_acceptance.py` 是会中断连接的专项工具，仅在具备授权和安全断网窗口时使用。禁止将其输出提交到公开仓库。
