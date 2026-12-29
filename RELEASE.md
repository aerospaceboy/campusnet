# CampusNetGuard v1.2.4

[下载 Windows x64 发行包](https://github.com/aerospaceboy/campusnet/releases/tag/v1.2.4) · [安装与双网配置](README.md) · [验收报告](ACCEPTANCE.md) · [与 v1.2.3 比较](https://github.com/aerospaceboy/campusnet/compare/v1.2.3...v1.2.4)

## 有条件的 5 秒复查

WHUT-1X 可能在 802.1X 重认证成功后仍无法续约地址。v1.2.4 只在同一连接的 Windows 认证事件、DHCP 超时、系统 IPv4 无地址事件与本机诊断一致时，将第二次检查提前至 5 秒后。正常采样默认每 10 秒一次。无需新权限，兼容 v1.2.3 的配置和已有日志。

- 当前必须使用 WHUT-1X，已授权与 WHUT-WLAN 双网切换，且故障门槛为 2、正常间隔大于 5 秒。观察模式、凭据拒绝、冷却或证据不足时不加速。
- 保留两次有效确认、Windows 扫描完成通知及切换前复核。发出切网命令前检查原网是否已取得地址。授权撤销、网络改变或未确认备用网可用时，取消提前切换。
- 同一故障最多安排一次快速复查。不会因复查而增加重试额度或提前续约。双网均无公网时继续退避轮换，切换后须在同一无线网卡通过公网 HTTPS 复验。
- 新增 `--report 24` 的 `fast_rechecks`。它记录复查过程。判断是否真的恢复，请查看 `failover_checks` 和 `outage_summary`。匹配事件只在本地进行，快速复查记录不包含账号和硬件地址。

## 升级前须知

默认参数下可减少约 5 秒的等待。原网若在提前切换命令发出后才恢复，仍可能发生切换。复查时间不代表完整恢复耗时，实际效果与认证自然过期后的恢复尚待真实事件验证。切换 Wi-Fi 时，已有的远程连接可能中断。

## 安装和迁移

发行文件包括 [CampusNetGuard-1.2.4-windows-x64.zip](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.4/CampusNetGuard-1.2.4-windows-x64.zip) 和[对应的 SHA-256 校验文件](https://github.com/aerospaceboy/campusnet/releases/download/v1.2.4/CampusNetGuard-1.2.4-windows-x64.sha256)。校验后完整解压，无需另装 Python。二进制未签名。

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
Get-FileHash -Algorithm SHA256 .\dist\CampusNetGuard-1.2.4-windows-x64.zip
```

打包脚本从上游下载第三方许可文本及 pystray 源码，在临时目录构建，检查版本、托盘模块和 ZIP 完整性，输出 ZIP 与校验文件。详见 [第三方组件说明](THIRD_PARTY_NOTICES.md)。不同构建的文件时间等元数据可能不同，校验文件对应同一次构建。

源码安装也可在准备好 Python 后运行 `.\install.ps1`，安装器会在项目目录创建运行环境。源码命令使用 `.\.venv\Scripts\python.exe -B main.py` 替换 `.\CampusNetGuard.exe`。

## 发布检查

1. 在独立目录从确认过的源码构建。检查 Git 暂存清单、提交署名和发布文档。配置、恢复许可、原始证据、运行日志与测试输出均留在本机。
2. 完整解压到含中文和空格的路径，核验 SHA-256、版本、托盘依赖、安装预检、只读诊断和实例互斥。使用临时的 `CAMPUSNET_TEST_DATA` 可以隔离观察进程的数据和互斥体。正式运行前移除该环境变量。
3. 确认 Windows CI 通过，发布 ZIP 和校验文件。公开下载后重新比对散列。GitHub 自动生成的源码压缩包与 Windows 可运行包用途不同。

普通回归测试不注入网络故障。`tools/live_acceptance.py` 是会中断连接的专项工具，仅在具备授权和安全断网窗口时使用。禁止将其输出提交到公开仓库。
