# CampusNetGuard 1.1.0

Windows x64 首个 MIT 发布版。Windows ZIP 包含程序、Python 运行时、安装及卸载脚本。正常安装启动观察模式。仅当本机实网证据通过复核且使用了 `-EnableRecovery`，才会执行获准的操作。

## 使用与验证

1. 完整解压 ZIP，把目录保留在用户可写的固定位置。文件夹结构是程序的一部分。
2. 运行 `CampusNetGuard.exe --version` 和 `CampusNetGuard.exe --diagnose --verify`。诊断通过 Windows 的当前已保存 WLAN 配置进行查询与探测。
3. 运行 `install.ps1 -ValidateOnly` 检查包。在同一 Windows 登录用户的管理员会话执行 `install.ps1` 注册登录自启。
4. 查看 `CampusNetGuard.exe --status`。切回纯观察使用托盘菜单或 `--observe-now`。卸载使用 `uninstall.ps1`，项目数据默认留在本机。

旧的源码安装与 Windows ZIP 共用任务名。迁移时先卸载旧目录的任务，并保留配置、恢复许可和日志，再从新目录安装。运行数据默认位于 `C:\ProgramData\CampusNetGuard`。

源码部署的已验证恢复场景及限制见 [验收记录](ACCEPTANCE.md)。Windows ZIP 的发布检查覆盖解包、版本、原生托盘组件、安装预检、只读 HTTPS 和隔离观察进程。Windows 10 x64 完成了本地验证。自然认证彻底失效仍待真实事件验证。二进制未做代码签名。

## 维护与构建

使用 CPython 3.12.10 x64，构建到独立环境。在源码根目录执行。

```powershell
py -3.12 -m venv .venv-build
.\.venv-build\Scripts\python.exe -m pip install -r requirements-build.txt
.\.venv-build\Scripts\python.exe -B -m unittest discover -s tests -v
.\.venv-build\Scripts\python.exe -B tools/build_windows.py
Get-FileHash -Algorithm SHA256 .\dist\CampusNetGuard-1.1.0-windows-x64.zip
```

构建时会验证程序版本和托盘依赖，并生成 ZIP 与对应的 SHA-256 文件。开发者可以设置仅当前进程有效的 `CAMPUSNET_TEST_DATA` 指向临时目录，启动独立的观察进程。打包过程需要从第三方上游取得发行许可文本及 pystray 源码。 [第三方组件说明](THIRD_PARTY_NOTICES.md)
