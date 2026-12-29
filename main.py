"""CampusNetGuard 入口。

用法：
  pythonw main.py                 后台静默运行（托盘）
  python  main.py --diagnose      打印一次诊断结果
  python  main.py --set-cred      把账号密码写入 Windows 凭据管理器
  python  main.py --clear-cred    删除凭据
  python  main.py --headless      无托盘运行（用于调试或服务化）
"""

from __future__ import annotations

import argparse
import ctypes
import getpass
import json
import logging
import os
import sys
import threading
import time
import uuid
from ctypes import wintypes
from dataclasses import asdict
from pathlib import Path

from campusnet import __version__
from campusnet import config as config_mod
from campusnet import creds, diagnose, events, journal, logsetup, paths, policy, state, wlan
from campusnet.guard import Guard

log = logging.getLogger("campusnet.main")

ERROR_ALREADY_EXISTS = 183
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
_kernel32.CloseHandle.restype = wintypes.BOOL
_kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
_kernel32.OpenProcess.restype = wintypes.HANDLE
_kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
_kernel32.WaitForSingleObject.restype = wintypes.DWORD


def _echo(msg: str) -> None:
    """pythonw 下 sys.stdout 为 None，直接 print 会抛异常。"""
    try:
        if sys.stdout is not None:
            print(msg)
        else:
            log.info(msg)
    except Exception:
        pass


def acquire_single_instance():
    """命名互斥体，防止重复启动导致多份守护互相打架。"""
    ctypes.set_last_error(0)
    handle = _kernel32.CreateMutexW(None, False, paths.lock_name())
    if not handle:
        raise ctypes.WinError(ctypes.get_last_error())
    if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
        _kernel32.CloseHandle(handle)
        return None
    return handle


def _supervisor(guard: Guard, stop_event: threading.Event, parent_pid: int | None) -> None:
    """Exit with failure so Task Scheduler can replace the entire process."""
    parent = _kernel32.OpenProcess(0x00100000, False, parent_pid) if parent_pid else None
    try:
        while not stop_event.wait(3):
            if parent_pid and (not parent or _kernel32.WaitForSingleObject(parent, 0) != 258):
                log.error("启动监督进程已退出，交由独立守护任务接管")
                logging.shutdown()
                os._exit(71)
            if not guard.alive or guard.heartbeat_age() > 180:
                log.error("守护线程退出或失去心跳，交由任务计划程序重启进程")
                logging.shutdown()
                os._exit(70)
    finally:
        if parent:
            _kernel32.CloseHandle(parent)


def cmd_set_cred(cfg: dict) -> int:
    target = cfg.get("credential_target", "CampusNetGuard/WHUT")
    print(f"将凭据保存到 Windows 凭据管理器：{target}")
    print("（密码输入时不回显，也不会写入任何配置文件或日志）")
    user = input("校园网账号（学号/工号）：").strip()
    if not user:
        print("账号为空，已取消")
        return 2
    pwd = getpass.getpass("校园网密码：")
    if not pwd:
        print("密码为空，已取消")
        return 2
    creds.write(target, user, pwd, comment="CampusNetGuard 校园网账号")
    print("已保存。可在「控制面板 → 凭据管理器 → Windows 凭据」中查看或删除。")
    return 0


def cmd_clear_cred(cfg: dict) -> int:
    target = cfg.get("credential_target", "CampusNetGuard/WHUT")
    print("已删除" if creds.delete(target) else "未找到该凭据")
    return 0


def _probe_text(value: bool | None, success: str, failure: str) -> str:
    if value is None:
        return "未探测"
    return success if value else failure


def cmd_diagnose(cfg: dict, verify: bool = False) -> int:
    if cfg.get("fallback_ssid") and cfg.get("interface_guid"):
        link = wlan.query(cfg["ssid"], cfg["interface_guid"])
        if link.connected and not link.error and link.ssid == cfg["fallback_ssid"]:
            cfg = {**cfg, "ssid": link.ssid}
    d = diagnose.diagnose(cfg)
    verified = None
    if verify:
        if d.healthy:
            verified = diagnose.diagnose_https(d, (cfg.get("ssid") or "").strip())
        else:
            diagnose.crosscheck_failure(d, cfg)
            verified = d.evidence.get("https_ok")
    print("=" * 56)
    print(f"状态      : {d.text} ({d.status.value})")
    print(f"说明      : {d.detail}")
    print(f"SSID      : {d.ssid or '-'}   信号: {d.signal}%")
    print(f"无线接口  : {d.interface_name or '-'}")
    print(f"IPv4      : {d.ipv4 or '-'}")
    ping = d.evidence.get("gateway_ping") or {}
    fields = [_probe_text(d.gateway_ok, "有应答", "未通过")]
    if "elapsed_ms" in ping:
        fields.append(f"耗时 {ping['elapsed_ms']:.3f} ms")
    if "timeout_ms" in ping:
        fields.append(f"等待上限 {ping['timeout_ms']} ms")
    if "rtt_ms" in ping:
        fields.append(f"RTT {ping['rtt_ms']} ms")
    if "status" in ping:
        fields.append(f"IP_STATUS={ping['status']}")
    if "win_error" in ping:
        fields.append(f"WinError={ping['win_error']}")
    if "reason" in ping:
        fields.append(ping["reason"])
    print(f"网关 ICMP : {d.gateway or '-'}  {'  '.join(fields)}")
    print(f"WLAN DNS  : {_probe_text(d.dns_ok, '正常', '解析失败')}")
    latency = f"  延迟: {d.latency_ms}ms" if d.latency_ms >= 0 else ""
    print(f"公网 TCP  : {_probe_text(d.internet_ok, '可达', '不可达')}{latency}")
    if verify:
        print(f"公网 HTTPS: {_probe_text(verified, '证书校验和响应验证通过', '未通过验证')}")
    if d.portal_url:
        print("门户      : 已检测到登录页面")
    print("=" * 56)
    return 0 if d.healthy and (not verify or verified) else 1


def cmd_status(cfg: dict) -> int:
    st = state.load()
    print(f"程序版本: {__version__}   最近采样进程版本: {st.get('worker_version') or '未记录'}")
    retry = st.get("retry", {})
    active = retry.get("ssid") or cfg.get("ssid")
    outside_target = st.get("last_status") in (diagnose.NetStatus.WRONG_SSID.value, diagnose.NetStatus.OFF_TARGET.value)
    if cfg.get("fallback_ssid"):
        print(f"当前监测: {active}   首选: {cfg.get('ssid')}   备用: {cfg['fallback_ssid']}")
        switching = policy.permits_failover(cfg.get("ssid", ""), cfg["fallback_ssid"], cfg.get("interface_guid", ""))
        print(f"故障切换许可: {'已启用' if switching else '已关闭'}")
        pending = retry.get("failover", {})
        show_schedule = (switching and st.get("mode") == "automatic"
                         and (not outside_target or st.get("offline_auto_join")))
        if show_schedule and pending.get("phase") == "recheck":
            due = events.utc_to_local_str(pending["next_check_ts"])
            print(f"双网轮流复验: 第 {pending['recheck_round']} 轮，退避 {pending['recheck_delay_s']} 秒，"
                  f"预计 {due} 检查 {pending['next_ssid']}")
        elif show_schedule and pending.get("phase") == "await_visibility" and pending.get("next_check_ts"):
            print(f"下次扫描预计时间 {events.utc_to_local_str(pending['next_check_ts'])}")
            for ssid in (cfg.get("ssid"), cfg["fallback_ssid"]):
                due = pending.get("join_after", {}).get(ssid, 0)
                if due > time.time() and ssid not in retry.get("rejected_ssids", []):
                    print(f"{ssid} 单网连接冷却至 {events.utc_to_local_str(due)}，期间继续扫描")
        if last_switch := st.get("last_verified_failover"):
            print(f"最近通过 HTTPS 复验的切换: {last_switch['ssid']}，{events.utc_to_local_str(last_switch['time'])}")
        if scan := st.get("last_scan"):
            print(f"最近守护扫描: {events.utc_to_local_str(scan['started_ts'])}  {scan['status']}  {scan['duration_s']:.3f} 秒")
            if scan.get("error_code") is not None:
                print(f"扫描错误码: {scan['error_code']}")
            for name, network in scan["networks"].items():
                if network is None:
                    summary = "未确认"
                elif not network["visible"]:
                    summary = "未发现"
                else:
                    available = "可连接" if network["connectable"] else "暂不可连接"
                    summary = f"{available}，信号 {network['signal']}%，接入点 {network['access_points']} 个"
                print(f"  {name}  {summary}")
        trial_id = policy.portal_trial_id(cfg.get("interface_guid", ""))
        trial = st.get("native_portal_trial", {})
        if trial_id and trial.get("id") != trial_id:
            print("WHUT-WLAN 无感认证实测: 等待一次自然故障")
        elif trial_id and trial.get("qualified"):
            print("WHUT-WLAN 无感认证: 实网验证通过，每次故障最多尝试一次")
        elif trial:
            trial_status = {"verified": "公网 HTTPS 通过", "failed": "未验证公网", "started": "已开始，结果待核查"}
            print(f"WHUT-WLAN 无感认证实测: {trial_status.get(trial.get('status'), '未知')}")
    print(f"上次模式: {st.get('mode', '未知')}   接口: {st.get('last_interface', '未知')}")
    print(f"上次状态: {st.get('last_status') or '未知'}   检查时间: {events.utc_to_local_str(st.get('last_sample_ts'))}")
    print(f"记录 PID: {st.get('pid') or '未知'}")
    print(f"累计掉线: {st.get('drop_count', 0)} 次")
    print(f"累计检测: {st.get('total_checks', 0)} 次")
    auth_ssid = st.get("last_auth_ssid", None if cfg.get("fallback_ssid") else active)
    auth_ts = st.get("last_auth_ts") if st.get("last_auth_guid") and auth_ssid == active else None
    print(f"最近认证: {events.utc_to_local_str(auth_ts)}")
    print(f"最近通过 HTTPS 复验的修复: {events.utc_to_local_str(st.get('last_verified_recovery_ts'))}")
    print(f"最近修复轮次: {retry.get('attempt', 0)}")
    if retry.get("fault_attempts"):
        print("本次故障期间各类型尝试次数: " + json.dumps(retry["fault_attempts"], ensure_ascii=False))
    if (retry.get("next_ts") or 0) > time.time():
        print(f"自动修复退避截止: {events.utc_to_local_str(retry['next_ts'])}")
    print(f"待人工处理凭据: {'是' if retry.get('operator_required') else '否'}")
    approved = policy.current()
    active_faults = approved["enabled_faults"] if approved.get("ssid") == active else []
    print("当前 SSID 获准修复的故障: " + (", ".join(active_faults) or "无"))
    attention = (st.get("open_incident") or {}).get("attention")
    if attention and (not outside_target or st.get("offline_auto_join") or attention.get("reason") == "credentials"):
        print(f"告警 {attention['message']}")
    stop_marker = Path(paths.data_dir(), "stopped.flag")
    if stop_marker.is_file():
        print("守护已停止 " + stop_marker.read_text(encoding="utf-8").strip())
    if st.get("resources"):
        print("进程资源采样 " + json.dumps(st["resources"], ensure_ascii=False))
    if st.get("continuous"):
        print("本次连续采样小时数 %.3f" % (st["continuous"]["longest_continuous_seconds"] / 3600))
    return 0


def cmd_auth_report(cfg: dict) -> int:
    target = cfg.get("ssid") or ""
    link = wlan.query(target, cfg.get("interface_guid") or "")
    if not link.interface_guid:
        print(json.dumps({"error": link.error or "无线接口无法确认"}, ensure_ascii=False))
        return 1
    profile = wlan.profile_audit(link.interface_guid, link.profile if link.ssid == target and link.profile else target)
    observed = events.query(target, link.interface_guid, events.AUDIT_EVENTS, limit=4000)
    print(json.dumps({
        "ssid": target, "onex_association": link.connected and link.ssid == target and link.onex_enabled,
        "profile": profile,
        "events_available": observed is not None,
        "events": [{"local_time": events.utc_to_local_str(item.timestamp), **asdict(item)} for item in (observed or [])],
    }, ensure_ascii=False, indent=2))
    return 0 if observed is not None and "error" not in profile else 1


def run_daemon(cfg: dict, headless: bool, supervisor_pid: int | None = None) -> int:
    handle = acquire_single_instance()
    if handle is None:
        _echo("已有 CampusNetGuard 实例在运行，本次退出。")
        return 3

    guard = Guard(cfg)
    guard.start()

    stop_event = threading.Event()
    threading.Thread(
        target=_supervisor, args=(guard, stop_event, supervisor_pid), name="watchdog", daemon=True,
    ).start()

    log.info("CampusNetGuard 启动，SSID=%s，间隔=%ss", cfg.get("ssid"), cfg.get("check_interval"))

    try:
        if headless or not cfg.get("tray", {}).get("enabled", True):
            while True:
                time.sleep(3600)
        else:
            from campusnet.tray import TrayApp

            TrayApp(guard).run()
    except KeyboardInterrupt:
        log.info("收到 Ctrl+C，准备退出")
    finally:
        stop_event.set()
        guard.stop()
        _kernel32.CloseHandle(handle)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="武汉理工大学校园网自动认证与断网恢复工具")
    parser.add_argument("--version", action="version", version=f"CampusNetGuard {__version__}")
    parser.add_argument("--package-check", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--diagnose", action="store_true", help="执行一次诊断并打印结果")
    parser.add_argument("--verify", action="store_true", help="诊断时额外验证绑定 WLAN 的公网 HTTPS")
    parser.add_argument("--auth-report", action="store_true", help="显示脱敏的 WLAN 配置与认证事件")
    parser.add_argument("--report", type=float, metavar="HOURS", help="读取指定小时数内的运行与恢复证据")
    parser.add_argument("--observe", action="store_true", help="持续观察，禁用所有守护和托盘修复动作")
    parser.add_argument("--launch-token", type=uuid.UUID, help=argparse.SUPPRESS)
    parser.add_argument("--supervisor-pid", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--observe-now", action="store_true", help="清空实际自动恢复许可")
    parser.add_argument("--enable-failover", action="store_true", help="允许配置中的两个 SSID 在指定 WLAN 网卡上故障切换")
    parser.add_argument("--arm-native-portal-trial", action="store_true", help="确认校方绑定后安排一次实测，通过后启用自动恢复")
    parser.add_argument("--enable-verified", type=Path, metavar="EVIDENCE", help="从真实验收目录启用指定故障")
    parser.add_argument("--enable-fault", action="append", default=[], choices=["wifi_disconnected", "no_ip"])
    parser.add_argument("--set-cred", action="store_true", help="保存账号密码到凭据管理器")
    parser.add_argument("--clear-cred", action="store_true", help="删除已保存的凭据")
    parser.add_argument("--status", action="store_true", help="查看统计信息")
    parser.add_argument("--headless", action="store_true", help="不显示托盘图标")
    parser.add_argument("--verbose", action="store_true", help="输出调试日志")
    args = parser.parse_args(argv)

    if args.package_check:
        from campusnet import tray
        if tray._icon_image((46, 160, 67)).size != (64, 64):
            raise RuntimeError("Invalid tray image")
        print(f"CampusNetGuard {__version__} package check OK")
        return 0
    if args.observe_now:
        policy.observe()
        print("已切换为纯观察")
        return 0
    if args.enable_failover:
        cfg = config_mod.load()
        try:
            policy.enable_failover(cfg.get("ssid", ""), cfg.get("fallback_ssid", ""), cfg.get("interface_guid", ""))
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        print("已启用双网故障切换")
        return 0
    if args.arm_native_portal_trial:
        cfg = config_mod.load()
        guid = cfg.get("interface_guid", "")
        try:
            if not guid:
                raise ValueError("无感认证实测需要指定 WLAN 接口 GUID")
            if not wlan.open_profile_with_stable_mac(guid, policy.PORTAL_SSID):
                raise ValueError("请确认 WHUT-WLAN 的 Windows 配置存在，且关闭随机硬件地址")
            policy.arm_portal_trial(cfg.get("ssid", ""), cfg.get("fallback_ssid", ""), guid)
        except (OSError, ValueError) as exc:
            parser.error(str(exc))
        print("已安排一次 WHUT-WLAN 无感认证自然故障实测")
        return 0
    if args.enable_verified:
        try:
            print(json.dumps(policy.enable(args.enable_verified, args.enable_fault), ensure_ascii=False, indent=2))
        except (OSError, ValueError, KeyError) as exc:
            parser.error(str(exc))
        return 0
    if args.diagnose and not (args.set_cred or args.clear_cred):
        return cmd_diagnose(config_mod.load(), args.verify)
    if args.auth_report:
        return cmd_auth_report(config_mod.load())
    if args.report is not None:
        if not 0 < args.report <= 24 * 90:
            parser.error("--report HOURS must be greater than 0 and at most 2160")
        print(json.dumps(journal.report(args.report), ensure_ascii=False, indent=2))
        return 0
    if args.status:
        return cmd_status(config_mod.load())

    cfg = config_mod.ensure()
    cfg["_enforce_live_policy"] = True
    if args.observe or os.environ.get("CAMPUSNET_TEST_DATA"):
        cfg["automatic_recovery"] = False
    logcfg = cfg.get("log", {})
    logsetup.setup(
        level=logging.DEBUG if args.verbose else logging.INFO,
        max_bytes=int(logcfg.get("max_bytes", 5 * 1024 * 1024)),
        backup_count=int(logcfg.get("backup_count", 5)),
    )

    if args.set_cred:
        return cmd_set_cred(cfg)
    if args.clear_cred:
        return cmd_clear_cred(cfg)
    result = run_daemon(cfg, args.headless, args.supervisor_pid)
    if result == 0 and args.launch_token is not None:
        Path(paths.data_dir(), f"exit-{args.launch_token.hex}.marker").touch(exist_ok=False)
    return result


if __name__ == "__main__":
    try:
        sys.exit(main())
    except config_mod.ConfigurationError as exc:
        if sys.stderr is not None:
            print(f"CampusNetGuard: {exc}", file=sys.stderr)
        sys.exit(78)
