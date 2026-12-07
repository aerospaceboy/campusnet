"""系统托盘：状态展示 + 手动操作。"""

from __future__ import annotations

import logging
import os
import threading
import time

import pystray
from PIL import Image, ImageDraw

from . import paths, policy
from .guard import Guard

log = logging.getLogger("campusnet.tray")

_COLORS = {
    "ok": (46, 160, 67),        # 绿：正常
    "warn": (219, 154, 4),      # 黄：异常但未恢复中
    "bad": (203, 36, 49),       # 红：故障
    "idle": (128, 128, 128),    # 灰：暂停/未知
}


def _icon_image(color: tuple[int, int, int], ring: bool = False) -> Image.Image:
    """圆底 + 三格信号条。16px 下仍可辨识，且与常见圆形图标区分明显。"""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.ellipse((4, 4, size - 4, size - 4), fill=color)
    if ring:
        d.ellipse((4, 4, size - 4, size - 4), outline=(255, 255, 255), width=4)
    white = (255, 255, 255)
    # 三根高度递增的信号条
    d.rounded_rectangle((16, 34, 23, 48), radius=2, fill=white)
    d.rounded_rectangle((27, 26, 34, 48), radius=2, fill=white)
    d.rounded_rectangle((38, 16, 45, 48), radius=2, fill=white)
    return img


class TrayApp:
    def __init__(self, guard: Guard) -> None:
        self.guard = guard
        self.icon = pystray.Icon(
            "CampusNetGuard",
            _icon_image(_COLORS["idle"]),
            "校园网守护 · 启动中",
            menu=pystray.Menu(self._items),
        )
        self._stop = threading.Event()

    # ---------- 菜单 ----------

    def _items(self):
        snap = self.guard.snapshot()
        status_line = f"状态：{snap.status}" + ("（修复中）" if snap.recovering else "")
        return (
            pystray.MenuItem(status_line, None, enabled=False),
            pystray.MenuItem(f"当前 SSID：{snap.ssid or '未连接'}", None, enabled=False),
            pystray.MenuItem(f"累计掉线：{snap.drop_count} 次", None, enabled=False),
            pystray.MenuItem(f"最近认证：{snap.last_auth}", None, enabled=False),
            pystray.MenuItem(f"最近检测：{snap.last_check}", None, enabled=False),
            pystray.MenuItem(f"告警：{snap.attention}", None, enabled=False, visible=bool(snap.attention)),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("立即检查并尝试批准的恢复", self._on_reconnect, default=True),
            pystray.MenuItem("关闭自动修复，切换纯观察", self._on_observe),
            pystray.MenuItem("打开日志目录", self._on_open_logs),
            pystray.MenuItem(
                "暂停守护",
                self._on_toggle_pause,
                checked=lambda item: self.guard.paused,
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("退出", self._on_quit),
        )

    # ---------- 动作 ----------

    def _on_reconnect(self, icon=None, item=None) -> None:
        threading.Thread(target=self.guard.manual_reconnect, name="manual-reconnect", daemon=True).start()

    def _on_observe(self, icon=None, item=None) -> None:
        try:
            policy.observe()
        except OSError:
            log.exception("无法更新观察模式")

    def _on_open_logs(self, icon=None, item=None) -> None:
        try:
            os.startfile(paths.log_dir())  # noqa: S606
        except OSError:
            log.exception("打开日志目录失败")

    def _on_toggle_pause(self, icon=None, item=None) -> None:
        self.guard.set_paused(not self.guard.paused)

    def _on_quit(self, icon=None, item=None) -> None:
        log.info("用户从托盘退出")
        self._stop.set()
        self.guard.stop()
        self.icon.stop()

    # ---------- 刷新 ----------

    def _refresh_loop(self) -> None:
        last_key = ""
        last_alert = ""
        while not self._stop.is_set():
            try:
                snap = self.guard.snapshot()
                if snap.paused or snap.skipped:
                    key, color = "idle", _COLORS["idle"]
                elif snap.healthy:
                    key, color = "ok", _COLORS["ok"]
                elif snap.recovering:
                    key, color = "warn", _COLORS["warn"]
                else:
                    key, color = "bad", _COLORS["bad"]

                if key != last_key:
                    self.icon.icon = _icon_image(color, ring=(key == "warn"))
                    last_key = key

                title = f"校园网守护 · {snap.status}"
                if not snap.healthy and snap.fail_streak:
                    title += f"（连续 {snap.fail_streak} 次）"
                if snap.attention:
                    title = f"校园网告警 · {snap.attention}"
                    if snap.attention_key != last_alert and self.icon.visible and self.icon.HAS_NOTIFICATION:
                        self.icon.notify(snap.attention, "CampusNetGuard")
                        last_alert = snap.attention_key
                self.icon.title = title[:120]
            except Exception:
                log.exception("托盘刷新异常")
            self._stop.wait(2)

    def run(self) -> None:
        threading.Thread(target=self._refresh_loop, name="tray-refresh", daemon=True).start()
        self.icon.run()
