"""强制门户（Captive Portal）适配器。

重要说明（基于本机真实侦察）：
  当前 WHUT-1X 使用 802.1X（PEAP/MSCHAPv2）认证，**不存在** Web 登录门户，
  因此本模块在默认配置下不会被触发，也不参与日常认证。
  它只在诊断明确检测到"流量被重定向到登录页"（PORTAL 状态）时才会启用，
  用于兼容 WHUT-WLAN 这类网页认证 SSID 或学校后续调整认证方式。

安全边界：
  - 只向门户自身域名提交表单，不跨域；
  - 只填用户名/密码字段，不触碰验证码、协议勾选以外的任何参数；
  - 默认关闭，需在配置中显式开启。
"""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from . import creds

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) CampusNetGuard/1.0"


class _FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self._current = {"action": a.get("action", ""), "method": a.get("method", "get").lower(), "inputs": []}
            self.forms.append(self._current)
        elif tag.lower() == "input" and self._current is not None:
            self._current["inputs"].append(
                {"name": a.get("name", ""), "type": a.get("type", "text").lower(), "value": a.get("value", "")}
            )

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "form":
            self._current = None


def _opener() -> urllib.request.OpenerDirector:
    # 显式禁用系统代理，避免代理软件把门户请求也接管
    return urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _fetch(url: str, timeout: float = 8.0) -> tuple[str, str]:
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    with _opener().open(req, timeout=timeout) as resp:
        raw = resp.read(65536)
        charset = resp.headers.get_content_charset() or "utf-8"
        return resp.geturl(), raw.decode(charset, errors="replace")


def _pick(fields: list[dict], kind: str) -> str:
    keys = {
        "user": ("username", "user", "account", "name", "userid", "login"),
        "pass": ("password", "passwd", "pwd", "pass"),
    }[kind]
    for f in fields:
        n = f["name"].lower()
        if any(k == n or k in n for k in keys):
            return f["name"]
    return ""


def try_login(portal_url: str, credential_target: str) -> tuple[bool, str]:
    """尝试在门户页面完成一次正常登录。返回 (是否提交成功, 说明)。"""
    if not portal_url:
        return False, "门户地址为空"
    stored = creds.read(credential_target)
    if not stored:
        return False, "凭据管理器中没有账号密码，跳过门户登录"
    username, password = stored

    try:
        final_url, html = _fetch(portal_url)
    except (urllib.error.URLError, OSError) as exc:
        return False, f"打开门户失败：{exc}"

    parser = _FormParser()
    parser.feed(html)
    form = next((f for f in parser.forms if _pick(f["inputs"], "pass")), None)
    if form is None:
        return False, "门户页面中未找到含密码字段的登录表单"

    action = urllib.parse.urljoin(final_url, form["action"] or final_url)
    if urllib.parse.urlsplit(action).netloc != urllib.parse.urlsplit(final_url).netloc:
        return False, "登录表单指向了其它域名，出于安全考虑放弃提交"

    data: dict[str, str] = {}
    for f in form["inputs"]:
        if f["type"] in ("submit", "button", "image", "reset"):
            continue
        if f["name"]:
            data[f["name"]] = f["value"]
    user_field = _pick(form["inputs"], "user")
    pass_field = _pick(form["inputs"], "pass")
    if not user_field or not pass_field:
        return False, "无法识别用户名/密码字段"
    data[user_field] = username
    data[pass_field] = password

    try:
        if form["method"] == "post":
            req = urllib.request.Request(
                action,
                data=urllib.parse.urlencode(data).encode(),
                headers={"User-Agent": _UA, "Content-Type": "application/x-www-form-urlencoded"},
            )
            with _opener().open(req, timeout=10) as resp:
                resp.read(65536)
        else:
            with _opener().open(action + "?" + urllib.parse.urlencode(data), timeout=10) as resp:
                resp.read(65536)
    except (urllib.error.URLError, OSError) as exc:
        return False, f"提交登录表单失败：{exc}"

    return True, "已提交门户登录表单"
