"""深大畅课（TronClass，lms.szu.edu.cn）登录与接口探测。

深大畅课和厦大 LNT 是同一套 TronClass：``/api/profile``、``/api/my-courses``、
``/api/course/{id}/student/{sid}/rollcalls``、``/api/rollcall/{id}/answer`` 这些
接口大概率同名同形，差别只在门户域名与登录入口。

深大的登录链路（2026-11 实测）::

    lms.szu.edu.cn/login
      -> identity.szu.edu.cn/auth/realms/szu/protocol/cas/login?service=...
      -> Keycloak 以 CAS client 身份跳 authserver.szu.edu.cn
      -> CAS 发 ST 票据回 Keycloak -> Keycloak 再发 CAS 票据给 lms
      -> lms 校验票据、建立自己的会话

所以不能手工拼 ``service=...`` 去请求 CAS（CAS 只认登记过的 service，会回
「应用未注册」）：必须从畅课登录页跟着跳转落到 CAS 登录页，再用该页自带的
``service`` / ``state`` 参数提交登录表单。CAS 的 302 会一路把票据换到畅课，
会话 cookie 落在同一个 ``requests.Session`` 上。
"""

from __future__ import annotations

from dataclasses import dataclass, field

import requests

from . import cas as cas_module
from .cas import DEFAULT_TIMEOUT, CasAuthError, LoginResult

LMS_BASE = "https://lms.szu.edu.cn"

# 桌面上会真正用到的接口（与厦大 desktop_qt/core.py 一致）
PROBE_ENDPOINTS: tuple[str, ...] = (
    "/api/profile",
    "/api/my-courses",
    "/api/radar/rollcalls",
    "/api/timetable_rollcalls",
    "/api/courses",
)


@dataclass
class LmsLogin:
    session: requests.Session
    profile: dict
    cas: LoginResult


@dataclass
class ProbeResult:
    path: str
    status: int
    ok: bool
    detail: str = ""
    payload_keys: list[str] = field(default_factory=list)


def login(username: str, password: str, base_url: str = LMS_BASE, *,
          login_url: str | None = None, session: requests.Session | None = None,
          timeout: float = DEFAULT_TIMEOUT) -> LmsLogin:
    """走统一认证登入畅课，返回已带畅课会话的 Session 与用户资料。

    畅课登录要经过 Keycloak 的 CAS broker，CAS 侧 service 是动态的
    （``.../broker/cas-client/endpoint?state=...``），不能自己拼
    ``service=https://lms.szu.edu.cn/login``——CAS 会回「应用未注册」。
    所以先请求畅课登录页，让它一路跳到 CAS 登录页，再用那一页 URL 上自带的
    query 参数（service/state）提交。``login_url`` 可覆盖畅课登录入口。
    """
    base = base_url.rstrip("/")
    start = login_url or f"{base}/login"
    s = session or requests.Session()
    s.headers.update(cas_module.DEFAULT_HEADERS)
    try:
        entry = s.get(start, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        raise CasAuthError(f"打不开畅课登录页：{exc}", kind="network") from exc
    if entry.status_code >= 400:
        raise CasAuthError(f"畅课登录页返回 HTTP {entry.status_code}", kind="network",
                           status=entry.status_code, page_text=entry.text[:2000])
    if not cas_module._is_cas_login(entry.url):
        raise CasAuthError(
            f"畅课没有跳到统一认证（停在 {entry.url}）；可用 --url 指定登录入口",
            kind="layout", status=entry.status_code, page_text=entry.text[:2000],
        )
    cas_result = cas_module.login_at(
        entry.url, username, password, session=s, timeout=timeout, page_response=entry,
    )
    s = cas_result.session
    try:
        resp = s.get(f"{base}/api/profile", timeout=timeout)
    except requests.RequestException as exc:
        raise CasAuthError(f"登录后访问畅课失败：{exc}", kind="network") from exc
    if resp.status_code != 200:
        raise CasAuthError(
            f"畅课会话未建立（/api/profile 返回 HTTP {resp.status_code}）",
            kind="layout", status=resp.status_code, page_text=resp.text[:2000],
        )
    try:
        profile = resp.json()
    except ValueError as exc:
        raise CasAuthError("畅课 /api/profile 返回的不是 JSON", kind="layout",
                           status=resp.status_code, page_text=resp.text[:2000]) from exc
    if not isinstance(profile, dict):
        raise CasAuthError("畅课 /api/profile 结构异常", kind="layout",
                           status=resp.status_code, page_text=resp.text[:2000])
    return LmsLogin(session=s, profile=profile, cas=cas_result)


def probe(session: requests.Session, base_url: str = LMS_BASE, *,
          timeout: float = DEFAULT_TIMEOUT) -> list[ProbeResult]:
    """逐个探测畅课接口，返回状态与响应形状，用于确认能否复用厦大数据层。"""
    base = base_url.rstrip("/")
    results: list[ProbeResult] = []
    for path in PROBE_ENDPOINTS:
        try:
            resp = session.get(f"{base}{path}", timeout=timeout)
        except requests.RequestException as exc:
            results.append(ProbeResult(path=path, status=0, ok=False, detail=str(exc)))
            continue
        detail = ""
        keys: list[str] = []
        try:
            payload = resp.json()
        except ValueError:
            payload = None
            detail = resp.text[:120].replace("\n", " ")
        if isinstance(payload, dict):
            keys = sorted(payload)[:8]
        elif isinstance(payload, list):
            keys = [f"list[{len(payload)}]"]
        results.append(ProbeResult(
            path=path, status=resp.status_code, ok=resp.status_code == 200,
            detail=detail, payload_keys=keys,
        ))
    return results


def format_probe(results: list[ProbeResult]) -> str:
    lines = []
    for item in results:
        mark = "OK " if item.ok else "FAIL"
        summary = ", ".join(item.payload_keys) or item.detail
        lines.append(f"{mark} {item.status:>3} {item.path}  {summary}")
    return "\n".join(lines)
