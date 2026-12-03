"""探测工具：确认某个网址是不是由深大统一身份认证（CAS）保护的。

不做任何登录尝试，只跟随一次 302，看它是不是往 ``/authserver/login?service=...`` 跳。
用来摸清深大各系统（ehall、教务、教学平台……）的边界。
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from urllib.parse import parse_qs, urljoin, urlparse

import requests

from .cas import DEFAULT_HEADERS, DEFAULT_TIMEOUT, LOGIN_URL, parse_login_page


@dataclass(frozen=True)
class ServiceProbe:
    url: str
    status: int
    cas_protected: bool
    location: str | None
    service: str | None

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "status": self.status,
            "cas_protected": self.cas_protected,
            "location": self.location,
            "service": self.service,
        }


def _is_cas_login_url(url: str) -> bool:
    parts = urlparse(url)
    return parts.path.rstrip("/").endswith(("/authserver/login", "/cas/login"))


def probe_service(url: str, *, timeout: float = DEFAULT_TIMEOUT) -> ServiceProbe:
    """请求一个网址，判断它是否被 CAS 拦截。"""
    try:
        resp = requests.get(url, headers=DEFAULT_HEADERS, timeout=timeout,
                            allow_redirects=False)
    except requests.RequestException:
        return ServiceProbe(url=url, status=0, cas_protected=False, location=None, service=None)

    location = resp.headers.get("Location")
    service = None
    protected = False
    if location:
        location = urljoin(url, location)
        protected = _is_cas_login_url(location) and "service=" in location
        if protected:
            service = parse_qs(urlparse(location).query).get("service", [None])[0]
    return ServiceProbe(url=url, status=resp.status_code, cas_protected=protected,
                        location=location, service=service)


def check_cas(login_url: str = LOGIN_URL, *, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """拉一次登录页，确认页面结构还能被解析（不需要账号）。"""
    started = time.time()
    try:
        resp = requests.get(login_url, headers=DEFAULT_HEADERS, timeout=timeout)
    except requests.RequestException as exc:
        return {"ok": False, "url": login_url, "error": str(exc)}
    elapsed = round(time.time() - started, 3)
    try:
        page = parse_login_page(resp.text, resp.url)
    except Exception as exc:  # CasAuthError 或解析异常
        return {"ok": False, "url": login_url, "status": resp.status_code,
                "elapsed_s": elapsed, "error": str(exc)}
    return {
        "ok": True,
        "url": login_url,
        "status": resp.status_code,
        "final_url": resp.url,
        "elapsed_s": elapsed,
        "salt_length": len(page.salt),
        "execution": page.execution,
        "captcha_required": page.captcha_required,
        "action_url": page.action_url,
    }
