"""深大统一认证（CAS）登录与畅课数据层会话。

桌面端只依赖本模块，不直接调用 ``szu_login``。登录走
``authserver.szu.edu.cn``；数据层是畅课 ``lms.szu.edu.cn``（TronClass），
接口路径与厦大 lnt 同形，所以课程/签到/课件逻辑可以直接复用。
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import requests

from . import utils

DATA_HOST = "https://lms.szu.edu.cn"

# CAS 的失败分类 → 面向用户的说明（CasAuthError.kind 对齐 szu_login）
_ERRORS = {
    "captcha_required": "深大统一认证要求图形验证码，请先在浏览器完成一次登录，或稍后重试。",
    "rejected": "登录失败，请检查学号或密码。",
    "layout": "深大统一认证登录页结构有变化，暂时无法自动登录。",
    "network": "无法连接深大统一认证服务，请检查网络后重试。",
}


class AuthError(RuntimeError):
    """认证失败；消息面向用户，可直接放进弹窗或日志。"""


def login(username: str, password: str) -> requests.Session:
    """登录统一认证并返回已带登录态的 Session；失败抛 AuthError。"""
    module = _import_szu_login()
    try:
        result = module.login(username, password)
    except Exception as exc:  # 网络/解析异常统一收敛成用户可读消息
        raise AuthError(_error_message(exc)) from exc
    session = result.session
    session.headers.update(utils.headers)
    session.headers.pop("Referer", None)
    return session


def profile_name(session, *, timeout: float | None = None) -> str | None:
    """取畅课显示名；失败返回 None，由调用方回退到学号。"""
    try:
        profile = session.get(
            f"{utils.base_url}/api/profile",
            headers=dict(utils.headers, Accept="application/json"),
            timeout=timeout or utils.API_TIMEOUT,
        ).json()
    except Exception:
        return None
    name = profile.get("name") if isinstance(profile, dict) else None
    return name or None


def verify_session(session) -> dict | None:
    """会话校验，返回约定与旧版一致（dict / {} / None）。

    深大侧没有公开的"这个 TGT 还有效吗"接口，只能退而检查 CAS 的
    ``CASTGC`` 是否还在 cookie jar 里：在就当有效（{} = 失效，None = 未知）。
    """
    try:
        tgt = session.cookies.get("CASTGC")
    except Exception:
        return {}
    if not tgt:
        return {}
    return {"name": "深圳大学"}


def warm_data_session(session, *, timeout: float = 20.0) -> bool:
    """深大畅课首次访问会 302 到统一认证做静默 SSO，只有浏览器式 Accept 才跟。

    冷启动（Cookie 缓存里只有 CAS 域）时，若直接以 ``Accept: application/json``
    请求 ``/api/*``，畅课不回跳登录页而是直接 401，课程/课件刷新就会误报
    「登录已过期」。先按浏览器方式走一次登录入口，把 lms.szu.edu.cn 的 session
    cookie 种进会话，后续 JSON 接口才稳定。失败不致命（可能是真过期），交给
    上层按原有逻辑处理。
    """
    try:
        session.get(
            f"{DATA_HOST}/login",
            headers=dict(utils.headers),
            timeout=timeout,
        )
        return True
    except Exception:
        return False


def _error_message(exc) -> str:
    kind = str(getattr(exc, "kind", "") or "")
    if kind in _ERRORS:
        return _ERRORS[kind]
    return str(exc).strip() or "深大统一认证登录失败。"


def _import_szu_login():
    """定位 szu_login 包：已安装 → 环境变量 → 源码布局 → 当前目录。"""
    try:
        import szu_login  # noqa: PLC0415 — 可选依赖，首次登录时才需要

        return szu_login
    except ImportError:
        pass
    for candidate in _szu_login_candidates():
        if (candidate / "szu_login" / "__init__.py").is_file():
            sys.path.insert(0, str(candidate))
            try:
                import szu_login  # noqa: PLC0415

                return szu_login
            except ImportError:
                sys.path.pop(0)
    raise AuthError(
        "未找到 szu_login 组件：请把 szu_login 目录放在程序根目录，"
        "或用环境变量 SZU_LOGIN_PATH 指定它的位置。"
    )


def _szu_login_candidates() -> tuple[Path, ...]:
    candidates: list[Path] = []
    if env_path := os.environ.get("SZU_LOGIN_PATH"):
        candidates.append(Path(env_path))
    # 源码布局：<repo>/szu_rollcall/auth.py
    try:
        candidates.append(Path(__file__).resolve().parents[1])
    except IndexError:  # 打包后 __file__ 层级可能不同
        pass
    candidates.append(Path.cwd())
    return tuple(candidates)
