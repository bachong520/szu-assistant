"""szu_login —— 深圳大学统一身份认证（Apereo CAS）登录客户端。

用法::

    from szu_login import login

    result = login("2023123456", "密码", service="https://ehall.szu.edu.cn")
    result.session.get("https://ehall.szu.edu.cn/new/index.html")

命令行::

    python -m szu_login check
    python -m szu_login probe https://ehall.szu.edu.cn/
    python -m szu_login login --user 2023123456 --service https://ehall.szu.edu.cn
"""

from .cas import (
    CasAuthError,
    LoginPage,
    LoginResult,
    LOGIN_URL,
    SZU_CAS_BASE,
    encrypt_password,
    login,
    login_at,
    parse_login_page,
)
from .probe import ServiceProbe, check_cas, probe_service

__version__ = "0.1.0"

__all__ = [
    "CasAuthError",
    "LOGIN_URL",
    "LoginPage",
    "LoginResult",
    "SZU_CAS_BASE",
    "ServiceProbe",
    "check_cas",
    "encrypt_password",
    "login",
    "login_at",
    "parse_login_page",
    "probe_service",
]
