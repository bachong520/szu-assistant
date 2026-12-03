"""深圳大学统一身份认证（Apereo CAS）登录客户端。

深大与厦大跑的是同一套 Apereo CAS：登录页都是 ``/authserver/login``，
都从页面里取 ``pwdEncryptSalt`` 与 ``execution``，密码都用
「randomString(64) + password → AES-CBC/PKCS7 → base64」加密后提交。
因此本模块可以看作 xmulogin 的深大版：换入口域名与主题，并去掉厦大特有的
Keycloak OIDC → TronClass 链路（深大没有对应的 c-identity / c-mobile）。

只负责「拿到会话」，不猜测深大的业务接口。
"""

from __future__ import annotations

import base64
import re
import secrets
from dataclasses import dataclass
from urllib.parse import parse_qs, parse_qsl, urljoin, urlparse, urlsplit

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

SZU_CAS_BASE = "https://authserver.szu.edu.cn"
LOGIN_URL = f"{SZU_CAS_BASE}/authserver/login"

# 与页面 encrypt.js 的 $aes_chars 一致（少了 I/l/o/0/1 等易混淆字符）
AES_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"
DEFAULT_TIMEOUT = 20.0

DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9",
}

_FORM_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.S | re.I)
_SALT_RE = re.compile(r'id="pwdEncryptSalt"\s+value="([^"]+)"')
_EXEC_RE = re.compile(r'name="execution"\s+value="([^"]+)"')
_ACTION_RE = re.compile(r"<form\b[^>]*\baction=\"([^\"]*)\"", re.I)
_CAPTCHA_DIV_RE = re.compile(r"<div\b[^>]*id=\"captchaDiv\"[^>]*>", re.I)
_CLASS_RE = re.compile(r'class="([^"]*)"')
_ERROR_RE = re.compile(r'id="showErrorTip"[^>]*>(.*?)</span>', re.S)
_ERROR_FALLBACK_RE = re.compile(r'class="[^"]*form-error[^"]*"[^>]*>(.*?)</span>', re.S)
_TAG_RE = re.compile(r"<[^>]+>")


class CasAuthError(RuntimeError):
    """登录失败。``kind`` 取值：``captcha_required`` / ``rejected`` / ``layout`` / ``network``。"""

    def __init__(self, message: str, *, kind: str = "unknown", status: int | None = None,
                 page_text: str | None = None):
        super().__init__(message)
        self.kind = kind
        self.status = status
        self.page_text = page_text


@dataclass(frozen=True)
class LoginPage:
    """登录页上真正需要的东西。"""

    salt: str
    execution: str
    captcha_required: bool
    action_url: str


@dataclass(frozen=True)
class LoginResult:
    """一次成功登录的产物。"""

    session: requests.Session
    page: LoginPage
    tgt: str | None          # CASTGC cookie（CAS 的 TGT）
    ticket: str | None       # service 模式下的 ST-...
    final_url: str | None    # 跟随 302 后的落地地址

    @property
    def cookie_domains(self) -> list[str]:
        return sorted({c.domain for c in self.session.cookies if c.domain})


def _random_string(n: int) -> str:
    return "".join(secrets.choice(AES_CHARS) for _ in range(n))


def encrypt_password(password: str, salt: str) -> str:
    """按深大登录页 encrypt.js 的算法加密密码。

    明文 = randomString(64) + password；key = salt（16 字节，AES-128），
    iv = randomString(16)；CBC + PKCS7 后 base64。

    那 64 字节随机前缀不是花架子：iv 不随请求发送，服务端只能用固定 iv 解密，
    CBC 只会污染第一块（16 字节），前缀够长就能保证真正的密码从第 64 字节起完好。
    """
    if not salt:
        raise ValueError("salt 不能为空")
    key = salt.encode("utf-8")
    if len(key) not in (16, 24, 32):
        raise ValueError(f"salt 长度 {len(key)} 不是合法 AES key 长度")
    plaintext = (_random_string(64) + password).encode("utf-8")
    iv = _random_string(16).encode("utf-8")
    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(plaintext, AES.block_size))
    return base64.b64encode(encrypted).decode("ascii")


def parse_login_page(html: str, base_url: str = LOGIN_URL) -> LoginPage:
    """从登录页 HTML 里挑出「用户名密码」表单的 salt / execution。"""
    candidates: list[tuple[str, LoginPage]] = []
    for match in _FORM_RE.finditer(html):
        block = match.group(0)
        salt_match = _SALT_RE.search(block)
        if not salt_match:
            continue
        exec_match = _EXEC_RE.search(block)
        if not exec_match:
            continue
        action_match = _ACTION_RE.search(block)
        action = urljoin(base_url, action_match.group(1)) if action_match else base_url
        captcha_required = False
        captcha_div = _CAPTCHA_DIV_RE.search(block)
        if captcha_div:
            class_match = _CLASS_RE.search(captcha_div.group(0))
            classes = class_match.group(1).split() if class_match else []
            captcha_required = "hide" not in classes
        candidates.append((block, LoginPage(salt_match.group(1), exec_match.group(1),
                                             captcha_required, action)))
    if not candidates:
        raise CasAuthError("登录页里找不到 pwdEncryptSalt / execution，页面可能已改版",
                           kind="layout", page_text=html[:4000])
    for block, page in candidates:
        if "userNameLogin" in block:
            return page
    return candidates[0][1]


def _clean_error(html: str) -> str:
    for pattern in (_ERROR_RE, _ERROR_FALLBACK_RE):
        match = pattern.search(html)
        if match:
            text = _TAG_RE.sub("", match.group(1)).strip()
            if text:
                return text
    return ""


def login(username: str, password: str, service: str | None = None, *,
          login_url: str = LOGIN_URL, session: requests.Session | None = None,
          timeout: float = DEFAULT_TIMEOUT, ignore_captcha_hint: bool = False,
          follow: bool = True) -> LoginResult:
    """用学号/密码登录深大统一身份认证。

    Args:
        service: 目标系统地址（如 ehall、畅课）。给了就会把 CAS 票据换成该系统的
            会话；不给则只建立 CAS TGT（CASTGC）。
        ignore_captcha_hint: 页面提示需要验证码时仍然尝试提交（默认直接报错，
            避免空验证码白跑一次、把账号往风控上撞）。

    注意：CAS 只认登记过的 service。像畅课这种走 Keycloak broker 的站点，
    service 是动态的（``.../broker/cas-client/endpoint?state=...``），自己拼
    ``service=https://lms.szu.edu.cn/login`` 会被回「应用未注册」；这种情况用
    :func:`login_at` 从目标系统登录页跟着跳转进去。
    """
    s = session or requests.Session()
    s.headers.update(DEFAULT_HEADERS)
    params = {"service": service} if service else None

    try:
        page_resp = s.get(login_url, params=params, timeout=timeout, allow_redirects=True)
    except requests.RequestException as exc:
        raise CasAuthError(f"打不开统一认证登录页：{exc}", kind="network") from exc

    return _submit_login(
        s, page_resp, username, password,
        params=dict(parse_qsl(urlsplit(page_resp.url).query)),
        timeout=timeout, ignore_captcha_hint=ignore_captcha_hint, follow=follow,
    )


def login_at(start_url: str, username: str, password: str, *,
             session: requests.Session | None = None, timeout: float = DEFAULT_TIMEOUT,
             ignore_captcha_hint: bool = False, follow: bool = True,
             page_response: requests.Response | None = None) -> LoginResult:
    """从「上游系统跳出来的登录入口」开始登录。

    先请求 ``start_url`` 并跟随跳转，落到 CAS 登录页之后，用该页 URL 上自带的
    query 参数（``service`` / ``state`` 等）提交表单。适合 Keycloak CAS broker
    这类 service 无法手工拼出的链路。
    """
    s = session or requests.Session()
    s.headers.update(DEFAULT_HEADERS)

    if page_response is None:
        try:
            page_resp = s.get(start_url, timeout=timeout, allow_redirects=True)
        except requests.RequestException as exc:
            raise CasAuthError(f"打不开登录入口：{exc}", kind="network") from exc
    else:
        page_resp = page_response

    return _submit_login(
        s, page_resp, username, password,
        params=dict(parse_qsl(urlsplit(page_resp.url).query)),
        timeout=timeout, ignore_captcha_hint=ignore_captcha_hint, follow=follow,
    )


def _submit_login(s: requests.Session, page_resp: requests.Response,
                  username: str, password: str, *,
                  params: dict[str, str] | None, timeout: float,
                  ignore_captcha_hint: bool, follow: bool) -> LoginResult:
    if page_resp.status_code >= 400:
        raise CasAuthError(f"登录页返回 HTTP {page_resp.status_code}", kind="network",
                           status=page_resp.status_code, page_text=page_resp.text[:4000])

    page = parse_login_page(page_resp.text, page_resp.url)
    if page.captcha_required and not ignore_captcha_hint:
        raise CasAuthError("当前网络/账号触发了图形验证码，无法自动登录；请在浏览器完成一次登录后重试",
                           kind="captcha_required", page_text=page_resp.text[:4000])

    data = {
        "username": username,
        "password": encrypt_password(password, page.salt),
        "captcha": "",
        "_eventId": "submit",
        "cllt": "userNameLogin",
        "dllt": "generalLogin",
        "lt": "",
        "execution": page.execution,
    }
    post_headers = {"Referer": page_resp.url, "Origin": _origin(page_resp.url)}

    try:
        resp = s.post(page.action_url, params=params, data=data, headers=post_headers,
                      timeout=timeout, allow_redirects=False)
    except requests.RequestException as exc:
        raise CasAuthError(f"提交登录表单失败：{exc}", kind="network") from exc

    if not resp.is_redirect:
        error = _clean_error(resp.text)
        if error:
            raise CasAuthError(error, kind="rejected", status=resp.status_code,
                               page_text=resp.text[:4000])
        raise CasAuthError(f"登录未成功（HTTP {resp.status_code}，未返回跳转）",
                           kind="rejected", status=resp.status_code, page_text=resp.text[:4000])

    location = urljoin(resp.url, resp.headers.get("Location", ""))
    ticket = _ticket_of(location)
    tgt = s.cookies.get("CASTGC")

    final_url = location
    if follow:
        try:
            final_url = s.get(location, timeout=timeout, allow_redirects=True).url
        except requests.RequestException:
            final_url = location
        if final_url and _is_cas_login(final_url):
            raise CasAuthError("登录被弹回统一认证页，凭据可能被拒绝", kind="rejected",
                               page_text=None)

    return LoginResult(session=s, page=page, tgt=tgt, ticket=ticket, final_url=final_url)


def _origin(url: str) -> str:
    parts = urlparse(url)
    return f"{parts.scheme}://{parts.netloc}"


def _ticket_of(url: str) -> str | None:
    values = parse_qs(urlparse(url).query).get("ticket")
    return values[0] if values else None


def _is_cas_login(url: str) -> bool:
    return urlparse(url).path.rstrip("/").endswith("/authserver/login")
