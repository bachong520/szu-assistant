"""发布前审查修复的回归测试（2026-08-20 审查轮新增）。

覆盖本轮修复：
1. verify.send_radar 网络层失败按 bool 契约返回 False 而不抛异常（契约对齐 send_code）；
2. secrets.unprotect 对「dpapi: 前缀 + 非合法 base64」回退明文，不误清凭据；
3. 主会话 cookiejar 跨线程读(clone)/写(merge) 由 SESSION_COOKIE_LOCK 串行，不再抛
   RuntimeError: dictionary changed size during iteration。
"""
from __future__ import annotations

import sys
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import requests  # noqa: E402

from szu_rollcall import secrets  # noqa: E402
from szu_rollcall.utils import (  # noqa: E402
    SESSION_COOKIE_LOCK,
    SessionExpiredError,
    clone_session,
    merge_cookies,
)
from szu_rollcall.verify import send_code, send_radar  # noqa: E402


class _FakePutSession:
    """最小 fake：headers 存在；put 按行为返回响应或抛网络异常。"""

    def __init__(self, behavior="ok", exc=None):
        self.headers = {}
        self.behavior = behavior
        self.exc = exc
        self.calls = 0

    def put(self, url, json=None, headers=None, timeout=None, allow_redirects=True):
        self.calls += 1
        if self.behavior == "network_error":
            raise self.exc

        if self.behavior == "html":
            class R:
                status_code = 500

                def json(self):
                    raise ValueError("not json")

            return R()

        class R:
            status_code = 200

            def json(self):
                return {}

        return R()


class SendRadarNetworkContractTests(unittest.TestCase):
    def test_network_error_returns_false_not_raise(self):
        # 审查 #2：send_radar 对网络层失败应返回 False（与 send_code 一致），不得向外抛
        sess = _FakePutSession(behavior="network_error", exc=requests.ConnectionError("boom"))
        try:
            result = send_radar(sess, "rc-1")
        finally:
            pass
        self.assertFalse(result)

    def test_non_json_response_returns_false(self):
        sess = _FakePutSession(behavior="html")
        self.assertFalse(send_radar(sess, "rc-2"))


class SecretsUnprotectGuardTests(unittest.TestCase):
    def test_dpapi_prefix_invalid_base64_treated_as_plaintext(self):
        # 审查 #4：真实密码恰以 "dpapi:" 开头且非合法 base64，不得被误判为密文清空
        stored = "dpapi:这是一个普通明文密码"
        self.assertEqual(secrets.unprotect(stored), stored)

    def test_plain_without_prefix_untouched(self):
        self.assertEqual(secrets.unprotect("普通密码"), "普通密码")


class CookieJarLockSmokeTests(unittest.TestCase):
    def test_concurrent_clone_and_merge_do_not_crash(self):
        # 审查 #7：锁定后 clone(读) 与 merge(写) 并发不再抛
        # RuntimeError: dictionary changed size during iteration
        main = requests.Session()
        for i in range(5):
            main.cookies.set(f"k{i}", f"v{i}")
        errors: list[BaseException] = []

        def cloner():
            for _ in range(40):
                try:
                    clone_session(main)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

        def merger():
            for i in range(40):
                worker = requests.Session()
                worker.cookies.set("extra", str(i))
                try:
                    merge_cookies(main, worker)
                except BaseException as exc:  # noqa: BLE001
                    errors.append(exc)

        threads = [
            threading.Thread(target=cloner),
            threading.Thread(target=merger),
            threading.Thread(target=cloner),
            threading.Thread(target=merger),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        for t in threads:
            self.assertFalse(t.is_alive(), "线程未在 10s 内退出")
        self.assertEqual(errors, [])


class _ExpiredLoginResponse:
    """会话过期假响应：PUT 被 302 重放降级 GET，最终落在身份域登录页（200 HTML）。

    仅凭 status_code==200 会被旧实现判为提交成功（假成功）；本组用例锁定
    send_* 必须经 response_session_expired 识别并抛 SessionExpiredError。
    """

    status_code = 200
    url = "https://authserver.szu.edu.cn/cas/login?service=lnt"
    history = ("redirected",)
    headers = {"Content-Type": "text/html; charset=utf-8"}
    text = "<html>请先登录</html>"

    def json(self):
        raise ValueError("not json")


class _OkJsonResponse:
    """正常 API JSON 响应（200，教务域，无跳转）。"""

    status_code = 200
    url = "https://lms.szu.edu.cn/api/rollcall/rc/student_rollcalls"
    history = ()
    headers = {"Content-Type": "application/json"}

    def __init__(self, payload):
        self._payload = payload
        self.text = "{}"

    def json(self):
        return self._payload


class _FakeSubmitSession:
    """headers + get/put 按预设返回响应（send_code 与 send_radar 复用）。"""

    def __init__(self, get_response=None, put_response=None):
        self.headers = {}
        self._get_response = get_response
        self._put_response = put_response

    def get(self, url, headers=None, timeout=None):
        return self._get_response

    def put(self, url, json=None, headers=None, timeout=None, allow_redirects=True):
        return self._put_response


class SendSubmitSessionExpiredTests(unittest.TestCase):
    """体检 P1：提交链路会话过期落 200 登录页必须上抛，不得假成功。"""

    def test_send_radar_expired_login_page_raises_not_true(self):
        # 首打点 PUT → 302 降级 GET → 200 登录页：旧实现 return True（假成功）
        sess = _FakeSubmitSession(put_response=_ExpiredLoginResponse())
        with self.assertRaises(SessionExpiredError):
            send_radar(sess, "rc-1")

    def test_send_code_expired_answer_put_raises_not_true(self):
        # 签到码 GET 正常、提交 PUT 过期：旧实现 return True（假成功）
        code_ok = _OkJsonResponse({"data": {"number_code": "1234"}})
        sess = _FakeSubmitSession(get_response=code_ok, put_response=_ExpiredLoginResponse())
        with self.assertRaises(SessionExpiredError):
            send_code(sess, "rc-2")

    def test_send_code_expired_code_get_raises_not_false(self):
        # 签到码 GET 即过期：旧实现吞成 return False（假失败），现按契约上抛
        sess = _FakeSubmitSession(get_response=_ExpiredLoginResponse())
        with self.assertRaises(SessionExpiredError):
            send_code(sess, "rc-3")


if __name__ == "__main__":
    unittest.main()
