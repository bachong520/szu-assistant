"""命令行入口：check / probe / login / lms。

    python -m szu_login check
    python -m szu_login probe https://ehall.szu.edu.cn/ https://www1.szu.edu.cn/
    python -m szu_login login --user 2023123456 --service https://ehall.szu.edu.cn
    python -m szu_login lms --user 2023123456

密码不走命令行参数（会留在 shell 历史和进程列表里）：默认交互式 getpass，
自动化的场合用 ``--password-stdin`` 从标准输入读。
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

from . import lms as lms_module
from .cas import LOGIN_URL, CasAuthError, login
from .probe import check_cas, probe_service


def _print(payload: object) -> None:
    print(json.dumps(payload, ensure_ascii=False, indent=2))


def _cmd_check(args: argparse.Namespace) -> int:
    result = check_cas(args.url)
    _print(result)
    return 0 if result.get("ok") else 1


def _cmd_probe(args: argparse.Namespace) -> int:
    _print([probe_service(url).to_dict() for url in args.urls])
    return 0


def _cmd_login(args: argparse.Namespace) -> int:
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass.getpass("深大密码: ")
    if not password:
        print("未输入密码", file=sys.stderr)
        return 2
    try:
        result = login(args.user, password, service=args.service, login_url=args.url)
    except CasAuthError as exc:
        _print({"ok": False, "kind": exc.kind, "error": str(exc),
                "status": exc.status})
        return 1

    payload = {
        "ok": True,
        "user": args.user,
        "tgt": bool(result.tgt),
        "ticket": result.ticket,
        "final_url": result.final_url,
        "cookie_domains": result.cookie_domains,
    }
    if args.cookies_out:
        try:
            result.session.cookies.save(args.cookies_out)
            payload["cookies_out"] = str(Path(args.cookies_out).resolve())
        except Exception as exc:  # 保存失败不应该吞掉登录成功的结论
            payload["cookies_out_error"] = str(exc)
    _print(payload)
    return 0


def _cmd_lms(args: argparse.Namespace) -> int:
    password = sys.stdin.readline().rstrip("\r\n") if args.password_stdin else getpass.getpass("深大密码: ")
    if not password:
        print("未输入密码", file=sys.stderr)
        return 2
    try:
        result = lms_module.login(
            args.user, password, base_url=args.base_url, login_url=args.url,
        )
    except CasAuthError as exc:
        _print({"ok": False, "kind": exc.kind, "error": str(exc), "status": exc.status})
        return 1

    payload = {
        "ok": True,
        "user": args.user,
        "base_url": args.base_url,
        "profile_keys": sorted(result.profile)[:12],
        "profile_name": result.profile.get("name") or result.profile.get("username"),
        "cookie_domains": result.cas.cookie_domains,
    }
    if args.cookies_out:
        try:
            result.session.cookies.save(args.cookies_out)
            payload["cookies_out"] = str(Path(args.cookies_out).resolve())
        except Exception as exc:
            payload["cookies_out_error"] = str(exc)
    _print(payload)
    print()
    print("接口探测：")
    print(lms_module.format_probe(lms_module.probe(result.session, args.base_url)))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="szu-login", description="深圳大学统一身份认证客户端")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="检查统一认证登录页结构（不需要账号）")
    check.add_argument("--url", default=LOGIN_URL, help=f"登录页地址，默认 {LOGIN_URL}")
    check.set_defaults(func=_cmd_check)

    probe = sub.add_parser("probe", help="判断网址是否由统一认证保护")
    probe.add_argument("urls", nargs="+", metavar="URL")
    probe.set_defaults(func=_cmd_probe)

    login_cmd = sub.add_parser("login", help="用学号密码登录")
    login_cmd.add_argument("--user", required=True, help="学号/工号")
    login_cmd.add_argument("--service", default=None, help="目标系统地址，换取该系统的会话")
    login_cmd.add_argument("--url", default=LOGIN_URL, help=argparse.SUPPRESS)
    login_cmd.add_argument("--password-stdin", action="store_true", help="从标准输入读取密码")
    login_cmd.add_argument("--cookies-out", default=None, metavar="PATH", help="把会话 Cookie 存成 Netscape 格式")
    login_cmd.set_defaults(func=_cmd_login)

    lms_cmd = sub.add_parser("lms", help="登录深大畅课并探测接口（签到/课件/作业查询）")
    lms_cmd.add_argument("--user", required=True, help="学号/工号")
    lms_cmd.add_argument("--base-url", default=lms_module.LMS_BASE, help=f"畅课地址，默认 {lms_module.LMS_BASE}")
    lms_cmd.add_argument("--url", default=None,
                         help=f"畅课登录入口，默认 {{base_url}}/login")
    lms_cmd.add_argument("--password-stdin", action="store_true", help="从标准输入读取密码")
    lms_cmd.add_argument("--cookies-out", default=None, metavar="PATH", help="把会话 Cookie 存成 Netscape 格式")
    lms_cmd.set_defaults(func=_cmd_lms)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
