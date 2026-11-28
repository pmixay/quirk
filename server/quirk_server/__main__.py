"""Command line: ``quirk-server serve`` and account management.

Examples::

    quirk-server serve --public-url https://quirk.example.com --agent-exe dist/quirk.exe
    quirk-server user add alice --admin          # prompts for the password
    quirk-server user passwd alice
    quirk-server user list
    quirk-server pubkey
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import sys
from pathlib import Path

from .config import Settings


def _settings(args: argparse.Namespace) -> Settings:
    s = Settings()
    if getattr(args, "data_dir", None):
        s.data_dir = Path(args.data_dir)
    for attr in ("host", "port", "public_url"):
        v = getattr(args, attr, None)
        if v:
            setattr(s, attr, v)
    if getattr(args, "api_url", None):
        s.api_url_override = args.api_url
    if getattr(args, "agent_exe", None):
        s.agent_exe = Path(args.agent_exe)
    return s


def _password(prompt: str = "Password: ") -> str:
    env = os.environ.get("QUIRK_PASSWORD")
    if env:
        return env
    p1 = getpass.getpass(prompt)
    p2 = getpass.getpass("Repeat: ")
    if p1 != p2:
        raise SystemExit("passwords do not match")
    return p1


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from .auth import create_user
    from .web.app import create_app

    settings = _settings(args)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = create_app(settings)
    core = app.state.core
    if not core.db.scalar("SELECT COUNT(*) FROM users"):
        admin_pw = os.environ.get("QUIRK_ADMIN_PASSWORD")
        if admin_pw:
            create_user(core.db, os.environ.get("QUIRK_ADMIN_USER", "admin"), admin_pw, is_admin=True)
            logging.info("created initial admin account")
        else:
            logging.warning("no moderator accounts yet: run `quirk-server user add <name> --admin` "
                            "or start with QUIRK_ADMIN_PASSWORD set")
    logging.info("site URL: %s, API URL: %s", settings.public_url, settings.api_url)
    logging.info("agent binary: %s", core.agent_binary.status())
    logging.info("server public key: %s", core.public_key)
    uvicorn.run(app, host=settings.host, port=settings.port, proxy_headers=settings.trust_proxy,
                forwarded_allow_ips="*" if settings.trust_proxy else None, log_level="info")


def _db(args: argparse.Namespace):
    from .db import Database

    s = _settings(args)
    s.ensure_dirs()
    return Database(s.db_path)


def cmd_user(args: argparse.Namespace) -> None:
    from . import auth

    db = _db(args)
    if args.action == "add":
        try:
            auth.create_user(db, args.name, _password(), args.admin)
        except ValueError as e:
            raise SystemExit(str(e)) from e
        print(f"user {args.name} created{' (admin)' if args.admin else ''}")
    elif args.action == "passwd":
        row = db.query_one("SELECT id FROM users WHERE username = ?", (args.name,))
        if row is None:
            raise SystemExit("no such user")
        auth.set_password(db, row["id"], _password("New password: "))
        print("password changed")
    elif args.action == "del":
        n = db.execute("DELETE FROM users WHERE username = ?", (args.name,)).rowcount
        print("deleted" if n else "no such user")
    elif args.action == "list":
        for r in db.query("SELECT username, is_admin FROM users ORDER BY id"):
            print(f"{r['username']}{'  (admin)' if r['is_admin'] else ''}")


def cmd_pubkey(args: argparse.Namespace) -> None:
    from .keys import load_or_create_identity, public_key_b64

    s = _settings(args)
    s.ensure_dirs()
    print(public_key_b64(load_or_create_identity(s.key_path)))


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="quirk-server")
    ap.add_argument("--data-dir", help="data directory (default ./data or $QUIRK_DATA_DIR)")
    sub = ap.add_subparsers(dest="cmd")

    sp = sub.add_parser("serve", help="run the web server")
    sp.add_argument("--host")
    sp.add_argument("--port", type=int)
    sp.add_argument("--public-url", help="site URL players open (default https://check.arbuz.lol)")
    sp.add_argument("--api-url", help="API base patched into agents (default <public-url>/api)")
    sp.add_argument("--agent-exe", help="path to the release quirk.exe")
    sp.set_defaults(func=cmd_serve)

    up = sub.add_parser("user", help="manage moderator accounts")
    up.add_argument("action", choices=["add", "passwd", "del", "list"])
    up.add_argument("name", nargs="?")
    up.add_argument("--admin", action="store_true", help="grant admin rights (manage users)")
    up.set_defaults(func=cmd_user)

    pk = sub.add_parser("pubkey", help="print the server public key")
    pk.set_defaults(func=cmd_pubkey)

    args = ap.parse_args(argv)
    if not args.cmd:
        args = ap.parse_args(["serve", *(argv if argv is not None else sys.argv[1:])])
    if args.cmd == "user" and args.action != "list" and not args.name:
        ap.error("user name required")
    args.func(args)


if __name__ == "__main__":
    main()
