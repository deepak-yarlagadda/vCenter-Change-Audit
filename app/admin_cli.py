"""Command-line recovery / administration (works even when you are locked out of the dashboard).

Run inside the container:
    docker compose exec vcenter-change-audit python -m app.admin_cli status
    docker compose exec vcenter-change-audit python -m app.admin_cli reset-login          # back to AUDIT_BASIC_* from .env
    docker compose exec vcenter-change-audit python -m app.admin_cli set-login <user>     # prompts for a new password
    docker compose exec vcenter-change-audit python -m app.admin_cli reset-shared-account # back to VCENTER_USER/PASSWORD
    docker compose exec vcenter-change-audit python -m app.admin_cli new-api-token        # prints a new token once
    docker compose exec vcenter-change-audit python -m app.admin_cli list-vcenters
    docker compose exec vcenter-change-audit python -m app.admin_cli set-auth-mode basic  # e.g. SAML misconfigured
"""
from __future__ import annotations

import getpass
import logging
import sys

from .config import load_settings
from .db import DB
from .vcstore import AdminError, VCenterRegistry

CLI_USER = "cli"


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    s = load_settings()
    reg = VCenterRegistry(s, DB(s.db_path))
    cmd = argv[0]
    try:
        if cmd == "status":
            st = reg.settings_public()
            print(f"Dashboard login : {st['login']['username'] or '-'} (from {st['login']['source']}, auth.mode={s.auth_mode})")
            print(f"Shared account  : {st['shared']['username'] or '-'} (from {st['shared']['source']}, password set: {st['shared']['hasPassword']})")
            print(f"API token       : {'set' if st['apiToken']['set'] else 'not set'} (from {st['apiToken']['source']})")
            print(f"SMTP login      : {st['smtp']['username'] or '-'} (from {st['smtp']['source']})")
            print(f"Encryption key  : {st['secretKey']}")
        elif cmd == "reset-login":
            reg.clear_login(CLI_USER)
            print("Dashboard login reset - use AUDIT_BASIC_USER / AUDIT_BASIC_PASSWORD from .env.")
        elif cmd == "set-login":
            if len(argv) < 2:
                print("usage: set-login <username>")
                return 2
            pw = getpass.getpass("New password (min 12 chars): ")
            if pw != getpass.getpass("Repeat: "):
                print("Passwords do not match")
                return 1
            reg.set_login(argv[1], pw, CLI_USER)
            print(f"Dashboard login set to '{argv[1]}'.")
        elif cmd == "reset-shared-account":
            reg.set_shared(None, None, CLI_USER, clear=True)
            print("Shared vCenter account reset - using VCENTER_USER / VCENTER_PASSWORD from .env.")
        elif cmd == "new-api-token":
            print(reg.regenerate_token(CLI_USER))
        elif cmd == "set-auth-mode":
            mode = argv[1] if len(argv) > 1 else ""
            if mode not in ("basic", "saml", "header", "none"):
                print("usage: set-auth-mode basic|saml|header|none")
                return 2
            cur = reg.section("auth")["values"]
            reg.save_section("auth", {**cur, "mode": mode}, CLI_USER)
            print(f"Sign-in method set to '{mode}'.")
        elif cmd == "list-vcenters":
            for v in reg.public_list():
                print(f"{v['name']:<28} {v['host']:<36} {v['source']:<11} enabled={v['enabled']!s:<5} "
                      f"account={v['username'] or '-'} ({v['cred_mode']})")
        else:
            print(f"Unknown command '{cmd}'\n{__doc__}")
            return 2
    except AdminError as ex:
        print(f"Error: {ex}")
        return 1
    print("Note: restart the web app to apply changes made here:  docker compose restart vcenter-change-audit")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
