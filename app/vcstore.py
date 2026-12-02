"""vCenters managed from the dashboard admin page.

* Stored in the app database (table ``vcenters_ui``), so they survive restarts and rebuilds.
* Per-vCenter passwords are encrypted with Fernet (AES-128-CBC + HMAC). The key comes from
  ``AUDIT_SECRET_KEY`` in .env; if that is not set, a key is generated once and kept in
  ``/data/secret.key`` (chmod 600) - set AUDIT_SECRET_KEY to keep the key out of the data volume.
* vCenters defined in config.yaml keep working and are shown read-only.
* Certificates trusted from the admin page are stored in ``/data/certs`` and used at runtime
  (no image rebuild needed).
"""
from __future__ import annotations

import hashlib
import io
import logging
import os
import re
import ssl
import threading
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .config import Settings, VCenter, secret
from .db import DB
from .model import iso

log = logging.getLogger("vcaudit.vcstore")

NAME_RX = re.compile(r"^[A-Za-z0-9][\w .:/()&-]{0,63}$")
HOST_RX = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)*$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS vcenters_ui (
    name TEXT PRIMARY KEY, host TEXT NOT NULL, port INTEGER NOT NULL DEFAULT 443, label TEXT, site TEXT,
    verify_ssl INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1,
    cred_mode TEXT NOT NULL DEFAULT 'shared', username TEXT, password_enc TEXT,
    created_utc TEXT, updated_utc TEXT, updated_by TEXT
);
"""


class AdminError(Exception):
    def __init__(self, msg: str, status: int = 400):
        super().__init__(msg)
        self.status = status


# ----------------------------------------------------------------------------- encryption
class SecretBox:
    def __init__(self, data_dir: str):
        from cryptography.fernet import Fernet
        key = secret("AUDIT_SECRET_KEY")
        self.source = "env"
        if not key:
            p = Path(data_dir) / "secret.key"
            if p.is_file():
                key, self.source = p.read_text().strip(), "file"
            else:
                Path(data_dir).mkdir(parents=True, exist_ok=True)
                key, self.source = Fernet.generate_key().decode(), "generated"
                p.write_text(key)
                os.chmod(p, 0o600)
                log.warning("Generated an encryption key for vCenter passwords in %s. For better security copy it to "
                            ".env as AUDIT_SECRET_KEY=<key> and delete the file.", p)
        try:
            self._f = Fernet(key.encode())
        except Exception as ex:
            raise RuntimeError("AUDIT_SECRET_KEY is not a valid key. Generate one with: "
                               "python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'") from ex

    def encrypt(self, s: str) -> str:
        return self._f.encrypt(s.encode()).decode()

    def decrypt(self, token: str) -> str | None:
        try:
            return self._f.decrypt(token.encode()).decode()
        except Exception:
            return None


# ----------------------------------------------------------------------------- certificates
def ca_dir(s: Settings) -> Path:
    return Path(s.data_dir) / "certs"


def ssl_context(verify: bool, extra_ca_dir: Path | None) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if extra_ca_dir and extra_ca_dir.is_dir():
        for p in sorted(extra_ca_dir.glob("*.pem")):
            try:
                ctx.load_verify_locations(cafile=str(p))
            except Exception as ex:
                log.warning("Ignoring unreadable CA file %s: %s", p.name, ex)
    return ctx


def trust_vcenter_ca(s: Settings, host: str, port: int = 443) -> list[dict]:
    """Download https://<host>/certs/download.zip (vCenter's own CA bundle) and trust its CA certificates."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtendedKeyUsageOID

    if not HOST_RX.match(host or ""):
        raise AdminError("Invalid host name")
    url = f"https://{host}:{port}/certs/download.zip" if port != 443 else f"https://{host}/certs/download.zip"
    insecure = ssl.create_default_context()
    insecure.check_hostname, insecure.verify_mode = False, ssl.CERT_NONE
    try:
        with urllib.request.urlopen(url, timeout=20, context=insecure) as r:  # noqa: S310 (bootstrap download)
            data = r.read(10_000_000)
    except Exception as ex:
        raise AdminError(f"Could not download {url}: {ex}", 502)
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise AdminError(f"{url} did not return a certificate bundle (is this a vCenter?)", 502)
    out_dir = ca_dir(s)
    out_dir.mkdir(parents=True, exist_ok=True)
    saved = []
    for n in zf.namelist():
        if not re.search(r"(^|/)certs/lin/[^/]+\.\d+$", n):          # PEM CA certs (skip *.r0 CRLs)
            continue
        pem = zf.read(n)
        try:
            cert = x509.load_pem_x509_certificate(pem)
        except Exception:
            continue
        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
            if ExtendedKeyUsageOID.CODE_SIGNING in eku:
                continue                                              # code-signing CAs aren't needed for TLS
        except x509.ExtensionNotFound:
            pass
        fp = cert.fingerprint(hashes.SHA256()).hex()
        (out_dir / f"{host}-{fp[:16]}.pem").write_bytes(pem)
        saved.append({"subject": cert.subject.rfc4514_string(), "sha256": ":".join(fp[i:i + 2] for i in range(0, 64, 2)).upper(),
                      "expires": cert.not_valid_after_utc.strftime("%Y-%m-%d")})
    if not saved:
        raise AdminError("The bundle contained no CA certificates. This vCenter may use a certificate from an "
                         "external CA - add that CA's certificate to ./certs and rebuild instead.", 422)
    log.info("Trusted %d CA certificate(s) from %s", len(saved), host)
    return saved


# ----------------------------------------------------------------------------- connection test
def test_connection(s: Settings, host: str, port: int, verify: bool, username: str | None, password: str | None) -> dict:
    from .collector import VCenterClient
    if not username or not password:
        return {"ok": False, "code": "credentials", "error": "No username or password",
                "hint": "Enter an account, or set VCENTER_USER / VCENTER_PASSWORD in .env for the shared account."}
    try:
        with VCenterClient(host, username, password, port, verify, extra_ca_dir=ca_dir(s)) as cli:
            about = cli.si.content.about
            from pyVmomi import vim
            view = cli.si.content.viewManager.CreateContainerView(cli.si.content.rootFolder, [vim.VirtualMachine], True)
            try:
                vms = len(view.view or [])
            finally:
                view.Destroy()
            res = {"ok": True, "product": about.fullName, "apiVersion": about.apiVersion, "vms": vms}
            if vms == 0:
                res["warning"] = ("Connected, but the account can see 0 VMs. Grant it the Read-only role at the "
                                  "vCenter root with 'Propagate to children'.")
            return res
    except Exception as ex:
        msg = str(ex)
        if "CERTIFICATE_VERIFY_FAILED" in msg:
            return {"ok": False, "code": "certificate", "error": "The vCenter certificate is not trusted.",
                    "hint": "Click 'Trust vCenter certificate' to download and trust this vCenter's CA."}
        if "InvalidLogin" in msg or "incorrect user name or password" in msg:
            return {"ok": False, "code": "login", "error": "vCenter rejected the user name or password.",
                    "hint": "Check the account in the vSphere Client (user@vsphere.local or DOMAIN\\user)."}
        if any(k in msg for k in ("Name or service not known", "nodename nor servname", "timed out", "Connection refused",
                                  "No route to host", "getaddrinfo")):
            return {"ok": False, "code": "network", "error": f"Cannot reach {host}:{port} ({msg})",
                    "hint": "Check the host name, DNS, and that the Docker VM can reach port 443 on the vCenter."}
        return {"ok": False, "code": "other", "error": msg[:500]}


# ----------------------------------------------------------------------------- app settings (instead of .env)
SETTINGS_SCHEMA = """
CREATE TABLE IF NOT EXISTS app_settings (key TEXT PRIMARY KEY, value TEXT, updated_utc TEXT, updated_by TEXT);
"""


def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 310_000)
    return f"pbkdf2_sha256$310000${salt.hex()}${dk.hex()}"


def verify_password(pw: str, stored: str) -> bool:
    import hmac
    try:
        _, it, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt), int(it))
        return hmac.compare_digest(calc.hex(), dk)
    except Exception:
        return False


# ----------------------------------------------------------------------------- registry
class VCenterRegistry:
    """Single source of truth for vCenters and credentials.

    Precedence (highest first): values saved in the app  >  config.yaml / .env.
    * vCenters from config.yaml can be edited, disabled or removed in the app (stored as an override row);
      "Revert to config.yaml" deletes the override.
    * The shared vCenter service account, dashboard login, API token and SMTP login can be set in the app;
      when not set, the .env values are used.
    """

    def __init__(self, s: Settings, db: DB):
        self.s, self.db = s, db
        self._lock = threading.Lock()
        with db.conn() as c:
            c.executescript(SCHEMA + SETTINGS_SCHEMA)
            cols = {r[1] for r in c.execute("PRAGMA table_info(vcenters_ui)")}
            for col in ("overrides_config", "removed"):
                if col not in cols:
                    c.execute(f"ALTER TABLE vcenters_ui ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
        self.config_vcenters = [v for v in s.vcenters]
        for v in self.config_vcenters:
            v.source = "config"
        # remember the .env / config.yaml values so app settings can be cleared again
        self._env = {"smtp_user": s.smtp_user, "smtp_password": s.smtp_password, "basic_user": s.basic_user,
                     "basic_password": s.basic_password, "api_token": s.api_token}
        self._box: SecretBox | None = None
        self.login_hash: str | None = None
        # config.yaml / .env values of every settings section = what "Reset to file defaults" returns to
        from . import appsettings as A
        self._baseline = {sec: A.from_settings(sec, s) for sec in A.SECTIONS}
        self.reload()

    @property
    def box(self) -> SecretBox:
        if self._box is None:
            self._box = SecretBox(self.s.data_dir)
        return self._box

    # ---------------------------------------------------------------- app_settings helpers
    def _get(self, key: str) -> str | None:
        with self.db.conn() as c:
            r = c.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
            return r[0] if r else None

    def _meta(self, key: str) -> dict:
        with self.db.conn() as c:
            r = c.execute("SELECT updated_utc, updated_by FROM app_settings WHERE key = ?", (key,)).fetchone()
            return {"updated": r[0], "updatedBy": r[1]} if r else {}

    def _set(self, key: str, value: str | None, user: str) -> None:
        with self.db.conn() as c:
            if value is None:
                c.execute("DELETE FROM app_settings WHERE key = ?", (key,))
            else:
                c.execute("INSERT OR REPLACE INTO app_settings VALUES (?,?,?,?)", (key, value, iso(datetime.now(timezone.utc)), user))

    def _secret_get(self, key: str) -> str | None:
        v = self._get(key)
        if v is None:
            return None
        out = self.box.decrypt(v)
        if out is None:
            log.error("Setting '%s' cannot be decrypted (AUDIT_SECRET_KEY changed?) - set it again in the app", key)
        return out

    def shared_account(self) -> tuple[str | None, str | None, str]:
        """(username, password, source) for the shared vCenter service account."""
        u, p = self._get("shared.username"), self._secret_get("shared.password")
        if u and p:
            return u, p, "app"
        eu, ep = secret("VCENTER_USER"), secret("VCENTER_PASSWORD")
        if eu or ep:
            return eu, ep, ".env"
        return None, None, "none"

    # ---------------------------------------------------------------- vCenter rows
    def _rows(self) -> list[dict]:
        with self.db.conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM vcenters_ui ORDER BY name")]

    def get_row(self, name: str) -> dict | None:
        with self.db.conn() as c:
            r = c.execute("SELECT * FROM vcenters_ui WHERE name = ?", (name,)).fetchone()
            return dict(r) if r else None

    def _config(self, name: str) -> VCenter | None:
        return next((v for v in self.config_vcenters if v.name == name), None)

    def _to_vcenter(self, r: dict, shared) -> VCenter:
        if r["cred_mode"] == "custom":
            user = r["username"]
            pwd = self.box.decrypt(r["password_enc"]) if r["password_enc"] else None
            if r["password_enc"] and pwd is None:
                log.error("vCenter '%s': stored password cannot be decrypted (AUDIT_SECRET_KEY changed?) - "
                          "re-enter it on the vCenters page.", r["name"])
            usrc, psrc = "app (this vCenter)", "app (encrypted)"
        else:
            user, pwd, src = shared
            usrc = psrc = f"shared account ({src})"
        v = VCenter(name=r["name"], host=r["host"], port=int(r["port"]), username=user, password=pwd,
                    verify_ssl=bool(r["verify_ssl"]), label=r["label"] or "", site=r["site"] or "", enabled=bool(r["enabled"]))
        v.source = "config+app" if r.get("overrides_config") else "ui"
        v.cred_mode, v.username_source, v.password_source = r["cred_mode"], usrc, psrc
        return v

    def _config_effective(self, v: VCenter, shared) -> VCenter:
        """A config.yaml vCenter without an app override; shared-account users get the app shared account."""
        import dataclasses
        c = dataclasses.replace(v)
        c.source = "config"
        if (v.username_source or "").startswith("VCENTER_USER") or (v.password_source or "").startswith("VCENTER_PASSWORD"):
            c.username, c.password, src = shared
            c.cred_mode, c.username_source, c.password_source = "shared", f"shared account ({src})", f"shared account ({src})"
        else:
            c.cred_mode = "custom"
        return c

    # ---------------------------------------------------------------- settings sections (app > config.yaml)
    def section_stored(self, section: str) -> dict | None:
        import json
        v = self._get(f"cfg.{section}")
        return json.loads(v) if v else None

    def _apply_sections(self) -> None:
        from . import appsettings as A
        for sec in ("general", "collection", "smtp", "auth", "saml"):
            val = self.section_stored(sec)
            base = self._baseline[sec]
            try:
                A.apply(sec, A.validate(sec, {**base, **(val or {})}, self.s) if val else base, self.s) if sec != "saml" \
                    else A.apply(sec, val if val is not None else base, self.s)
            except Exception as ex:
                log.error("Settings section '%s' is invalid (%s) - using defaults from config.yaml", sec, ex)
                A.apply(sec, base, self.s) if sec != "saml" else A.apply(sec, base, self.s)

    def _apply_reports(self) -> None:
        from . import appsettings as A
        val = self.section_stored("reports")
        if val is None:
            # config.yaml reports: keep as loaded (cron based)
            if not getattr(self, "_reports_base", None):
                self._reports_base = list(self.s.reports)
            self.s.reports = list(self._reports_base)
            return
        try:
            A.apply("reports", val, self.s)
        except Exception as ex:
            log.error("Saved reports are invalid (%s) - none scheduled until fixed in Settings", ex)
            self.s.reports = []

    def section(self, section: str) -> dict:
        from . import appsettings as A
        stored = self.section_stored(section)
        vals = A.from_settings(section, self.s)
        meta = self._meta(f"cfg.{section}")
        return {"values": vals, "source": "app" if stored is not None else "file", **meta}

    def save_section(self, section: str, data: dict, user: str) -> dict:
        import json

        from . import appsettings as A
        try:
            clean = A.validate(section, data, self.s)
        except A.SettingsError as ex:
            raise AdminError(str(ex))
        self._set(f"cfg.{section}", json.dumps(clean), user)
        self.reload()
        log.info("Settings '%s' saved by %s", section, user)
        return self.section(section)

    def reset_section(self, section: str, user: str) -> dict:
        self._set(f"cfg.{section}", None, user)
        self.reload()
        log.info("Settings '%s' reset to config.yaml/.env by %s", section, user)
        return self.section(section)

    def reload(self) -> None:
        with self._lock:
            self._apply_sections()
            shared = self.shared_account()
            rows = {r["name"]: r for r in self._rows()}
            out = []
            for v in self.config_vcenters:
                r = rows.pop(v.name, None)
                if r and r.get("removed"):
                    continue
                out.append(self._to_vcenter(r, shared) if r else self._config_effective(v, shared))
            for r in rows.values():
                if not r.get("removed"):
                    out.append(self._to_vcenter(r, shared))
            self.s.vcenters[:] = out
            # dashboard login / API token / SMTP login: app value wins over .env
            self.login_user = self._get("login.username")
            self.login_hash = self._get("login.password_hash")
            if not (self.login_user and self.login_hash):
                self.login_user = self.login_hash = None
            tok = self._secret_get("api.token")
            self.s.api_token = tok or self._env["api_token"]
            su, sp = self._get("smtp.username"), self._secret_get("smtp.password")
            if self.section_stored("smtp") is None:
                self.s.smtp_user = su if su is not None else self._env["smtp_user"]
            self.s.smtp_password = sp if sp is not None else self._env["smtp_password"]
        self._apply_reports()

    # ---------------------------------------------------------------- validation
    def _validate(self, d: dict, existing: dict | None) -> dict:
        name = (d.get("name") or (existing or {}).get("name") or "").strip()
        host = (d.get("host") or "").strip().lower()
        if not existing and not NAME_RX.match(name):
            raise AdminError("Name must be 1-64 characters: letters, numbers, spaces and . : / ( ) & - _")
        if not HOST_RX.match(host):
            raise AdminError("Host must be a valid host name or IP address, e.g. vcsa01.example.com")
        try:
            port = int(d.get("port") or 443)
            assert 1 <= port <= 65535
        except Exception:
            raise AdminError("Port must be between 1 and 65535")
        for v in self.s.vcenters:
            if existing and v.name == existing["name"]:
                continue
            if not existing and v.name.lower() == name.lower():
                raise AdminError(f"A vCenter named '{v.name}' already exists", 409)
            if v.host.lower() == host and int(v.port) == port:
                raise AdminError(f"{host} is already configured as '{v.name}'", 409)
        mode = d.get("cred_mode") or "shared"
        if mode not in ("shared", "custom"):
            raise AdminError("cred_mode must be 'shared' or 'custom'")
        out = {"name": name, "host": host, "port": port, "label": (d.get("label") or "").strip()[:80],
               "site": (d.get("site") or "").strip()[:80], "verify_ssl": 1 if d.get("verify_ssl", True) else 0,
               "enabled": 1 if d.get("enabled", True) else 0, "cred_mode": mode}
        if mode == "custom":
            user = (d.get("username") or "").strip() or (existing or {}).get("username")
            if not user:
                raise AdminError("Enter the vCenter username for this account")
            out["username"] = user
            if d.get("password"):
                out["password_enc"] = self.box.encrypt(d["password"])
            elif existing and existing.get("cred_mode") == "custom" and existing.get("password_enc"):
                out["password_enc"] = existing["password_enc"]          # keep the stored password
            else:
                raise AdminError("Enter the password for this account")
        else:
            out["username"], out["password_enc"] = None, None
        return out

    def _pseudo_row(self, v: VCenter) -> dict:
        """Current effective settings of a config.yaml vCenter, as an editable row (keeps its .env password)."""
        shared = v.cred_mode == "shared"
        return {"name": v.name, "host": v.host, "port": v.port, "label": v.label, "site": v.site,
                "verify_ssl": int(v.verify_ssl), "enabled": int(v.enabled), "cred_mode": "shared" if shared else "custom",
                "username": None if shared else v.username,
                "password_enc": None if shared or not v.password else self.box.encrypt(v.password)}

    # ---------------------------------------------------------------- vCenter CRUD
    def add(self, d: dict, user: str) -> VCenter:
        name = (d.get("name") or "").strip()
        old = self.get_row(name)
        if old and old.get("removed") and old.get("overrides_config"):
            raise AdminError(f"'{name}' was removed from config.yaml in the app - use 'Restore' instead", 409)
        row = self._validate(d, None)
        now = iso(datetime.now(timezone.utc))
        with self.db.conn() as c:
            c.execute("DELETE FROM vcenters_ui WHERE name = ? AND removed = 1", (row["name"],))
            c.execute("""INSERT INTO vcenters_ui (name, host, port, label, site, verify_ssl, enabled, cred_mode, username,
                         password_enc, created_utc, updated_utc, updated_by, overrides_config, removed)
                         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,0)""",
                      (row["name"], row["host"], row["port"], row["label"], row["site"], row["verify_ssl"], row["enabled"],
                       row["cred_mode"], row["username"], row["password_enc"], now, now, user))
        self.reload()
        log.info("vCenter '%s' (%s) added by %s", row["name"], row["host"], user)
        return next(v for v in self.s.vcenters if v.name == row["name"])

    def update(self, name: str, d: dict, user: str) -> VCenter:
        existing = self.get_row(name)
        cfg = self._config(name)
        if existing and existing.get("removed"):
            raise AdminError(f"vCenter '{name}' was removed - restore it first", 409)
        if not existing:
            current = next((v for v in self.s.vcenters if v.name == name), None)
            if not cfg or not current:
                raise AdminError(f"vCenter '{name}' not found", 404)
            existing = self._pseudo_row(current)                    # first edit of a config.yaml vCenter
        row = self._validate({**d, "name": name}, existing)
        now = iso(datetime.now(timezone.utc))
        with self.db.conn() as c:
            c.execute("""INSERT OR REPLACE INTO vcenters_ui (name, host, port, label, site, verify_ssl, enabled, cred_mode,
                         username, password_enc, created_utc, updated_utc, updated_by, overrides_config, removed)
                         VALUES (?,?,?,?,?,?,?,?,?,?,COALESCE((SELECT created_utc FROM vcenters_ui WHERE name=?), ?),?,?,?,0)""",
                      (name, row["host"], row["port"], row["label"], row["site"], row["verify_ssl"], row["enabled"],
                       row["cred_mode"], row["username"], row["password_enc"], name, now, now, user, 1 if cfg else 0))
        self.reload()
        log.info("vCenter '%s' updated by %s%s", name, user, " (overrides config.yaml)" if cfg else "")
        return next(v for v in self.s.vcenters if v.name == name)

    def delete(self, name: str, user: str, purge: bool = False) -> dict:
        cfg = self._config(name)
        row = self.get_row(name)
        if not cfg and not row:
            raise AdminError(f"vCenter '{name}' not found", 404)
        purged = 0
        now = iso(datetime.now(timezone.utc))
        with self.db.conn() as c:
            if cfg:   # can't delete a line from the read-only config.yaml: hide it with a 'removed' marker
                c.execute("""INSERT OR REPLACE INTO vcenters_ui (name, host, port, cred_mode, created_utc, updated_utc,
                             updated_by, overrides_config, removed) VALUES (?,?,?,'shared',?,?,?,1,1)""",
                          (name, cfg.host, cfg.port, now, now, user))
            else:
                c.execute("DELETE FROM vcenters_ui WHERE name = ?", (name,))
            if purge:
                purged = c.execute("DELETE FROM events WHERE vcenter = ?", (name,)).rowcount
                for t in ("checkpoints", "vm_last_known", "runs"):
                    c.execute(f"DELETE FROM {t} WHERE vcenter = ?", (name,))
        self.reload()
        log.info("vCenter '%s' removed by %s (events purged: %s)", name, user, purged if purge else "no")
        return {"deleted": name, "eventsPurged": purged}

    def revert(self, name: str, user: str) -> dict:
        """Drop the app override / 'removed' marker so the config.yaml definition applies again."""
        if not self._config(name):
            raise AdminError(f"'{name}' is not defined in config.yaml", 400)
        with self.db.conn() as c:
            c.execute("DELETE FROM vcenters_ui WHERE name = ?", (name,))
        self.reload()
        log.info("vCenter '%s' reverted to config.yaml by %s", name, user)
        return {"reverted": name}

    # ---------------------------------------------------------------- accounts & access
    def set_shared(self, username: str | None, password: str | None, user: str, clear: bool = False) -> None:
        if clear:
            self._set("shared.username", None, user)
            self._set("shared.password", None, user)
        else:
            username = (username or "").strip() or self._get("shared.username")
            if not username:
                raise AdminError("Enter the shared account username")
            if not password and not self._get("shared.password"):
                raise AdminError("Enter the shared account password")
            self._set("shared.username", username, user)
            if password:
                self._set("shared.password", self.box.encrypt(password), user)
        self.reload()
        log.info("Shared vCenter account %s by %s", "cleared (using .env)" if clear else "updated", user)

    def set_login(self, username: str, password: str, user: str) -> None:
        username = (username or "").strip()
        if not re.match(r"^[\w.@-]{3,64}$", username):
            raise AdminError("Username: 3-64 characters (letters, numbers, . @ - _)")
        if len(password or "") < 12:
            raise AdminError("Password must be at least 12 characters")
        self._set("login.username", username, user)
        self._set("login.password_hash", hash_password(password), user)
        self.reload()
        log.info("Dashboard login changed by %s (new user: %s)", user, username)

    def clear_login(self, user: str) -> None:
        self._set("login.username", None, user)
        self._set("login.password_hash", None, user)
        self.reload()
        log.info("Dashboard login reset to .env by %s", user)

    def check_login(self, username: str, password: str) -> bool | None:
        """True/False when an app login is set; None when the .env login applies."""
        import hmac
        if not self.login_hash:
            return None
        return hmac.compare_digest(username, self.login_user or "") and verify_password(password, self.login_hash)

    def regenerate_token(self, user: str) -> str:
        import secrets as _s
        tok = _s.token_hex(32)
        self._set("api.token", self.box.encrypt(tok), user)
        self.reload()
        log.info("API token regenerated by %s", user)
        return tok

    def clear_token(self, user: str) -> None:
        self._set("api.token", None, user)
        self.reload()

    def set_smtp_password(self, password: str | None, user: str, clear: bool = False) -> None:
        if clear:
            self._set("smtp.password", None, user)
        elif password is not None:
            self._set("smtp.password", self.box.encrypt(password), user)
        self.reload()

    def set_smtp(self, username: str | None, password: str | None, user: str, clear: bool = False) -> None:
        if clear:
            self._set("smtp.username", None, user)
            self._set("smtp.password", None, user)
        else:
            self._set("smtp.username", (username or "").strip(), user)
            if password:
                self._set("smtp.password", self.box.encrypt(password), user)
            elif not (username or "").strip():
                self._set("smtp.password", self.box.encrypt(""), user)   # explicit: unauthenticated relay
        self.reload()

    def settings_public(self) -> dict:
        su, sp, ssrc = self.shared_account()
        return {
            "shared": {"username": su, "hasPassword": bool(sp), "source": ssrc, **self._meta("shared.username")},
            "login": {"mode": self.s.auth_mode, "username": self.login_user or self._env["basic_user"],
                      "source": "app" if self.login_hash else (".env" if self._env["basic_user"] else "none"),
                      **self._meta("login.password_hash")},
            "apiToken": {"set": bool(self.s.api_token),
                         "source": "app" if self._get("api.token") else (".env" if self._env["api_token"] else "none"),
                         **self._meta("api.token")},
            "smtp": {"host": self.s.smtp_host, "port": self.s.smtp_port, "from": self.s.smtp_from,
                     "username": self.s.smtp_user, "hasPassword": bool(self.s.smtp_password),
                     "source": "app" if self._get("smtp.username") is not None else (".env" if self._env["smtp_user"] else "none"),
                     **self._meta("smtp.username")},
            "secretKey": self.box.source,
        }

    # ---------------------------------------------------------------- presentation (never includes passwords)
    def public_list(self) -> list[dict]:
        status = self.db.vcenter_status()
        rows = {r["name"]: r for r in self._rows()}
        out = []
        for v in self.s.vcenters:
            r = rows.get(v.name, {})
            out.append({"name": v.name, "host": v.host, "port": v.port, "label": v.label, "site": v.site,
                        "verify_ssl": v.verify_ssl, "enabled": v.enabled, "source": getattr(v, "source", "config"),
                        "inConfig": self._config(v.name) is not None,
                        "cred_mode": getattr(v, "cred_mode", "") or "custom",
                        "username": v.username, "hasPassword": bool(v.password),
                        "updated": r.get("updated_utc"), "updatedBy": r.get("updated_by"),
                        **status.get(v.name, {})})
        for name, r in rows.items():          # config.yaml vCenters hidden in the app (can be restored)
            if r.get("removed") and self._config(name):
                out.append({"name": name, "host": r["host"], "port": r["port"], "label": self._config(name).label,
                            "site": "", "verify_ssl": True, "enabled": False, "source": "removed", "inConfig": True,
                            "cred_mode": "", "username": None, "hasPassword": False, "updated": r.get("updated_utc"),
                            "updatedBy": r.get("updated_by")})
        return out
