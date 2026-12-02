"""SAML 2.0 single sign-on (service provider) using python3-saml (OneLogin).

* Configure everything in Settings -> Sign-in: IdP metadata URL (or entity ID / SSO URL / certificate),
  attribute names, who may sign in (users / groups) and who is an administrator.
* SP metadata for registering with the IdP (Entra ID, Okta, ADFS, Shibboleth, ...): {base_url}/saml/metadata
* The SP signing certificate/key are generated automatically and stored encrypted in the database.
* Sessions are encrypted, time-limited cookies (Fernet).
"""
from __future__ import annotations

import datetime as dt
import json
import logging
import time
import urllib.request
from urllib.parse import urlparse

from .config import Settings

log = logging.getLogger("vcaudit.saml")

COOKIE = "vca_session"
NAMEID_UNSPEC = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"
POST_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
REDIRECT_BINDING = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"

# Friendly names commonly released by Shibboleth / InCommon IdPs for the eduPerson OIDs
ATTR_ALIASES = {
    "urn:oid:1.3.6.1.4.1.5923.1.1.1.6": ["eduPersonPrincipalName", "eppn"],
    "urn:oid:2.16.840.1.113730.3.1.241": ["displayName"],
    "urn:oid:1.3.6.1.4.1.5923.1.1.1.7": ["eduPersonEntitlement"],
    "urn:oid:0.9.2342.19200300.100.1.1": ["uid"],
    "urn:oid:0.9.2342.19200300.100.1.3": ["mail"],
}


class SamlError(Exception):
    pass


# ----------------------------------------------------------------------------- SP key pair
def generate_keypair(cn: str) -> tuple[str, str]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn[:64] or "vcenter-audit")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=3650)).sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM).decode(),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode())


def sp_keypair(registry, regenerate: bool = False) -> tuple[str, str]:
    cert, key = registry._get("saml.sp_cert"), registry._secret_get("saml.sp_key")
    if regenerate or not (cert and key):
        host = urlparse(registry.s.base_url or "http://vcenter-audit").hostname or "vcenter-audit"
        cert, key = generate_keypair(host)
        registry._set("saml.sp_cert", cert, "system")
        registry._set("saml.sp_key", registry.box.encrypt(key), "system")
        log.info("Generated SAML SP signing certificate for %s", host)
    return cert, key


def cert_info(pem: str) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    c = x509.load_pem_x509_certificate(pem.encode())
    fp = c.fingerprint(hashes.SHA256()).hex().upper()
    return {"subject": c.subject.rfc4514_string(), "expires": c.not_valid_after_utc.strftime("%Y-%m-%d"),
            "sha256": ":".join(fp[i:i + 2] for i in range(0, len(fp), 2))}


# ----------------------------------------------------------------------------- IdP metadata
def fetch_idp_metadata(url: str, entity_id: str | None = None) -> dict:
    from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser as P
    try:
        with urllib.request.urlopen(url, timeout=20) as r:  # noqa: S310 - admin-provided https URL
            xml = r.read(5_000_000).decode("utf-8", "replace")
    except Exception as ex:
        raise SamlError(f"Could not download IdP metadata from {url}: {ex}")
    try:
        data = P.parse(xml, entity_id=entity_id or None, required_sso_binding=REDIRECT_BINDING)
    except Exception as ex:
        raise SamlError(f"Could not read IdP metadata: {ex}")
    idp = data.get("idp") or {}
    if not idp.get("singleSignOnService", {}).get("url"):
        raise SamlError("No SSO (HTTP-Redirect) endpoint found in the IdP metadata"
                        + ("" if entity_id else " - if the file lists several IdPs, enter the IdP entity ID"))
    return idp


def idp_config(s: Settings, registry, refresh: bool = False) -> dict:
    """IdP settings: explicit values win; otherwise from the metadata URL (cached for 24 h)."""
    c = s.saml or {}
    certs = []
    idp = {}
    if c.get("idp_metadata_url"):
        cache = registry._get("saml.idp_cache")
        cached = json.loads(cache) if cache else None
        if refresh or not cached or cached.get("url") != c["idp_metadata_url"] or time.time() - cached.get("ts", 0) > 86400:
            try:
                idp = fetch_idp_metadata(c["idp_metadata_url"], c.get("idp_entity_id"))
                registry._set("saml.idp_cache", json.dumps({"url": c["idp_metadata_url"], "ts": time.time(), "idp": idp}), "system")
            except SamlError:
                if not cached or cached.get("url") != c["idp_metadata_url"]:
                    raise
                log.warning("IdP metadata refresh failed - using the cached copy")
                idp = cached["idp"]
        else:
            idp = cached["idp"]
    idp = dict(idp)
    if c.get("idp_entity_id"):
        idp["entityId"] = c["idp_entity_id"]
    if c.get("idp_sso_url"):
        idp["singleSignOnService"] = {"url": c["idp_sso_url"], "binding": REDIRECT_BINDING}
    if c.get("idp_slo_url"):
        idp["singleLogoutService"] = {"url": c["idp_slo_url"], "binding": REDIRECT_BINDING}
    if c.get("idp_cert"):
        idp.pop("x509certMulti", None)
        idp["x509cert"] = c["idp_cert"]
    return idp


def sp_urls(s: Settings) -> dict:
    base = (s.base_url or "").rstrip("/")
    return {"base": base, "entity_id": (s.saml or {}).get("sp_entity_id") or f"{base}/saml/metadata",
            "acs": f"{base}/saml/acs", "metadata": f"{base}/saml/metadata", "login": f"{base}/saml/login"}


def build_settings(s: Settings, registry, refresh: bool = False) -> dict:
    if not s.base_url:
        raise SamlError("Set the Dashboard URL (Settings → General) - SAML needs the public https:// address")
    cert, key = sp_keypair(registry)
    u = sp_urls(s)
    c = s.saml or {}
    return {
        "strict": True, "debug": False,
        "sp": {"entityId": u["entity_id"],
               "assertionConsumerService": {"url": u["acs"], "binding": POST_BINDING},
               "NameIDFormat": NAMEID_UNSPEC, "x509cert": cert, "privateKey": key},
        "idp": idp_config(s, registry, refresh),
        "security": {"authnRequestsSigned": bool(c.get("sign_requests", True)),
                     "wantAssertionsSigned": bool(c.get("want_assertions_signed", True)),
                     "wantMessagesSigned": False, "wantNameId": False, "requestedAuthnContext": False,
                     "signatureAlgorithm": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                     "digestAlgorithm": "http://www.w3.org/2001/04/xmlenc#sha256",
                     "metadataValidUntil": None, "metadataCacheDuration": None},
    }


def saml_ready(s: Settings, registry) -> tuple[bool, str]:
    try:
        st = build_settings(s, registry)
    except Exception as ex:
        return False, str(ex)
    idp = st["idp"]
    if not idp.get("entityId"):
        return False, "IdP entity ID is missing"
    if not idp.get("singleSignOnService", {}).get("url"):
        return False, "IdP sign-in (SSO) URL is missing"
    if not (idp.get("x509cert") or idp.get("x509certMulti")):
        return False, "IdP signing certificate is missing"
    return True, ""


def metadata_xml(s: Settings, registry) -> str:
    from onelogin.saml2.settings import OneLogin_Saml2_Settings
    st = build_settings(s, registry) if s.base_url else None
    if st is None:
        raise SamlError("Set the Dashboard URL first")
    st = dict(st)
    if not st["idp"].get("entityId"):            # SP metadata can be produced before the IdP is configured
        st["idp"] = {"entityId": "https://idp.invalid/", "singleSignOnService": {"url": "https://idp.invalid/sso", "binding": REDIRECT_BINDING},
                     "x509cert": ""}
    ss = OneLogin_Saml2_Settings(st, sp_validation_only=True)
    md = ss.get_sp_metadata()
    errors = ss.validate_metadata(md)
    if errors:
        raise SamlError("SP metadata invalid: " + ", ".join(errors))
    return md.decode() if isinstance(md, bytes) else md


# ----------------------------------------------------------------------------- request handling
def request_data(s: Settings, path: str, query: dict, post: dict | None = None) -> dict:
    """python3-saml request dict built from the configured public URL (works behind a reverse proxy)."""
    u = urlparse(s.base_url)
    https = u.scheme == "https"
    host = u.hostname + (f":{u.port}" if u.port and u.port not in (80, 443) else "")
    return {"https": "on" if https else "off", "http_host": host,
            "script_name": (u.path.rstrip("/") + path), "get_data": dict(query), "post_data": dict(post or {})}


def login_redirect(s: Settings, registry, relay: str) -> str:
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    auth = OneLogin_Saml2_Auth(request_data(s, "/saml/login", {}), build_settings(s, registry))
    return auth.login(return_to=relay)


def _attr(attrs: dict, name: str) -> list[str]:
    for key in [name] + ATTR_ALIASES.get(name, []):
        if attrs.get(key):
            return [str(x) for x in attrs[key]]
    return []


def process_response(s: Settings, registry, post: dict) -> dict:
    """Validate the IdP response; returns the identity (raises SamlError when invalid)."""
    from onelogin.saml2.auth import OneLogin_Saml2_Auth
    auth = OneLogin_Saml2_Auth(request_data(s, "/saml/acs", {}, post), build_settings(s, registry))
    auth.process_response()
    errors = auth.get_errors()
    if errors:
        raise SamlError(f"{', '.join(errors)}: {auth.get_last_error_reason()}")
    if not auth.is_authenticated():
        raise SamlError("The IdP did not authenticate the user")
    attrs = auth.get_attributes() or {}
    friendly = auth.get_friendlyname_attributes() or {}
    merged = {**friendly, **attrs}
    c = s.saml or {}
    username = (_attr(merged, c.get("username_attr", "")) or [auth.get_nameid() or ""])[0]
    display = (_attr(merged, c.get("display_name_attr", "")) or [username])[0]
    groups = _attr(merged, c.get("groups_attr", ""))
    ident = {"user": username, "name": display, "groups": groups, "nameid": auth.get_nameid(),
             "attributes": {k: v for k, v in merged.items()}, "session_index": auth.get_session_index()}
    ident["allowed"], ident["admin"] = authorize(s, username, groups)
    return ident


def _match(user: str, items: list[str]) -> bool:
    u = (user or "").lower()
    short = u.split("@")[0]
    return any(x.lower() in (u, short) for x in items)


def authorize(s: Settings, username: str, groups: list[str]) -> tuple[bool, bool]:
    c = s.saml or {}
    g = {x.lower() for x in groups}
    admin = _match(username, c.get("admin_users", []) + list(s.admin_users or [])) or \
        bool(g & {x.lower() for x in c.get("admin_groups", [])})
    restricted = c.get("allowed_users") or c.get("allowed_groups")
    allowed = admin or not restricted or _match(username, c.get("allowed_users", [])) or \
        bool(g & {x.lower() for x in c.get("allowed_groups", [])})
    return allowed, admin


# ----------------------------------------------------------------------------- sessions
def session_epoch(registry) -> str:
    return registry._get("auth.session_epoch") or "1"


def make_session(registry, ident: dict, hours: int) -> str:
    payload = {"u": ident["user"], "n": ident.get("name") or ident["user"], "g": ident.get("groups", [])[:50],
               "a": bool(ident.get("admin")), "via": ident.get("via", "saml"), "e": session_epoch(registry)}
    return registry.box._f.encrypt(json.dumps(payload).encode()).decode()


def read_session(registry, token: str | None, hours: int) -> dict | None:
    if not token or registry is None:
        return None
    try:
        data = json.loads(registry.box._f.decrypt(token.encode(), ttl=hours * 3600))
    except Exception:
        return None
    if data.get("e") != session_epoch(registry):
        return None                     # everyone was signed out (sign-in settings changed)
    return data


def end_all_sessions(registry, user: str) -> None:
    registry._set("auth.session_epoch", str(int(session_epoch(registry)) + 1), user)
