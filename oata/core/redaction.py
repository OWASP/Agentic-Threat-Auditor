"""Display redaction for operator-supplied endpoint strings.

Reporters and the console render the target endpoint verbatim, so a URL with
credentials in userinfo would persist the password into Markdown, JSON, and
SARIF output (the last is uploaded to code scanning by design). This helper
removes only the password component; the stored report field and the actual
audit connections always keep the real endpoint.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit


def redact_url_userinfo(value: str | None) -> str | None:
    """Replace the password in URL userinfo with a fixed placeholder.

    The username is kept (it aids triage and is not itself a secret). Values
    without userinfo, non-URL strings, and `None` pass through unchanged.
    """
    if not value:
        return value
    try:
        parts = urlsplit(value)
        password = parts.password
        port = parts.port
    except ValueError:
        # Malformed URL (bad IPv6 bracket, invalid port): fail closed by
        # dropping the whole authority instead of leaking it verbatim.
        return "***"
    if not password:
        return value
    host = parts.hostname or ""
    if ":" in host:  # IPv6 literal needs brackets in the rebuilt netloc.
        host = f"[{host}]"
    if port is not None:
        host = f"{host}:{port}"
    userinfo = f"{parts.username}:***@" if parts.username else "***@"
    return urlunsplit((parts.scheme, userinfo + host, parts.path, parts.query, parts.fragment))


_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)(?:[^/@\s]*@)")


def redact_embedded_credentials(value: object) -> object:
    """Redact userinfo passwords in URLs embedded anywhere in free text."""
    if not isinstance(value, str):
        return value
    return _USERINFO_RE.sub(r"\1***@", value)
