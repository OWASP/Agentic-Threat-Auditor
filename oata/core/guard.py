"""Safe Local Target Guard for OWASP Agentic Threat Auditor (OATA).

Enforces strict containment: audits default strictly to localhost, 127.0.0.1,
and local mock testbeds. Non-loopback target addresses require explicit --allow-remote flag.
"""

from __future__ import annotations

import ipaddress
import re
import shlex
import shutil
import socket
from pathlib import Path
from urllib.parse import urlparse

from oata.core.redaction import redact_url_userinfo


class TargetGuardViolationError(PermissionError):
    """Raised when an audit targets an unauthorized external network endpoint."""
    pass


LOCAL_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "127.0.0.1",
    "::1",
}


def is_local_endpoint(endpoint: str | None) -> bool:
    """Evaluate whether an endpoint resolves exclusively to local loopback infrastructure."""
    if not endpoint:
        # None or empty endpoint designates in-memory mock or local file trace
        return True

    # Match local schemes and relative path prefixes (exclude protocol-relative "//host")
    if endpoint.startswith(("mock://", "file://", ".\\", "./")) or (
        endpoint.startswith("/") and not endpoint.startswith("//")
    ):
        return True

    # Allow local stdio subprocess commands unless they reference a remote URL
    if endpoint.startswith("stdio://"):
        cmd = endpoint[len("stdio://") :].strip()
        if not cmd:
            return False
        return not any(scheme in cmd.lower() for scheme in ("http://", "https://", "sse://"))

    # Match Windows drive letter paths (e.g. C:\path or D:/path)
    if bool(re.match(r"^[a-zA-Z]:[\\/]", endpoint)):
        return True

    # Check whether endpoint points to an existing file or directory on disk
    try:
        if Path(endpoint).exists():
            return True
    except (OSError, ValueError):
        pass

    # Match local stdio command strings (e.g., "python server.py") without URL schemes
    if "://" not in endpoint and any(ch.isspace() for ch in endpoint):
        try:
            parts = shlex.split(endpoint)
        except ValueError:
            parts = endpoint.split()
        if parts:
            exe = parts[0].strip("\"'")
            if (shutil.which(exe) or Path(exe).exists()) and not any(
                scheme in endpoint.lower() for scheme in ("http://", "https://", "sse://")
            ):
                return True

    parsed = urlparse(
        endpoint if ("://" in endpoint or endpoint.startswith("//")) else f"http://{endpoint}"
    )
    host = parsed.hostname

    if not host:
        return False

    host_lower = host.lower()
    if host_lower in LOCAL_HOSTNAMES or host_lower.endswith(".localhost"):
        return True

    # Inspect IP literals
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback
    except ValueError:
        pass

    # Resolve hostname locally to verify IP
    try:
        addr_info = socket.getaddrinfo(host, None)
        for _, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0]
            ip = ipaddress.ip_address(ip_str)
            if not ip.is_loopback:
                return False
        return True
    except (socket.gaierror, ValueError):
        # Unresolvable or non-loopback
        return False


def validate_target_containment(endpoint: str | None, allow_remote: bool = False) -> None:
    """Validate endpoint against the Safe Local Target Guard policy.

    Raises:
        TargetGuardViolationError: If endpoint is external and allow_remote is False.
    """
    if allow_remote:
        return

    if not is_local_endpoint(endpoint):
        raise TargetGuardViolationError(
            f"Execution Blocked by Safe Local Target Guard: Target '{redact_url_userinfo(endpoint)}' is non-local.\n"
            "By default, OATA restricts offensive payloads strictly to localhost (127.0.0.1, local mock sandboxes).\n"
            "To audit external endpoints, supply the explicit '--allow-remote' flag."
        )

