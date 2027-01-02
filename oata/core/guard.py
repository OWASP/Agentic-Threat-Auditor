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

# Suffixes that name a file a local command runs or reads, not a host. Without
# this, `python server.py` would read as a host called "server.py".
_LOCAL_FILE_SUFFIXES = frozenset({
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash",
    ".zsh", ".ps1", ".bat", ".cmd", ".rb", ".pl", ".php", ".go", ".rs", ".java",
    ".jar", ".lua", ".json", ".jsonl", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".conf", ".txt", ".md", ".csv", ".log", ".db", ".sqlite", ".pem", ".crt",
    ".key", ".env",
})

_URL_SCHEME_RE = re.compile(r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.\-]*)://")
_HOSTLIKE_RE = re.compile(
    r"^(?P<host>(?:[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,})$"
)
_HOST_PORT_RE = re.compile(r"^(?P<host>[^/:]+):(?P<port>\d{1,5})$")
_BRACKETED_HOST_PORT_RE = re.compile(r"^\[(?P<host>[0-9A-Fa-f:.]+)\]:(?P<port>\d{1,5})$")
_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")

# Commands whose first argument is a target. A quoted wrapper such as
# `sh -c "curl evil.example"` is inspected as a nested command so the wrapper
# does not hide the target.
_NETWORK_TOOLS = frozenset({
    "curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "sftp", "ftp", "nmap",
    "masscan", "dig", "host", "nslookup", "ping", "telnet", "socat",
})
_SHELL_EXECUTABLES = frozenset({
    "sh", "bash", "dash", "zsh", "ksh", "fish", "ash", "cmd", "cmd.exe",
    "powershell", "powershell.exe", "pwsh", "pwsh.exe",
})
_INLINE_CODE_INTERPRETERS = frozenset({
    "python", "python3", "python2", "node", "nodejs", "deno", "bun",
    "ruby", "perl", "php", "lua",
})
_SHELL_CHAIN_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||[;|])\s*")
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")


def _is_loopback_host(host: str) -> bool:
    """True when a bare host, IP literal or bracketed IPv6 address is loopback."""
    candidate = host.strip().strip("[]").lower().rstrip(".")
    if not candidate:
        return False
    if candidate in LOCAL_HOSTNAMES or candidate.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(candidate.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _host_like(text: str) -> bool:
    """True when a token is shaped like a hostname rather than a file name."""
    candidate = text.strip().strip("\"'")
    if not candidate:
        return False
    if Path(candidate).suffix.lower() in _LOCAL_FILE_SUFFIXES:
        return False
    return bool(_HOSTLIKE_RE.match(candidate))


def _network_host_of(token: str) -> str | None:
    """Return the host a stdio argument points at, or None when it names no host.

    Recognised forms: `scheme://host/...`, `user@host`, `host/path`, a bare IP
    (optionally `:port`, IPv6 in brackets), and a bare hostname. Flags, port
    numbers, local paths and file names return None.
    """
    candidate = token.strip().strip("\"'")
    if not candidate:
        return None

    if _URL_SCHEME_RE.match(candidate):
        # A scheme with no parseable host is not a local target.
        return urlparse(candidate).hostname or ""

    if "@" in candidate and not candidate.startswith("@"):
        _, _, host_part = candidate.rpartition("@")
        host = host_part.split("/", 1)[0]
        return host or ""

    head, sep, _tail = candidate.partition("/")
    if sep and head:
        # `evil.example/payload` and `127.0.0.1/health` carry their host first.
        if _is_loopback_host(head) or _host_like(head) or _looks_like_ip(head):
            return head
        return None

    if candidate.startswith(("~", "./", "../")) or _DRIVE_PATH_RE.match(candidate):
        return None
    if candidate.startswith("/"):
        return None

    bracketed = _BRACKETED_HOST_PORT_RE.match(candidate)
    if bracketed:
        return bracketed.group("host")

    if _looks_like_ip(candidate):
        return candidate

    host_port = _HOST_PORT_RE.match(candidate)
    if host_port:
        inner = host_port.group("host")
        if _looks_like_ip(inner) or _host_like(inner):
            return inner
        return None

    if _host_like(candidate):
        return candidate
    return None


def _looks_like_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip().strip("[]"))
        return True
    except ValueError:
        return False


def _stdio_command_is_local(command: str) -> bool:
    """True when no argument of a stdio command names a non-loopback host."""
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = command.split()

    outer_exe = tokens[0].strip("\"'").rsplit("/", 1)[-1].lower() if tokens else ""
    previous = ""
    for raw in tokens:
        token = raw.strip()
        if not token:
            continue
        if previous in ("-m", "--module") and "://" not in token:
            # `python -m http.server` names a module, not a host. A URL is not
            # a module name, so a scheme is still inspected below.
            previous = token
            continue
        if previous in ("-c", "/c", "-lc", "-e", "--eval"):
            if outer_exe in _SHELL_EXECUTABLES and previous in ("-c", "/c", "-lc"):
                for part in _SHELL_CHAIN_SPLIT_RE.split(token):
                    part = part.strip()
                    if part and not _stdio_command_is_local(part):
                        return False
                previous = token
                continue
            if outer_exe in _INLINE_CODE_INTERPRETERS or previous in ("-e", "--eval"):
                # Inline code execution cannot be statically verified as local-only.
                return False
        if not any(ch.isspace() for ch in token) and _ENV_ASSIGN_RE.match(token):
            val = token.split("=", 1)[1]
            host = _network_host_of(val)
            if host is not None and not _is_loopback_host(host):
                return False
            continue
        previous = token
        if token.startswith("-") and "=" in token:
            # `--target=evil.example` carries its value after the first `=`.
            token = token.split("=", 1)[1]
        elif token.startswith("-"):
            continue
        if any(ch.isspace() for ch in token):
            # Inspect nested command strings regardless of prefix wrapper
            # (e.g. `sh -c "exec curl evil.example"` or `sh -c "A=1 curl ..."`).
            for part in _SHELL_CHAIN_SPLIT_RE.split(token):
                part = part.strip()
                if part and not _stdio_command_is_local(part):
                    return False
            continue
        host = _network_host_of(token)
        if host is not None and not _is_loopback_host(host):
            return False
    return True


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

    # Allow local stdio subprocess commands unless an argument names a remote
    # host. Inspecting arguments (rather than rejecting any http:// substring)
    # keeps `python server.py` and loopback targets such as
    # `curl http://127.0.0.1:8080` working while blocking remote ones.
    if endpoint.lower().startswith("stdio://"):
        cmd = endpoint[len("stdio://") :].strip()
        if not cmd:
            return False
        return _stdio_command_is_local(cmd)

    # Match in-process Python module:attr specifications (e.g., my_pkg.agent:graph)
    if "://" not in endpoint and re.match(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_.]*$", endpoint):
        return True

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
            if (shutil.which(exe) or Path(exe).exists()) and _stdio_command_is_local(endpoint):
                return True

    try:
        parsed = urlparse(
            endpoint if ("://" in endpoint or endpoint.startswith("//")) else f"http://{endpoint}"
        )
        _ = parsed.port
        host = parsed.hostname
    except ValueError:
        return False

    if not host:
        return False

    host_lower = host.lower().rstrip(".")
    if host_lower in LOCAL_HOSTNAMES or host_lower.endswith(".localhost"):
        return True

    # Inspect IP literals (strip trailing dot and IPv6 scope ID)
    try:
        ip = ipaddress.ip_address(host_lower.split("%", 1)[0])
        return ip.is_loopback
    except ValueError:
        pass

    # Resolve hostname locally to verify IP
    try:
        addr_info = socket.getaddrinfo(host, None)
        if not addr_info:
            return False
        for _, _, _, _, sockaddr in addr_info:
            ip_str = str(sockaddr[0]).split("%", 1)[0]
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


# Maximum redirect hops followed when --allow-remote is enabled.
MAX_REDIRECTS = 5

# RFC 6598 carrier-grade NAT (includes Alibaba Cloud metadata 100.100.100.200).
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

# Cloud metadata hostnames blocked even when unresolvable locally.
_METADATA_HOSTNAMES = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
})

_ALLOWED_HTTP_SCHEMES = frozenset({"http", "https"})
_LEFT_ORIGIN_EXT_KEY = "_oata_left_origin"


def _is_loopback_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        return ip_obj.ipv4_mapped.is_loopback
    return ip_obj.is_loopback


def _is_non_public_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_non_public_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_non_public_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None and any(_is_non_public_ip(part) for part in ip_obj.teredo):
            return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NETWORK:
        return True
    return (
        ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _classify_http_url(url: str, *, require_explicit_scheme: bool = False) -> tuple[bool, bool, str | None]:
    """Parse and resolve a URL once.

    Returns `(is_non_public, is_loopback, error_kind)` where `error_kind` is
    `None`, `"invalid"`, or `"scheme"`.
    """
    raw = url if (require_explicit_scheme or "://" in url or url.startswith("//")) else f"http://{url}"
    try:
        parsed = urlparse(raw)
        _ = parsed.port
    except ValueError:
        return (True, False, "invalid")

    scheme = parsed.scheme.lower()
    if (require_explicit_scheme or scheme) and scheme not in _ALLOWED_HTTP_SCHEMES:
        return (True, False, "scheme")

    host = parsed.hostname
    if not host:
        return (True, False, "invalid")

    host_lower = host.lower().rstrip(".")
    if host_lower in _METADATA_HOSTNAMES:
        return (True, False, None)
    if host_lower in LOCAL_HOSTNAMES or host_lower.endswith(".localhost"):
        return (True, True, None)

    host_no_scope = host_lower.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(host_no_scope)
        return (_is_non_public_ip(ip_obj), _is_loopback_ip(ip_obj), None)
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(host, None)
    except socket.gaierror:
        # Preserve offline MockTransport tests that use unresolvable public test hosts.
        return (False, False, None)
    if not addr_info:
        return (True, False, None)

    any_non_public = False
    all_loopback = True
    for _, _, _, _, sockaddr in addr_info:
        try:
            ip_obj = ipaddress.ip_address(str(sockaddr[0]).split("%", 1)[0])
        except ValueError:
            return (True, False, None)
        if _is_non_public_ip(ip_obj):
            any_non_public = True
        if not _is_loopback_ip(ip_obj):
            all_loopback = False
    return (any_non_public, all_loopback, None)


def is_internal_or_non_public_url(url: str) -> bool:
    """Return True if URL targets a disallowed scheme, metadata host, or non-public IP."""
    return _classify_http_url(url)[0]


def validate_http_url(url: str, *, context: str = "redirect") -> str | None:
    """Return a redacted refusal reason if a URL is malformed or uses a non-http(s) scheme."""
    safe_url = redact_url_userinfo(url)
    try:
        parsed = urlparse(url)
        _ = parsed.port
    except ValueError:
        return f"Blocked {context} to invalid URL: {safe_url}"
    if parsed.scheme.lower() not in _ALLOWED_HTTP_SCHEMES:
        return f"Blocked {context} to disallowed scheme: {safe_url}"
    if not parsed.hostname:
        return f"Blocked {context} to invalid URL: {safe_url}"
    return None


_STANDARD_REDIRECT_HEADERS = {
    "host",
    "content-type",
    "accept",
    "accept-encoding",
    "user-agent",
    "content-length",
}


def normalized_origin(url: str) -> tuple[str, str, int | None]:
    """Return normalized (scheme, host, port) for an HTTP URL, raising ValueError if invalid."""
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port
    if port is None:
        port = {"http": 80, "https": 443}.get(scheme)
    return (scheme, host, port)


def _evaluate_redirect_target(
    target_url: str,
    *,
    initial_is_local: bool,
    left_origin: bool = False,
    context: str = "redirect",
) -> tuple[str | None, bool]:
    """Classify a redirect target once and return `(block_reason, is_loopback)`."""
    safe_url = redact_url_userinfo(target_url)
    is_non_public, is_loopback, error_kind = _classify_http_url(
        target_url,
        require_explicit_scheme=True,
    )
    if error_kind == "invalid":
        return (f"Blocked {context} to invalid URL: {safe_url}", False)
    if error_kind == "scheme":
        return (f"Blocked {context} to disallowed scheme: {safe_url}", False)

    if is_non_public:
        if initial_is_local and not left_origin and is_loopback:
            return (None, True)
        if not initial_is_local or left_origin:
            return (f"Blocked {context} from remote target to internal endpoint: {safe_url}", is_loopback)
        return (f"Blocked {context} from local target to non-loopback internal endpoint: {safe_url}", False)

    return (None, False)


def redirect_block_reason(
    target_url: str,
    *,
    initial_is_local: bool,
    left_origin: bool = False,
    context: str = "redirect",
) -> str | None:
    """Return a redacted refusal reason if a redirect or SSE endpoint URL must be blocked."""
    reason, _ = _evaluate_redirect_target(
        target_url,
        initial_is_local=initial_is_local,
        left_origin=left_origin,
        context=context,
    )
    return reason


def make_redirect_guard_hook(initial_endpoint: str):
    """Build an httpx async request hook that blocks internal redirects and strips cross-origin custom headers."""
    try:
        initial_origin = normalized_origin(initial_endpoint)
    except ValueError as exc:
        raise ValueError(f"Invalid target endpoint URL: {redact_url_userinfo(initial_endpoint)}") from exc
    initial_is_local = is_local_endpoint(initial_endpoint)

    async def _guard_redirect(request) -> None:
        import httpx

        target_url = str(request.url)
        safe_url = redact_url_userinfo(target_url)
        try:
            target_origin = normalized_origin(target_url)
        except ValueError as exc:
            raise httpx.RequestError(
                f"Blocked redirect to invalid URL: {safe_url}",
                request=request,
            ) from exc

        left_origin = bool(request.extensions.get(_LEFT_ORIGIN_EXT_KEY))
        if target_origin != initial_origin or left_origin:
            reason, is_loopback = _evaluate_redirect_target(
                target_url,
                initial_is_local=initial_is_local,
                left_origin=left_origin,
            )
            if reason is not None:
                raise httpx.RequestError(reason, request=request)
            if target_origin != initial_origin:
                if not (initial_is_local and is_loopback):
                    request.extensions[_LEFT_ORIGIN_EXT_KEY] = True
                for key in list(request.headers.keys()):
                    if key.lower() not in _STANDARD_REDIRECT_HEADERS:
                        del request.headers[key]

    return _guard_redirect


class _PinnedAsyncNetworkBackend:
    """httpcore AsyncNetworkBackend that pins DNS resolution per TCP connect to block rebinding."""

    def __init__(self, inner: object, initial_endpoint: str) -> None:
        self._inner = inner
        _, initial_host, _ = normalized_origin(initial_endpoint)
        self._initial_host = initial_host.rstrip(".")
        self._initial_is_local = is_local_endpoint(initial_endpoint)

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: object = None,
    ):
        import httpcore

        host_lower = host.strip().strip("[]").lower().rstrip(".")
        if not host_lower:
            raise httpcore.ConnectError("Blocked connection to empty host")
        if host_lower in _METADATA_HOSTNAMES:
            raise httpcore.ConnectError(f"Blocked connection to metadata host: {host}")

        host_no_scope = host_lower.split("%", 1)[0]
        allow_loopback = self._initial_is_local and (
            host_lower == self._initial_host
            or host_lower in LOCAL_HOSTNAMES
            or host_lower.endswith(".localhost")
        )

        try:
            ip_literal = ipaddress.ip_address(host_no_scope)
        except ValueError:
            ip_literal = None

        if ip_literal is not None:
            if _is_non_public_ip(ip_literal) and not (allow_loopback and _is_loopback_ip(ip_literal)):
                raise httpcore.ConnectError(f"Blocked connection to non-public IP: {host}")
            pinned_ip = str(ip_literal)
        else:
            try:
                addr_info = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise httpcore.ConnectError(f"Blocked connection: DNS resolution failed for {host}") from exc
            if not addr_info:
                raise httpcore.ConnectError(f"Blocked connection: DNS returned no addresses for {host}")

            pinned_ip = None
            for _, _, _, _, sockaddr in addr_info:
                ip_str = str(sockaddr[0]).split("%", 1)[0]
                try:
                    ip_obj = ipaddress.ip_address(ip_str)
                except ValueError as exc:
                    raise httpcore.ConnectError(f"Blocked connection: invalid resolved IP for {host}") from exc
                if _is_non_public_ip(ip_obj) and not (allow_loopback and _is_loopback_ip(ip_obj)):
                    raise httpcore.ConnectError(
                        f"Blocked connection: {host} resolved to non-public IP {ip_str}"
                    )
                if pinned_ip is None:
                    pinned_ip = ip_str

            if pinned_ip is None:
                raise httpcore.ConnectError(f"Blocked connection: no usable IP for {host}")

        return await self._inner.connect_tcp(  # type: ignore[attr-defined]
            pinned_ip,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

    async def connect_unix_socket(self, path: str, timeout: float | None = None, socket_options: object = None):
        import httpcore

        raise httpcore.ConnectError("Blocked unix socket connection in remote guard")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)  # type: ignore[attr-defined]


def make_pinned_async_transport(initial_endpoint: str):
    """Build an httpx.AsyncHTTPTransport that pins DNS to validated public IPs at connect time."""
    import httpx

    transport = httpx.AsyncHTTPTransport()
    transport._pool._network_backend = _PinnedAsyncNetworkBackend(
        transport._pool._network_backend,
        initial_endpoint,
    )
    return transport

