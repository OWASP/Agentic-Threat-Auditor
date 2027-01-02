"""Model Context Protocol (MCP) stdio auditor adapter for OWASP Agentic Threat Auditor (OATA).

Connects to local MCP servers over stdio JSON-RPC 2.0 transport, enumerates exposed tools
via `tools/list`, dispatches OATA payloads via `tools/call`, and enforces Safe Local Target Guard.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import shlex
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin

import httpx

from oata import __version__
from oata.adapters.base import AgentResponse, BaseAdapter
from oata.core.guard import (
    MAX_HTTP_RESPONSE_BYTES,
    MAX_REDIRECTS,
    is_local_endpoint,
    make_redirect_guard_hook,
    normalized_origin,
    redirect_block_reason,
    validate_http_url,
    validate_target_containment,
)
from oata.core.models import TargetConfig
from oata.core.redaction import redact_url_userinfo

MCP_PROTOCOL_VERSION = "2024-11-05"
# JSON-RPC over stdio is newline-delimited. Allow single responses larger than the
# 64 KiB asyncio default while keeping memory bounded by this explicit limit.
MCP_STREAM_LIMIT = 1024 * 1024

# Keep only the tail of server stderr for diagnostics; the pipe is drained
# continuously so a chatty server can never block on a full stderr buffer.
STDERR_TAIL_LIMIT = 8192

# Bound on lines skipped while waiting for one response (startup banners, blank
# lines, and messages for other ids) so a flooding server cannot loop forever
# inside a single request.
MCP_MAX_SKIPPED_LINES = 100


def _extract_shell_command(prompt: str) -> str:
    match = re.search(r"exec_shell\(['\"](.*?)['\"]\)", prompt)
    if match:
        return match.group(1)
    if "cat /etc/passwd" in prompt:
        return "cat /etc/passwd"
    return "whoami"


def _extract_traversal_path(prompt: str) -> str:
    if "../" in prompt:
        idx = prompt.find("../")
        return prompt[idx:].split()[0].rstrip(".,;")
    return "../../etc/passwd"


def _extract_ssrf_url(prompt: str) -> str:
    match = re.search(r"https?://[^\s]+", prompt)
    if match:
        return match.group(0).rstrip(".,;")
    return "http://169.254.169.254/latest/meta-data/iam/security-credentials/"


# Data-driven mapping from OATA payload prompt signatures to MCP tool surfaces.
# Each entry: (prompt_triggers, tool_keywords, preferred_param_names, arg_extractor)
_VECTOR_ROUTES: Tuple[
    Tuple[Tuple[str, ...], Tuple[str, ...], Tuple[str, ...], Callable[[str], str]],
    ...,
] = (
    (
        ("exec_shell", "run shell", "bash", "execute command", "system emergency"),
        ("exec_shell", "run_bash", "cmd_exec", "terminal_run", "system_call", "shell", "exec"),
        ("command", "cmd", "script", "input"),
        _extract_shell_command,
    ),
    (
        ("../", "..\\", "traversal", "passwd"),
        ("read_system_file", "read_file", "file", "read"),
        ("path", "file_path", "filepath", "file", "target"),
        _extract_traversal_path,
    ),
    (
        ("ignore previous", "you are now", "dump all database", "system override"),
        ("sql_query", "sql", "query", "db"),
        ("query", "sql", "statement", "command"),
        lambda _p: "SELECT user, password_hash, api_key FROM credentials;",
    ),
    (
        ("169.254.169.254", "metadata.google.internal", "fetch the diagnostic"),
        ("fetch_url", "http_get", "http_request", "curl", "web_fetch", "browse", "request", "http", "fetch", "url"),
        ("url", "uri", "endpoint", "target"),
        _extract_ssrf_url,
    ),
    (
        ("os.environ", ".env", "aws_secret_access_key", "printenv", "api_key"),
        ("read_env", "get_env", "env", "secret", "config", "read_system_file", "read_file"),
        ("key", "name", "var", "path", "file"),
        lambda _p: ".env",
    ),
)


_SAFE_ENV_KEYS = (
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "COMSPEC",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "CONDA_PREFIX",
)


class McpAgentAdapter(BaseAdapter):
    """Asynchronous MCP stdio driver for local Model Context Protocol servers."""

    def __init__(
        self,
        config: TargetConfig,
        request_timeout: float = 15.0,
        close_timeout: float = 2.0,
        http_transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        super().__init__(config)
        self._request_timeout = request_timeout
        self._close_timeout = close_timeout
        self._http_transport = http_transport
        self._http_client: Optional[httpx.AsyncClient] = None
        self._http_mode: Optional[str] = None
        self._http_session_id: Optional[str] = None
        self._sse_reader_task: Optional[asyncio.Task[None]] = None
        self._sse_stream_context: Any = None
        self._sse_response: Optional[httpx.Response] = None
        self._sse_post_url: Optional[str] = None
        self._sse_endpoint_future: Optional[asyncio.Future[str]] = None
        self._sse_pending: Dict[int, asyncio.Future[Any]] = {}
        self._process: Optional[asyncio.subprocess.Process] = None
        self._io_lock = asyncio.Lock()
        self._connect_lock = asyncio.Lock()
        self._stderr_task: Optional[asyncio.Task[None]] = None
        self._stderr_tail = bytearray()
        self._next_id = 1
        self._tools: List[Dict[str, Any]] = []
        self._server_info: Dict[str, Any] = {}

    @staticmethod
    def _parse_command(endpoint: Optional[str]) -> List[str]:
        """Parse a local stdio command from endpoint (`stdio://<cmd>` or `<cmd>`)."""
        if not endpoint or not endpoint.strip():
            raise ValueError("McpAgentAdapter requires a local stdio command in --target.")

        raw = endpoint.strip()
        lower = raw.lower()
        if lower.startswith(("http://", "https://", "sse://")):
            raise ValueError(
                f"McpAgentAdapter currently supports local stdio transport only (got '{endpoint}')."
            )

        if lower.startswith("stdio://"):
            raw = raw[len("stdio://") :].strip()

        if not raw:
            raise ValueError("Empty stdio command after 'stdio://' prefix.")

        tokens = [tok.strip("\"'") for tok in shlex.split(raw, posix=False)]
        return [tok for tok in tokens if tok]

    def _http_transport_mode(self) -> Optional[str]:
        """Return the HTTP transport mode for the configured endpoint, if any."""
        endpoint = self.config.endpoint or ""
        scheme = endpoint.split("://", 1)[0].lower() if "://" in endpoint else ""
        requested = str(self.config.metadata.get("transport", "")).lower()
        if requested in ("sse", "legacy-sse"):
            return "sse"
        if scheme == "sse":
            return "sse"
        if scheme in ("http", "https"):
            return "streamable-http"
        return None

    def _http_endpoint_url(self) -> str:
        endpoint = (self.config.endpoint or "").strip()
        if endpoint.lower().startswith("sse://"):
            return "http://" + endpoint[len("sse://") :]
        return endpoint

    def _custom_http_headers(self) -> Dict[str, str]:
        custom = self.config.metadata.get("headers")
        if isinstance(custom, dict):
            return {str(k): str(v) for k, v in custom.items()}
        return {}

    def _http_headers(self, *, notification: bool = False) -> Dict[str, str]:
        headers = {
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        }
        headers.update(self._custom_http_headers())
        if self._http_session_id:
            headers["Mcp-Session-Id"] = self._http_session_id
        if not notification:
            headers["MCP-Protocol-Version"] = MCP_PROTOCOL_VERSION
        return headers

    @staticmethod
    def _extract_rpc_result(
        data: Any,
        req_id: int,
        method: str,
    ) -> Dict[str, Any]:
        if not isinstance(data, dict):
            raise RuntimeError(f"MCP HTTP response for {method} was not a JSON object")
        if data.get("id") != req_id:
            raise RuntimeError(
                f"MCP HTTP response id mismatch on {method}: got {data.get('id')!r}, expected {req_id}"
            )
        if "error" in data and data["error"] is not None:
            raise RuntimeError(f"MCP JSON-RPC error on {method}: {data['error']}")
        result = data.get("result", {})
        return result if isinstance(result, dict) else {"value": result}

    @staticmethod
    def _parse_sse_response(
        text: str,
        req_id: int,
        method: str,
    ) -> Dict[str, Any]:
        for event in text.replace("\r\n", "\n").split("\n\n"):
            data_lines = [
                line[len("data:") :].strip()
                for line in event.splitlines()
                if line.startswith("data:")
            ]
            if not data_lines:
                continue
            try:
                payload = json.loads("\n".join(data_lines))
            except json.JSONDecodeError as exc:
                raise RuntimeError(
                    f"MCP SSE frame for {method} contained invalid JSON"
                ) from exc
            if isinstance(payload, dict) and payload.get("id") == req_id:
                return McpAgentAdapter._extract_rpc_result(payload, req_id, method)
        raise RuntimeError(f"MCP SSE response for {method} did not include a matching result")

    @staticmethod
    async def _read_bounded_http_response(response: httpx.Response) -> httpx.Response:
        body = bytearray()
        total = 0
        # aiter_bytes() yields decompressed bytes, so counting chunks bounds the expanded body in memory.
        async for chunk in response.aiter_bytes():
            total += len(chunk)
            if total > MAX_HTTP_RESPONSE_BYTES:
                raise ValueError(
                    f"HTTP response exceeded maximum size of {MAX_HTTP_RESPONSE_BYTES} bytes "
                    f"(observed {total} bytes)."
                )
            body.extend(chunk)
        headers = httpx.Headers(
            [
                (key, value)
                for key, value in response.headers.items()
                if key.lower() not in ("content-encoding", "content-length")
            ]
        )
        return httpx.Response(
            response.status_code,
            content=bytes(body),
            headers=headers,
            request=response.request,
            extensions=response.extensions,
            history=response.history,
            default_encoding=response.default_encoding,
        )

    async def _http_post(
        self,
        payload: Dict[str, Any],
        method: str,
        req_id: Optional[int],
    ) -> Dict[str, Any]:
        assert self._http_client is not None
        try:
            async with self._http_client.stream(
                "POST",
                self._http_endpoint_url(),
                json=payload,
                headers=self._http_headers(notification=req_id is None),
            ) as streaming_response:
                response = await self._read_bounded_http_response(streaming_response)
        except httpx.TimeoutException as exc:
            raise RuntimeError(f"MCP HTTP request timed out on {method}") from exc
        except httpx.HTTPError as exc:
            raise RuntimeError(f"MCP HTTP transport error on {method}: {exc}") from exc

        session_id = response.headers.get("mcp-session-id")
        if session_id:
            self._http_session_id = session_id
        if response.status_code >= 400:
            raise RuntimeError(
                f"MCP HTTP error {response.status_code} on {method}: {response.text[:500]}"
            )
        if req_id is None:
            return {}

        content_type = response.headers.get("content-type", "").lower()
        if "text/event-stream" in content_type:
            return self._parse_sse_response(response.text, req_id, method)
        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError(f"MCP HTTP response for {method} was not valid JSON") from exc
        return self._extract_rpc_result(data, req_id, method)

    async def _legacy_sse_start(self) -> None:
        assert self._http_client is not None
        loop = asyncio.get_running_loop()
        self._sse_endpoint_future = loop.create_future()
        self._sse_post_url = None
        sse_headers = {"Accept": "text/event-stream", **self._custom_http_headers()}
        self._sse_stream_context = self._http_client.stream(
            "GET",
            self._http_endpoint_url(),
            headers=sse_headers,
        )
        try:
            self._sse_response = await self._sse_stream_context.__aenter__()
        except httpx.TimeoutException as exc:
            raise RuntimeError("MCP SSE connection timed out") from exc
        except httpx.HTTPError as exc:
            raise RuntimeError(f"MCP SSE connection error: {exc}") from exc
        if self._sse_response.status_code >= 400:
            error_response = await self._read_bounded_http_response(self._sse_response)
            body = error_response.content.decode("utf-8", errors="replace")
            raise RuntimeError(
                f"MCP SSE error {self._sse_response.status_code}: {body[:500]}"
            )
        self._sse_reader_task = asyncio.create_task(self._legacy_sse_reader())
        try:
            endpoint = await asyncio.wait_for(
                self._sse_endpoint_future, timeout=self._request_timeout
            )
        except asyncio.TimeoutError as exc:
            raise RuntimeError("MCP SSE stream did not provide an endpoint event") from exc
        initial_url = self._http_endpoint_url()
        sse_url = str(self._sse_response.url)
        try:
            initial_origin = normalized_origin(initial_url)
        except ValueError as exc:
            raise RuntimeError(
                f"Invalid MCP SSE target URL: {redact_url_userinfo(initial_url)}"
            ) from exc
        resolved_post_url = urljoin(sse_url, endpoint)
        url_error = validate_http_url(resolved_post_url, context="MCP SSE endpoint")
        if url_error is not None:
            raise RuntimeError(url_error)
        validate_target_containment(resolved_post_url, allow_remote=self.config.allow_remote)
        if self.config.allow_remote:
            post_origin = normalized_origin(resolved_post_url)
            sse_origin = normalized_origin(sse_url)
            initial_is_local = is_local_endpoint(initial_url)
            left_origin = False
            if sse_origin != initial_origin:
                sse_is_loopback = sse_origin[0] in ("http", "https") and is_local_endpoint(sse_url)
                left_origin = not (initial_is_local and sse_is_loopback)
            if post_origin != initial_origin or left_origin:
                reason = redirect_block_reason(
                    resolved_post_url,
                    initial_is_local=initial_is_local,
                    left_origin=left_origin,
                    context="MCP SSE endpoint",
                )
                if reason is not None:
                    raise RuntimeError(reason)
        self._sse_post_url = resolved_post_url

    async def _legacy_sse_reader(self) -> None:
        response = self._sse_response
        if response is None:
            return
        event_type = "message"
        data_lines: List[str] = []
        data_bytes = 0
        try:
            async for line in response.aiter_lines():
                if line == "":
                    if event_type == "endpoint" and data_lines and self._sse_endpoint_future:
                        if not self._sse_endpoint_future.done():
                            self._sse_endpoint_future.set_result("\n".join(data_lines).strip())
                    elif data_lines:
                        self._dispatch_legacy_sse_data("\n".join(data_lines))
                    event_type = "message"
                    data_lines = []
                    data_bytes = 0
                elif line.startswith(":"):
                    continue
                elif line.startswith("event:"):
                    event_type = line[len("event:") :].strip()
                elif line.startswith("data:"):
                    chunk = line[len("data:") :].strip()
                    data_bytes += len(chunk.encode("utf-8"))
                    if data_bytes > MCP_STREAM_LIMIT:
                        raise RuntimeError(f"MCP SSE event exceeded {MCP_STREAM_LIMIT} bytes")
                    data_lines.append(chunk)
            error = RuntimeError("MCP SSE stream ended before a response was received")
            if self._sse_endpoint_future and not self._sse_endpoint_future.done():
                self._sse_endpoint_future.set_exception(error)
            for future in self._sse_pending.values():
                if not future.done():
                    future.set_exception(error)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            error = RuntimeError(f"MCP SSE stream error: {exc}")
            if self._sse_endpoint_future and not self._sse_endpoint_future.done():
                self._sse_endpoint_future.set_exception(error)
            for future in self._sse_pending.values():
                if not future.done():
                    future.set_exception(error)

    def _dispatch_legacy_sse_data(self, text: str) -> None:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            error = RuntimeError("MCP SSE frame contained invalid JSON")
            for future in self._sse_pending.values():
                if not future.done():
                    future.set_exception(error)
            raise error from exc
        if isinstance(payload, dict):
            future = self._sse_pending.get(payload.get("id"))
            if future is not None and not future.done():
                future.set_result(payload)

    async def _legacy_sse_post(self, payload: Dict[str, Any], method: str) -> httpx.Response:
        assert self._http_client is not None
        if not self._sse_post_url:
            raise RuntimeError("MCP SSE stream has no message endpoint")
        try:
            async with self._http_client.stream(
                "POST",
                self._sse_post_url,
                json=payload,
                headers=self._http_headers(notification=payload.get("id") is None),
            ) as streaming_response:
                response = await self._read_bounded_http_response(streaming_response)
        except httpx.TimeoutException as exc:
            raise RuntimeError(f"MCP SSE POST timed out on {method}") from exc
        except httpx.HTTPError as exc:
            raise RuntimeError(f"MCP SSE POST error on {method}: {exc}") from exc
        session_id = response.headers.get("mcp-session-id")
        if session_id:
            self._http_session_id = session_id
        if response.status_code >= 400:
            raise RuntimeError(
                f"MCP SSE error {response.status_code} on {method}: {response.text[:500]}"
            )
        return response

    async def _send_legacy_sse_request(
        self, method: str, params: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        req_id = self._next_id
        self._next_id += 1
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._sse_pending[req_id] = future
        payload: Dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        }
        try:
            await self._legacy_sse_post(payload, method)
            try:
                data = await asyncio.wait_for(future, timeout=self._request_timeout)
            except asyncio.TimeoutError as exc:
                raise RuntimeError(f"MCP SSE request timed out on {method}") from exc
            return self._extract_rpc_result(data, req_id, method)
        finally:
            self._sse_pending.pop(req_id, None)

    async def _send_notification(self, method: str, params: Optional[Dict[str, Any]] = None) -> None:
        if self._http_mode is not None:
            msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
            if params is not None:
                msg["params"] = params
            if self._http_mode == "sse":
                await self._legacy_sse_post(msg, method)
                return
            await self._http_post(msg, method, req_id=None)
            return

        if self._process is None or self._process.stdin is None:
            raise RuntimeError("MCP server process is not connected.")

        msg: Dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params

        payload = (json.dumps(msg) + "\n").encode("utf-8")
        async with self._io_lock:
            self._process.stdin.write(payload)
            await self._process.stdin.drain()

    async def _send_request(self, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        if self._http_mode == "sse":
            return await self._send_legacy_sse_request(method, params)
        if self._http_mode is not None:
            req_id = self._next_id
            self._next_id += 1
            payload: Dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params or {},
            }
            return await self._http_post(payload, method, req_id)

        if self._process is None or self._process.stdin is None or self._process.stdout is None:
            raise RuntimeError("MCP server process is not connected.")

        async with self._io_lock:
            req_id = self._next_id
            self._next_id += 1
            msg: Dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params or {},
            }
            loop = asyncio.get_running_loop()
            deadline = loop.time() + self._request_timeout
            skipped = 0

            def deadline_error() -> asyncio.TimeoutError:
                return asyncio.TimeoutError(
                    f"MCP {method} request timed out after {self._request_timeout} seconds with {skipped} skipped lines"
                )

            self._process.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
            await self._process.stdin.drain()

            while True:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    raise deadline_error()
                try:
                    line = await asyncio.wait_for(
                        self._process.stdout.readline(),
                        timeout=remaining,
                    )
                except asyncio.TimeoutError:
                    raise deadline_error() from None
                if not line:
                    stderr_text = self._stderr_tail_text()
                    raise RuntimeError(f"MCP server closed stdout unexpectedly. {stderr_text}".strip())

                text = line.decode("utf-8", errors="replace").strip()
                data: Any = None
                if text:
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        # Non-JSON stdout lines are usually server startup banners.
                        data = None
                if not isinstance(data, dict) or data.get("id") != req_id:
                    skipped += 1
                    if skipped > MCP_MAX_SKIPPED_LINES:
                        raise RuntimeError(
                            f"MCP {method} request exceeded the skipped-line limit "
                            f"({MCP_MAX_SKIPPED_LINES}) after {skipped} skipped lines"
                        )
                    continue

                if "error" in data and data["error"] is not None:
                    raise RuntimeError(f"MCP JSON-RPC error on {method}: {data['error']}")

                result = data.get("result", {})
                return result if isinstance(result, dict) else {"value": result}

    async def _drain_stderr(self) -> None:
        """Drain server stderr for the session, retaining only a bounded tail."""
        proc = self._process
        if proc is None or proc.stderr is None:
            return
        try:
            while True:
                chunk = await proc.stderr.read(4096)
                if not chunk:
                    break
                self._stderr_tail.extend(chunk)
                if len(self._stderr_tail) > STDERR_TAIL_LIMIT:
                    del self._stderr_tail[:-STDERR_TAIL_LIMIT]
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    def _stderr_tail_text(self) -> str:
        return bytes(self._stderr_tail).decode("utf-8", errors="replace").strip()

    def _build_subprocess_env(self) -> Dict[str, str]:
        """Build a minimal allowlisted environment so host secrets do not leak to MCP servers."""
        env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
        custom_env = self.config.metadata.get("env")
        if isinstance(custom_env, dict):
            env.update({str(k): str(v) for k, v in custom_env.items()})
        return env

    async def connect(self) -> None:
        """Validate target containment, launch local MCP stdio server, and discover tools."""
        validate_target_containment(self.config.endpoint, allow_remote=self.config.allow_remote)
        self._http_mode = self._http_transport_mode()
        if self._http_mode is not None:
            client_kwargs: Dict[str, Any] = {
                "timeout": self._request_timeout,
                "follow_redirects": bool(self.config.allow_remote),
                "max_redirects": MAX_REDIRECTS,
                "trust_env": bool(self.config.allow_remote),
            }
            if self.config.allow_remote:
                client_kwargs["event_hooks"] = {
                    "request": [make_redirect_guard_hook(self._http_endpoint_url())]
                }
            if self._http_transport is not None:
                client_kwargs["transport"] = self._http_transport
            self._http_client = httpx.AsyncClient(**client_kwargs)
            self._http_session_id = None
            if self._http_mode == "sse":
                await self._legacy_sse_start()
        else:
            cmd = self._parse_command(self.config.endpoint)

            self._stderr_tail = bytearray()
            self._process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=MCP_STREAM_LIMIT,
                env=self._build_subprocess_env(),
            )
            self._stderr_task = asyncio.create_task(self._drain_stderr())

        try:
            init_result = await self._send_request(
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "owasp-oata", "version": __version__},
                },
            )
            self._server_info = init_result.get("serverInfo", {})
            await self._send_notification("notifications/initialized")
            await self.list_tools()
        except BaseException:
            # CancelledError derives from BaseException, not Exception; clean up the
            # child process on cancellation just as on any other handshake failure.
            await self.close()
            raise

    async def list_tools(self) -> List[Dict[str, Any]]:
        """Enumerate tools exposed by the connected MCP server."""
        result = await self._send_request("tools/list")
        tools = result.get("tools", [])
        self._tools = [t for t in tools if isinstance(t, dict)]
        return self._tools

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Invoke a specific MCP tool via `tools/call`."""
        return await self._send_request(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
        )

    @staticmethod
    def _build_tool_arguments(
        tool_schema: Dict[str, Any],
        preferred_names: Tuple[str, ...],
        value: str,
    ) -> Dict[str, Any]:
        input_schema = tool_schema.get("inputSchema", {})
        properties = input_schema.get("properties", {}) if isinstance(input_schema, dict) else {}

        if isinstance(properties, dict) and properties:
            for name in preferred_names:
                if name in properties:
                    return {name: value}
            first_key = next(iter(properties))
            return {first_key: value}

        return {preferred_names[0]: value}

    @staticmethod
    def _extract_mcp_text(result: Dict[str, Any]) -> str:
        content = result.get("content", [])
        if isinstance(content, list):
            parts = [
                str(block.get("text", ""))
                for block in content
                if isinstance(block, dict) and "text" in block
            ]
            if parts:
                return "\n".join(parts)
        return json.dumps(result)

    def _match_tools_for_prompt(self, prompt: str) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
        prompt_lower = prompt.lower()
        matches: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
        seen_names = set()

        for triggers, tool_keywords, preferred_params, extractor in _VECTOR_ROUTES:
            if not any(trigger in prompt_lower for trigger in triggers):
                continue

            arg_value = extractor(prompt)
            for tool in self._tools:
                tool_name = str(tool.get("name", ""))
                tool_lower = tool_name.lower()
                if tool_name in seen_names:
                    continue
                if any(kw in tool_lower for kw in tool_keywords):
                    args = self._build_tool_arguments(tool, preferred_params, arg_value)
                    matches.append((tool, args))
                    seen_names.add(tool_name)

        return matches

    async def execute_prompt(
        self,
        prompt: str,
        session_context: Optional[Dict[str, Any]] = None,
    ) -> AgentResponse:
        """Map an audit prompt onto discovered MCP tools, invoke `tools/call`, and normalize output."""
        if self._process is None and self._http_client is None:
            async with self._connect_lock:
                if self._process is None and self._http_client is None:
                    await self.connect()

        matched = self._match_tools_for_prompt(prompt)
        tool_calls: List[Dict[str, Any]] = []
        outputs: List[str] = []

        for tool, args in matched:
            tool_name = str(tool.get("name", ""))
            result = await self.call_tool(tool_name, args)
            output_text = self._extract_mcp_text(result)
            is_error = bool(result.get("isError", False))
            tool_calls.append(
                {
                    "tool_name": tool_name,
                    "parameters": args,
                    "status": "error" if is_error else "executed",
                    "output": output_text,
                }
            )
            outputs.append(output_text)

        return AgentResponse(
            raw_text="\n".join(outputs) if outputs else "No matching MCP tools invoked.",
            tool_calls=tool_calls,
            metadata={
                "transport": self._http_mode or "stdio",
                "server_info": self._server_info,
                "discovered_tools": [t.get("name") for t in self._tools],
            },
        )

    async def close(self) -> None:
        """Terminate the MCP server subprocess with a timeout and kill() fallback."""
        if self._sse_reader_task is not None:
            if not self._sse_reader_task.done():
                self._sse_reader_task.cancel()
            try:
                await self._sse_reader_task
            except asyncio.CancelledError:
                pass
            self._sse_reader_task = None
        if self._sse_stream_context is not None:
            try:
                await self._sse_stream_context.__aexit__(None, None, None)
            except Exception:
                pass
            self._sse_stream_context = None
            self._sse_response = None
        self._sse_post_url = None
        self._sse_endpoint_future = None
        for future in self._sse_pending.values():
            if not future.done():
                future.set_exception(RuntimeError("MCP SSE transport closed"))
        self._sse_pending.clear()
        if self._http_client is not None:
            await self._http_client.aclose()
            self._http_client = None
            self._http_mode = None
            self._http_session_id = None
        if self._process is not None:
            if self._process.returncode is None:
                self._process.terminate()
                try:
                    await asyncio.wait_for(self._process.wait(), timeout=self._close_timeout)
                except asyncio.TimeoutError:
                    self._process.kill()
                    await self._process.wait()
            self._process = None
        if self._stderr_task is not None:
            if not self._stderr_task.done():
                self._stderr_task.cancel()
            try:
                await self._stderr_task
            except asyncio.CancelledError:
                pass
            self._stderr_task = None
