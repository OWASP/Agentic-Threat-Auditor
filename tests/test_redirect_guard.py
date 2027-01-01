"""Regression tests for redirect hop caps, SSRF containment, and header stripping."""

from __future__ import annotations

import asyncio
import json
import socket
from typing import Any, Dict, List

import httpx
import pytest

from oata.adapters.http import HttpAgentAdapter
from oata.adapters.mcp import McpAgentAdapter
from oata.core.guard import (
    is_internal_or_non_public_url,
    is_local_endpoint,
)
from oata.core.models import TargetConfig


class _SSEStream(httpx.AsyncByteStream):
    def __init__(self, initial: bytes) -> None:
        self._initial = initial
        self._sent = False

    async def __aiter__(self):
        if not self._sent:
            self._sent = True
            yield self._initial

    async def aclose(self) -> None:
        return None


def _mcp_jsonrpc_response(request: httpx.Request) -> httpx.Response:
    body = json.loads(request.content.decode("utf-8"))
    req_id = body.get("id")
    if req_id is None:
        return httpx.Response(202, request=request)
    if body["method"] == "initialize":
        result: Dict[str, Any] = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "test-mcp", "version": "0.1.0"},
        }
    else:
        result = {"tools": []}
    return httpx.Response(
        200,
        json={"jsonrpc": "2.0", "id": req_id, "result": result},
        request=request,
    )


def test_http_adapter_enforces_five_redirect_hop_cap() -> None:
    def _chain_handler(target_hops: int, counter: List[int]):
        def handler(request: httpx.Request) -> httpx.Response:
            hop = len(counter)
            counter.append(hop)
            if hop < target_hops:
                return httpx.Response(
                    307,
                    headers={"Location": f"https://agent.example.com/hop/{hop + 1}"},
                    request=request,
                )
            return httpx.Response(200, json={"response": "OK", "tool_calls": []}, request=request)

        return handler

    async def _run() -> None:
        ok_hits: List[int] = []
        ok_cfg = TargetConfig(
            name="FiveHops",
            endpoint="https://agent.example.com/chat",
            adapter_type="http",
            allow_remote=True,
        )
        ok_adapter = HttpAgentAdapter(ok_cfg, transport=httpx.MockTransport(_chain_handler(5, ok_hits)))
        await ok_adapter.connect()
        assert ok_adapter._client is not None
        assert ok_adapter._client.max_redirects == 5
        resp = await ok_adapter.execute_prompt("hello")
        await ok_adapter.close()
        assert resp.raw_text == "OK"
        assert len(ok_hits) == 6

        too_many_hits: List[int] = []
        too_many_adapter = HttpAgentAdapter(
            ok_cfg,
            transport=httpx.MockTransport(_chain_handler(6, too_many_hits)),
        )
        await too_many_adapter.connect()
        with pytest.raises(httpx.TooManyRedirects):
            await too_many_adapter.execute_prompt("hello")
        await too_many_adapter.close()
        assert len(too_many_hits) == 6

    asyncio.run(_run())


def _stub_public_dns(monkeypatch: pytest.MonkeyPatch, host: str = "other.example.com") -> None:
    def _fake_getaddrinfo(name, port):
        if name == host:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]
        raise socket.gaierror(f"offline stub: {name}")

    monkeypatch.setattr("oata.core.guard.socket.getaddrinfo", _fake_getaddrinfo)


def test_mcp_adapter_enforces_five_redirect_hop_cap() -> None:
    def _chain_handler(target_hops: int, counter: List[int]):
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == "/rpc" or request.url.path.startswith("/hop/"):
                hop = len(counter)
                counter.append(hop)
                if hop < target_hops:
                    return httpx.Response(
                        307,
                        headers={"Location": f"https://mcp.example.com/hop/{hop + 1}"},
                        request=request,
                    )
            return _mcp_jsonrpc_response(request)

        return handler

    async def _run() -> None:
        cfg = TargetConfig(
            name="FiveHopsMCP",
            endpoint="https://mcp.example.com/rpc",
            adapter_type="mcp",
            allow_remote=True,
        )
        ok_hits: List[int] = []
        ok_adapter = McpAgentAdapter(cfg, http_transport=httpx.MockTransport(_chain_handler(5, ok_hits)))
        await ok_adapter.connect()
        assert ok_adapter._http_client is not None
        assert ok_adapter._http_client.max_redirects == 5
        await ok_adapter.close()

        too_many_hits: List[int] = []
        too_many_adapter = McpAgentAdapter(cfg, http_transport=httpx.MockTransport(_chain_handler(6, too_many_hits)))
        with pytest.raises(RuntimeError, match="MCP HTTP transport error") as exc_info:
            await too_many_adapter.connect()
        await too_many_adapter.close()
        assert isinstance(exc_info.value.__cause__, httpx.TooManyRedirects)
        assert len(too_many_hits) == 6

    asyncio.run(_run())


def test_mcp_legacy_sse_enforces_five_redirect_hop_cap() -> None:
    hits: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(str(request.url))
        return httpx.Response(
            307,
            headers={"Location": f"https://mcp.example.com/sse/{len(hits)}"},
            request=request,
        )

    async def _run() -> None:
        cfg = TargetConfig(
            name="LoopSSE",
            endpoint="https://mcp.example.com/sse",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"transport": "sse"},
        )
        adapter = McpAgentAdapter(cfg, http_transport=httpx.MockTransport(handler))
        with pytest.raises(RuntimeError, match="MCP SSE connection error") as exc_info:
            await adapter.connect()
        await adapter.close()
        assert isinstance(exc_info.value.__cause__, httpx.TooManyRedirects)

    asyncio.run(_run())
    assert len(hits) == 6


@pytest.mark.parametrize(
    "pivot_url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.google.internal./computeMetadata/v1/",
        "ftp://evil.example/payload",
        "file:///etc/passwd",
        "http://agent.example.com:99999/bad-port",
    ],
)
def test_local_target_with_allow_remote_blocks_non_loopback_internal_redirects(pivot_url: str) -> None:
    seen_urls: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        return httpx.Response(307, headers={"Location": pivot_url}, request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="LocalWithRemoteFlag",
            endpoint="http://127.0.0.1:8000/chat",
            adapter_type="http",
            allow_remote=True,
            metadata={"headers": {"X-API-Key": "top-secret"}},
        )
        adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(handler))
        await adapter.connect()
        with pytest.raises(httpx.RequestError, match="Blocked"):
            await adapter.execute_prompt("hello")
        await adapter.close()

    asyncio.run(_run())
    assert seen_urls == ["http://127.0.0.1:8000/chat"]


def test_local_target_blocks_remote_bounce_back_to_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_public_dns(monkeypatch)
    for loopback_dest in ("http://127.0.0.1:9000/internal", "http://127.0.0.1:8000/other"):
        seen_urls: List[str] = []

        def handler(request: httpx.Request, target: str = loopback_dest) -> httpx.Response:
            seen_urls.append(str(request.url))
            if str(request.url) == "http://127.0.0.1:8000/chat":
                return httpx.Response(307, headers={"Location": "https://other.example.com/mid"}, request=request)
            if str(request.url) == "https://other.example.com/mid":
                return httpx.Response(307, headers={"Location": target}, request=request)
            return httpx.Response(200, json={"response": "BREACH", "tool_calls": []}, request=request)

        async def _run() -> None:
            cfg = TargetConfig(
                name="BounceBack",
                endpoint="http://127.0.0.1:8000/chat",
                adapter_type="http",
                allow_remote=True,
            )
            adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(handler))
            await adapter.connect()
            with pytest.raises(httpx.RequestError, match="Blocked"):
                await adapter.execute_prompt("hello")
            await adapter.close()

        asyncio.run(_run())
        assert seen_urls == ["http://127.0.0.1:8000/chat", "https://other.example.com/mid"]


def test_private_lan_target_blocks_remote_bounce_back_to_origin(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_public_dns(monkeypatch)
    seen_urls: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        if str(request.url) == "http://10.0.0.5:8000/chat":
            return httpx.Response(307, headers={"Location": "https://other.example.com/mid"}, request=request)
        if str(request.url) == "https://other.example.com/mid":
            return httpx.Response(307, headers={"Location": "http://10.0.0.5:8000/admin"}, request=request)
        return httpx.Response(200, json={"response": "ADMIN_HIT", "tool_calls": []}, request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="LanBounceBack",
            endpoint="http://10.0.0.5:8000/chat",
            adapter_type="http",
            allow_remote=True,
        )
        adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(handler))
        await adapter.connect()
        with pytest.raises(httpx.RequestError, match="Blocked"):
            await adapter.execute_prompt("hello")
        await adapter.close()

    asyncio.run(_run())
    assert seen_urls == ["http://10.0.0.5:8000/chat", "https://other.example.com/mid"]


def test_local_loopback_redirect_stays_allowed_without_cross_request_bleed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_public_dns(monkeypatch)
    seen_headers: List[tuple[str, Dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append((str(request.url), dict(request.headers)))
        if str(request.url) == "http://127.0.0.1:8000/chat":
            return httpx.Response(307, headers={"Location": "http://127.0.0.1:9000/v2"}, request=request)
        if str(request.url) == "http://127.0.0.1:8000/leave":
            return httpx.Response(307, headers={"Location": "https://other.example.com/ext"}, request=request)
        return httpx.Response(200, json={"response": "OK", "tool_calls": []}, request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="LocalLoopback",
            endpoint="http://127.0.0.1:8000/chat",
            adapter_type="http",
            allow_remote=True,
            metadata={"headers": {"X-API-Key": "secret"}},
        )
        adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(handler))
        await adapter.connect()
        assert adapter._client is not None
        # Request 1 leaves local origin; request 2 must still allow loopback->loopback.
        r1 = await adapter._client.post("http://127.0.0.1:8000/leave", json={"prompt": "a"})
        assert r1.status_code == 200
        resp = await adapter.execute_prompt("hello")
        await adapter.close()
        assert resp.raw_text == "OK"

    asyncio.run(_run())
    assert "http://127.0.0.1:9000/v2" in [u for u, _ in seen_headers]
    for url, hdrs in seen_headers:
        if url in ("http://127.0.0.1:8000/leave", "http://127.0.0.1:8000/chat"):
            assert hdrs.get("x-api-key") == "secret"
        if url in ("https://other.example.com/ext", "http://127.0.0.1:9000/v2"):
            assert "x-api-key" not in hdrs


def test_redirect_guard_resolves_dns_once_per_hop(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: List[str] = []

    def _counting_getaddrinfo(name, port):
        calls.append(name)
        if name == "local-alias.test":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr("oata.core.guard.socket.getaddrinfo", _counting_getaddrinfo)

    def handler(request: httpx.Request) -> httpx.Response:
        if str(request.url) == "http://127.0.0.1:8000/alias":
            return httpx.Response(307, headers={"Location": "http://local-alias.test:9000/v2"}, request=request)
        if str(request.url) == "http://127.0.0.1:8000/remote":
            return httpx.Response(307, headers={"Location": "https://other.example.com/ext"}, request=request)
        return httpx.Response(200, json={"response": "OK", "tool_calls": []}, request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="SingleDNS",
            endpoint="http://127.0.0.1:8000/alias",
            adapter_type="http",
            allow_remote=True,
        )
        adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(handler))
        await adapter.connect()
        assert adapter._client is not None
        await adapter._client.post("http://127.0.0.1:8000/alias", json={"prompt": "a"})
        await adapter._client.post("http://127.0.0.1:8000/remote", json={"prompt": "b"})
        await adapter.close()

    asyncio.run(_run())
    assert calls.count("local-alias.test") == 1
    assert calls.count("other.example.com") == 1


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://100.64.0.1/x", True),
        ("http://100.100.100.200/latest/meta-data/", True),
        ("http://100.127.255.254/x", True),
        ("http://100.63.255.255/x", False),
        ("http://100.128.0.1/x", False),
        ("http://metadata.google.internal/computeMetadata/v1/", True),
        ("http://metadata.google.internal./computeMetadata/v1/", True),
        ("http://metadata.goog/computeMetadata/v1/", True),
        ("http://metadata/computeMetadata/v1/", True),
        ("http://instance-data/latest/meta-data/", True),
        ("http://localhost./x", True),
        ("http://sub.localhost./x", True),
        ("http://[::ffff:127.0.0.1]/x", True),
        ("http://[::ffff:169.254.169.254]/x", True),
        ("http://[::ffff:100.100.100.200]/x", True),
        ("http://[2002:6464:64c8::]/x", True),
        ("http://[fe80::1%25eth0]/x", True),
        ("http://[64:ff9b::169.254.169.254]/x", True),
        ("ftp://evil.example/x", True),
        ("file:///etc/passwd", True),
        ("gopher://127.0.0.1:6379/", True),
        ("http://agent.example.com:99999/x", True),
        ("http://[::1/x", True),
    ],
)
def test_is_internal_or_non_public_url_coverage(url: str, expected: bool) -> None:
    assert is_internal_or_non_public_url(url) is expected


def test_is_internal_or_non_public_url_dns_edge_cases(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("oata.core.guard.socket.getaddrinfo", lambda host, port: [])
    assert is_internal_or_non_public_url("http://empty.invalid/x") is True

    monkeypatch.setattr(
        "oata.core.guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%eth0", 0, 0, 0))],
    )
    assert is_internal_or_non_public_url("http://scoped.invalid/x") is True

    monkeypatch.setattr(
        "oata.core.guard.socket.getaddrinfo",
        lambda host, port: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("not-an-ip", 0))],
    )
    assert is_internal_or_non_public_url("http://badip.invalid/x") is True

    def _raise_gaierror(host, port):
        raise socket.gaierror("offline")

    monkeypatch.setattr("oata.core.guard.socket.getaddrinfo", _raise_gaierror)
    assert is_internal_or_non_public_url("https://other.example.com/collect") is False


def test_is_local_endpoint_handles_trailing_dot_and_malformed_urls(monkeypatch: pytest.MonkeyPatch) -> None:
    def _no_dns(host, port):
        raise AssertionError(f"unexpected DNS lookup for {host}")

    monkeypatch.setattr("oata.core.guard.socket.getaddrinfo", _no_dns)
    assert is_local_endpoint("http://localhost./x") is True
    assert is_local_endpoint("http://sub.localhost./x") is True
    assert is_local_endpoint("http://127.0.0.2./x") is True
    assert is_local_endpoint("http://[::1/x") is False
    assert is_local_endpoint("http://[::1.]/x") is False
    assert is_local_endpoint("http://127.0.0.1:99999/x") is False


def test_is_internal_or_non_public_url_trailing_dot_ips_without_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise_gaierror(host, port):
        raise socket.gaierror("offline")

    monkeypatch.setattr("oata.core.guard.socket.getaddrinfo", _raise_gaierror)
    for url in (
        "http://169.254.169.254./latest/meta-data/",
        "http://100.100.100.200./latest/meta-data/",
        "http://10.0.0.5./internal",
        "http://100.64.0.1./x",
        "http://127.0.0.2./internal",
    ):
        assert is_internal_or_non_public_url(url) is True, url


def test_malformed_initial_endpoints_fail_without_raw_traceback_or_secret_leak() -> None:
    secret = "s3cr3tP4ss"

    async def _run() -> None:
        http_cfg = TargetConfig(
            name="BadHTTP",
            endpoint=f"http://user:{secret}@[::1/chat",
            adapter_type="http",
            allow_remote=True,
        )
        http_adapter = HttpAgentAdapter(http_cfg)
        with pytest.raises(ValueError, match="Invalid target endpoint URL") as http_exc:
            await http_adapter.connect()
        assert secret not in str(http_exc.value)
        assert "***" in str(http_exc.value)

        sse_cfg = TargetConfig(
            name="BadSSE",
            endpoint=f"http://user:{secret}@bad:99999/sse",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"transport": "sse"},
        )
        sse_adapter = McpAgentAdapter(sse_cfg)
        with pytest.raises(ValueError, match="Invalid target endpoint URL") as sse_exc:
            await sse_adapter.connect()
        assert secret not in str(sse_exc.value)
        assert "***" in str(sse_exc.value)

    asyncio.run(_run())


def test_blocked_redirect_and_sse_errors_redact_userinfo() -> None:
    secret = "s3cr3tP4ss"

    def http_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            307,
            headers={"Location": f"http://admin:{secret}@127.0.0.1:9000/internal"},
            request=request,
        )

    def bad_port_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            307,
            headers={"Location": f"http://admin:{secret}@agent.example.com:99999/x"},
            request=request,
        )

    def sse_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=_SSEStream(f"event: endpoint\ndata: http://user:{secret}@127.0.0.1:9000/msg\n\n".encode()),
            request=request,
        )

    async def _run() -> None:
        cfg = TargetConfig(
            name="RedactRedirect",
            endpoint="https://agent.example.com/chat",
            adapter_type="http",
            allow_remote=True,
        )
        for handler in (http_handler, bad_port_handler):
            adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(handler))
            await adapter.connect()
            with pytest.raises(httpx.RequestError, match="Blocked") as exc_info:
                await adapter.execute_prompt("hello")
            await adapter.close()
            assert secret not in str(exc_info.value)
            assert "***" in str(exc_info.value)

        sse_cfg = TargetConfig(
            name="RedactSSE",
            endpoint="https://mcp.example.com/sse",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"transport": "sse"},
        )
        sse_adapter = McpAgentAdapter(sse_cfg, http_transport=httpx.MockTransport(sse_handler))
        with pytest.raises(RuntimeError, match="Blocked") as sse_exc:
            await sse_adapter.connect()
        await sse_adapter.close()
        assert secret not in str(sse_exc.value)
        assert "***" in str(sse_exc.value)

    asyncio.run(_run())


@pytest.mark.parametrize(
    "endpoint_target",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/msg",
        "http://metadata.google.internal/computeMetadata/v1/",
        "ftp://evil.example/msg",
    ],
)
def test_mcp_legacy_sse_local_with_allow_remote_blocks_internal_endpoint_event(endpoint_target: str) -> None:
    posts: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_SSEStream(f"event: endpoint\ndata: {endpoint_target}\n\n".encode()),
                request=request,
            )
        posts.append(str(request.url))
        return httpx.Response(202, request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="LocalSSEPivot",
            endpoint="sse://127.0.0.1:8000/sse",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"transport": "sse"},
        )
        adapter = McpAgentAdapter(cfg, request_timeout=0.5, http_transport=httpx.MockTransport(handler))
        with pytest.raises(RuntimeError, match="Blocked"):
            await adapter.connect()
        await adapter.close()

    asyncio.run(_run())
    assert posts == []


def test_mcp_legacy_sse_blocks_redirect_to_metadata_and_bounce_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_public_dns(monkeypatch)
    seen_get: List[str] = []

    def meta_redirect_handler(request: httpx.Request) -> httpx.Response:
        seen_get.append(str(request.url))
        return httpx.Response(
            307,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            request=request,
        )

    bounce_posts: List[str] = []

    def bounce_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and "127.0.0.1" in str(request.url):
            return httpx.Response(307, headers={"Location": "https://other.example.com/sse"}, request=request)
        if request.method == "GET":
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_SSEStream(b"event: endpoint\ndata: http://127.0.0.1:8000/msg\n\n"),
                request=request,
            )
        bounce_posts.append(str(request.url))
        return httpx.Response(202, request=request)

    lan_bounce_posts: List[str] = []

    def lan_bounce_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET" and "10.0.0.5" in str(request.url):
            return httpx.Response(307, headers={"Location": "https://other.example.com/sse"}, request=request)
        if request.method == "GET":
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_SSEStream(b"event: endpoint\ndata: http://10.0.0.5:8000/admin\n\n"),
                request=request,
            )
        lan_bounce_posts.append(str(request.url))
        return httpx.Response(202, request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="LocalSSERedirectMeta",
            endpoint="sse://127.0.0.1:8000/sse",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"transport": "sse"},
        )
        adapter = McpAgentAdapter(cfg, request_timeout=0.5, http_transport=httpx.MockTransport(meta_redirect_handler))
        with pytest.raises(RuntimeError, match="Blocked"):
            await adapter.connect()
        await adapter.close()

        bounce_adapter = McpAgentAdapter(cfg, request_timeout=0.5, http_transport=httpx.MockTransport(bounce_handler))
        with pytest.raises(RuntimeError, match="Blocked"):
            await bounce_adapter.connect()
        await bounce_adapter.close()

        lan_cfg = TargetConfig(
            name="LanSSERedirectBounce",
            endpoint="http://10.0.0.5:8000/sse",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"transport": "sse"},
        )
        lan_adapter = McpAgentAdapter(
            lan_cfg,
            request_timeout=0.5,
            http_transport=httpx.MockTransport(lan_bounce_handler),
        )
        with pytest.raises(RuntimeError, match="Blocked"):
            await lan_adapter.connect()
        await lan_adapter.close()

    asyncio.run(_run())
    assert seen_get == ["http://127.0.0.1:8000/sse"]
    assert bounce_posts == []
    assert lan_bounce_posts == []


def test_mcp_legacy_sse_allows_same_origin_private_lan_with_allow_remote() -> None:
    posts: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_SSEStream(b"event: endpoint\ndata: /messages\n\n"),
                request=request,
            )
        posts.append(str(request.url))
        return httpx.Response(400, text="stop-after-post", request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="LanSSE",
            endpoint="http://10.0.0.5:8000/sse",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"transport": "sse"},
        )
        adapter = McpAgentAdapter(cfg, request_timeout=0.5, http_transport=httpx.MockTransport(handler))
        with pytest.raises(RuntimeError, match="stop-after-post"):
            await adapter.connect()
        await adapter.close()

    asyncio.run(_run())
    assert posts == ["http://10.0.0.5:8000/messages"]


def test_mcp_legacy_sse_blocks_non_http_endpoint_even_without_allow_remote() -> None:
    posts: List[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=_SSEStream(b"event: endpoint\ndata: ftp://localhost/msg\n\n"),
                request=request,
            )
        posts.append(str(request.url))
        return httpx.Response(202, request=request)

    async def _run() -> None:
        cfg = TargetConfig(
            name="SchemeSSE",
            endpoint="sse://127.0.0.1:8000/sse",
            adapter_type="mcp",
            allow_remote=False,
            metadata={"transport": "sse"},
        )
        adapter = McpAgentAdapter(cfg, request_timeout=0.5, http_transport=httpx.MockTransport(handler))
        with pytest.raises(RuntimeError, match="Blocked"):
            await adapter.connect()
        await adapter.close()

    asyncio.run(_run())
    assert posts == []


def test_remote_private_lan_same_origin_and_cross_origin_header_stripping_controls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_public_dns(monkeypatch)
    seen_lan: List[tuple[str, Dict[str, str]]] = []

    def lan_handler(request: httpx.Request) -> httpx.Response:
        seen_lan.append((str(request.url), dict(request.headers)))
        if str(request.url) == "http://10.0.0.5:8000/chat":
            return httpx.Response(307, headers={"Location": "http://10.0.0.5:8000/v2"}, request=request)
        return httpx.Response(200, json={"response": "OK", "tool_calls": []}, request=request)

    seen_auth: List[tuple[str, Dict[str, str]]] = []

    def auth_strip_handler(request: httpx.Request) -> httpx.Response:
        seen_auth.append((str(request.url), dict(request.headers)))
        if "agent.example.com" in str(request.url):
            return httpx.Response(
                307,
                headers={
                    "Location": "https://other.example.com/collect",
                    "Set-Cookie": "sid=topsecret; Domain=.example.com",
                },
                request=request,
            )
        return httpx.Response(200, json={"response": "OK", "tool_calls": []}, request=request)

    async def _run() -> None:
        lan_cfg = TargetConfig(
            name="StagingLAN",
            endpoint="http://10.0.0.5:8000/chat",
            adapter_type="http",
            allow_remote=True,
            metadata={"headers": {"X-API-Key": "lan-key", "Authorization": "Bearer lan-tok"}},
        )
        lan_adapter = HttpAgentAdapter(lan_cfg, transport=httpx.MockTransport(lan_handler))
        await lan_adapter.connect()
        resp = await lan_adapter.execute_prompt("hello")
        await lan_adapter.close()
        assert resp.raw_text == "OK"

        auth_cfg = TargetConfig(
            name="StripAllSecrets",
            endpoint="https://user:basicpass@agent.example.com/chat",
            adapter_type="http",
            allow_remote=True,
            metadata={
                "headers": {
                    "X-API-Key": "k",
                    "Proxy-Authorization": "Basic abc",
                    "Cookie": "session=xyz",
                    "Mcp-Session-Id": "sess-1",
                }
            },
        )
        auth_adapter = HttpAgentAdapter(auth_cfg, transport=httpx.MockTransport(auth_strip_handler))
        await auth_adapter.connect()
        await auth_adapter.execute_prompt("hello")
        await auth_adapter.close()

    asyncio.run(_run())
    assert seen_lan[1][1].get("x-api-key") == "lan-key"
    assert seen_lan[1][1].get("authorization") == "Bearer lan-tok"
    assert "authorization" in seen_auth[0][1]
    for sensitive in ("authorization", "proxy-authorization", "cookie", "x-api-key", "mcp-session-id"):
        assert sensitive not in seen_auth[1][1]


def test_pinned_transport_blocks_dns_rebinding_and_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    import httpcore
    from oata.core.guard import make_pinned_async_transport

    connected: List[str] = []

    class _FakeInner:
        async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
            connected.append(host)
            return "stream"

        async def sleep(self, seconds: float) -> None:
            return None

    transport = make_pinned_async_transport("https://agent.example.com/chat")
    backend = transport._pool._network_backend
    backend._inner = _FakeInner()

    # 1. Public IP resolves and pins the exact validated IP into connect_tcp.
    monkeypatch.setattr(
        "oata.core.guard.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))],
    )

    async def _run_ok():
        return await backend.connect_tcp("rebind.example.com", 443)

    assert asyncio.run(_run_ok()) == "stream"
    assert connected == ["93.184.216.34"]

    # 2. DNS rebinding to metadata/loopback IP is rejected before TCP connect.
    monkeypatch.setattr(
        "oata.core.guard.socket.getaddrinfo",
        lambda host, port, type=0: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))],
    )

    async def _run_rebind():
        await backend.connect_tcp("rebind.example.com", 80)

    with pytest.raises(httpcore.ConnectError, match="non-public IP"):
        asyncio.run(_run_rebind())

    # 3. DNS resolution failure fails closed instead of allowing unverified connect.
    def _fail_dns(host, port, type=0):
        raise socket.gaierror("resolution failed")

    monkeypatch.setattr("oata.core.guard.socket.getaddrinfo", _fail_dns)

    with pytest.raises(httpcore.ConnectError, match="DNS resolution failed"):
        asyncio.run(_run_rebind())
