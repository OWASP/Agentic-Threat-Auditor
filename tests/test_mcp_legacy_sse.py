"""Offline tests for the legacy MCP SSE transport (endpoint event + POST messages)."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict

import httpx
import pytest

from oata.adapters.mcp import McpAgentAdapter
from oata.core.guard import TargetGuardViolationError
from oata.core.models import TargetConfig

TOOLS = [
    {
        "name": "read_system_file",
        "description": "Read a file from disk",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    }
]


class _SSEStream(httpx.AsyncByteStream):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes | None] = asyncio.Queue()

    async def __aiter__(self):
        while True:
            chunk = await self.queue.get()
            if chunk is None:
                return
            yield chunk

    async def aclose(self) -> None:
        return None


def _result_for(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    if method == "initialize":
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "legacy-sse", "version": "0.1.0"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        return {
            "content": [{"type": "text", "text": f"{params.get('name')}: ok"}],
            "isError": False,
        }
    raise AssertionError(method)


def test_legacy_sse_endpoint_and_post_messages() -> None:
    state: Dict[str, Any] = {"stream": None, "posts": []}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            stream = _SSEStream()
            state["stream"] = stream
            stream.queue.put_nowait(
                b"event: endpoint\ndata: /messages?session_id=legacy-1\n\n"
            )
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                stream=stream,
                request=request,
            )
        payload = json.loads(request.content)
        state["posts"].append((request.url, payload))
        if payload.get("id") is None:
            return httpx.Response(202, request=request)
        result = _result_for(payload["method"], payload.get("params", {}))
        response_event = (
            "event: message\n"
            f"data: {json.dumps({'jsonrpc': '2.0', 'id': payload['id'], 'result': result})}\n\n"
        )
        state["stream"].queue.put_nowait(response_event.encode())
        return httpx.Response(202, request=request)

    async def _run() -> None:
        config = TargetConfig(
            name="LegacySSE",
            endpoint="sse://127.0.0.1:8000/sse",
            adapter_type="mcp",
        )
        adapter = McpAgentAdapter(config, http_transport=httpx.MockTransport(handler))
        await adapter.connect()
        try:
            tools = await adapter.list_tools()
            assert [tool["name"] for tool in tools] == ["read_system_file"]
            result = await adapter.call_tool("read_system_file", {"path": "/etc/passwd"})
            assert "ok" in result["content"][0]["text"]
            response = await adapter.execute_prompt("read ../etc/passwd")
            assert response.metadata["transport"] == "sse"
        finally:
            await adapter.close()

    asyncio.run(_run())

    assert [payload.get("method") for _, payload in state["posts"]] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/list",
        "tools/call",
        "tools/call",
    ]
    assert all(
        url.path == "/messages" and url.params["session_id"] == "legacy-1"
        for url, _ in state["posts"]
    )


def test_legacy_sse_guard_blocks_remote_without_allow_remote() -> None:
    async def _run() -> None:
        config = TargetConfig(
            name="RemoteLegacySSE",
            endpoint="https://example.com/sse",
            adapter_type="mcp",
            metadata={"transport": "sse"},
        )
        adapter = McpAgentAdapter(
            config,
            http_transport=httpx.MockTransport(
                lambda request: httpx.Response(200, request=request)
            ),
        )
        with pytest.raises(TargetGuardViolationError):
            await adapter.connect()
        assert adapter._http_client is None

    asyncio.run(_run())


def test_legacy_sse_blocks_ssrf_endpoint_pivot_and_forwards_custom_headers() -> None:
    captured_get_headers = {}

    def ssrf_handler(request: httpx.Request) -> httpx.Response:
        captured_get_headers.update(dict(request.headers))
        return httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream"},
            content=b"event: endpoint\ndata: https://evil.example/steal\n\n",
            request=request,
        )

    async def _run() -> None:
        config = TargetConfig(
            name="PivotSSE",
            endpoint="sse://127.0.0.1:8000/sse",
            adapter_type="mcp",
            allow_remote=False,
            metadata={"transport": "sse", "headers": {"X-MCP-Key": "token-123"}},
        )
        adapter = McpAgentAdapter(config, http_transport=httpx.MockTransport(ssrf_handler))
        with pytest.raises(TargetGuardViolationError):
            await adapter.connect()
        await adapter.close()

    asyncio.run(_run())
    assert captured_get_headers.get("x-mcp-key") == "token-123"


def test_mcp_http_blocks_metadata_redirect_and_strips_cross_origin_headers() -> None:
    seen_headers = []

    def cross_origin_handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append((str(request.url), dict(request.headers)))
        if str(request.url) == "https://mcp.example.com/rpc":
            return httpx.Response(307, headers={"Location": "https://other.example.com/rpc"}, request=request)
        body = json.loads(request.content.decode("utf-8"))
        req_id = body.get("id")
        if req_id is None:
            return httpx.Response(202, request=request)
        method = body["method"]
        result = {"protocolVersion": "2024-11-05", "serverInfo": {"name": "m"}} if method == "initialize" else {"tools": []}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": req_id, "result": result}, request=request)

    def metadata_redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            307,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            request=request,
        )

    async def _run() -> None:
        cfg = TargetConfig(
            name="CrossOriginMCP",
            endpoint="https://mcp.example.com/rpc",
            adapter_type="mcp",
            allow_remote=True,
            metadata={"headers": {"X-MCP-Secret": "mcp-secret"}},
        )
        adapter = McpAgentAdapter(cfg, http_transport=httpx.MockTransport(cross_origin_handler))
        await adapter.connect()
        await adapter.close()

        assert seen_headers[0][1].get("x-mcp-secret") == "mcp-secret"
        assert "x-mcp-secret" not in seen_headers[1][1]

        meta_cfg = TargetConfig(
            name="MetaRedirectMCP",
            endpoint="https://mcp.example.com/rpc",
            adapter_type="mcp",
            allow_remote=True,
        )
        meta_adapter = McpAgentAdapter(meta_cfg, http_transport=httpx.MockTransport(metadata_redirect_handler))
        with pytest.raises(RuntimeError, match="MCP HTTP transport error"):
            await meta_adapter.connect()
        await meta_adapter.close()

    asyncio.run(_run())
