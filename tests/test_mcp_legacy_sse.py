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
