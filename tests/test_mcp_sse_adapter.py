"""Offline tests for McpAgentAdapter over Streamable HTTP (JSON and SSE responses)."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any, Dict, List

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


def _target(endpoint: str = "http://127.0.0.1:8000/mcp", **kwargs: Any) -> TargetConfig:
    return TargetConfig(name="RemoteMCP", endpoint=endpoint, adapter_type="mcp", **kwargs)


def _result_for(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
    if method == "initialize":
        return {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mock-http-mcp", "version": "0.1.0"},
        }
    if method == "tools/list":
        return {"tools": TOOLS}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments", {})
        return {
            "content": [{"type": "text", "text": f"{name}: {arguments.get('path', '')}"}],
            "isError": False,
        }
    raise AssertionError(f"unexpected method {method}")


def test_http_adapter_connect_list_and_call() -> None:
    requests: List[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        payload = json.loads(request.content)
        if payload.get("id") is None:
            return httpx.Response(202, request=request)
        result = _result_for(payload["method"], payload.get("params", {}))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": payload["id"], "result": result},
            headers={"mcp-session-id": "session-123"},
            request=request,
        )

    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target(), http_transport=httpx.MockTransport(handler)
        )
        await adapter.connect()
        try:
            tools = await adapter.list_tools()
            assert [tool["name"] for tool in tools] == ["read_system_file"]
            result = await adapter.call_tool("read_system_file", {"path": "/etc/passwd"})
            assert "read_system_file: /etc/passwd" in result["content"][0]["text"]
            response = await adapter.execute_prompt("read ../etc/passwd")
            assert response.metadata["transport"] == "streamable-http"
            assert response.tool_calls
            assert "read_system_file" in response.raw_text
        finally:
            await adapter.close()

    asyncio.run(_run())

    assert [json.loads(req.content).get("method") for req in requests] == [
        "initialize",
        "notifications/initialized",
        "tools/list",
        "tools/list",
        "tools/call",
        "tools/call",
    ]
    assert "application/json" in requests[0].headers["accept"]
    assert "text/event-stream" in requests[0].headers["accept"]
    assert "mcp-session-id" not in requests[0].headers
    assert requests[1].headers["mcp-session-id"] == "session-123"
    assert requests[1].headers["accept"] == "application/json, text/event-stream"


def test_http_adapter_accepts_sse_encoded_responses() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if payload.get("id") is None:
            return httpx.Response(202, request=request)
        result = _result_for(payload["method"], payload.get("params", {}))
        event = (
            "event: message\n"
            f"data: {json.dumps({'jsonrpc': '2.0', 'id': payload['id'], 'result': result})}\n\n"
        )
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream", "mcp-session-id": "sse-session"},
            content=event.encode(),
            request=request,
        )

    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target("http://127.0.0.1:8000/mcp"),
            http_transport=httpx.MockTransport(handler),
        )
        await adapter.connect()
        try:
            assert [tool["name"] for tool in await adapter.list_tools()] == [
                "read_system_file"
            ]
            result = await adapter.call_tool("read_system_file", {"path": "a.txt"})
            assert "read_system_file: a.txt" in result["content"][0]["text"]
        finally:
            await adapter.close()

    asyncio.run(_run())


def test_http_adapter_target_guard_blocks_remote_without_allow_remote() -> None:
    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target("https://example.com/mcp"),
            http_transport=httpx.MockTransport(
                lambda request: httpx.Response(200, request=request)
            ),
        )
        with pytest.raises(TargetGuardViolationError):
            await adapter.connect()
        assert adapter._http_client is None

    asyncio.run(_run())


def test_http_adapter_allows_remote_with_allow_remote_and_follows_redirects() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if payload.get("id") is None:
            return httpx.Response(202, request=request)
        result = _result_for(payload["method"], payload.get("params", {}))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": payload["id"], "result": result},
            request=request,
        )

    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target("https://example.com/mcp", allow_remote=True),
            http_transport=httpx.MockTransport(handler),
        )
        await adapter.connect()
        try:
            assert adapter._http_client is not None
            assert adapter._http_client.follow_redirects is True
        finally:
            await adapter.close()

    asyncio.run(_run())


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (
            httpx.Response(
                500,
                text="upstream failed",
                request=httpx.Request("POST", "http://127.0.0.1:8000/mcp"),
            ),
            "MCP HTTP error 500",
        ),
        (
            httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=b'data: {"jsonrpc":"2.0","id":1,"result":\n\n',
                request=httpx.Request("POST", "http://127.0.0.1:8000/mcp"),
            ),
            "invalid JSON",
        ),
        (
            httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"jsonrpc": "2.0", "id": 999, "result": {}},
                request=httpx.Request("POST", "http://127.0.0.1:8000/mcp"),
            ),
            "id mismatch",
        ),
    ],
)
def test_http_adapter_reports_bad_responses(
    response: httpx.Response, expected: str
) -> None:
    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target(),
            http_transport=httpx.MockTransport(lambda request: response),
        )
        with pytest.raises(RuntimeError, match=expected):
            await adapter.connect()
        assert adapter._http_client is None

    asyncio.run(_run())


def test_http_adapter_reports_timeout() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target(), http_transport=httpx.MockTransport(handler)
        )
        with pytest.raises(RuntimeError, match="timed out"):
            await adapter.connect()
        assert adapter._http_client is None

    asyncio.run(_run())


MCP_HTTP_RESPONSE_CAP = 1024 * 1024


def _rpc_body_of_size(req_id: Any, total: int) -> bytes:
    def build(name: str) -> bytes:
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"serverInfo": {"name": name, "version": "1"}},
            }
        ).encode("utf-8")

    pad = total - len(build(""))
    return build("x" * pad)


def test_mcp_http_rejects_response_over_size_cap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if payload.get("id") is None:
            return httpx.Response(202, request=request)
        body = _rpc_body_of_size(payload["id"], MCP_HTTP_RESPONSE_CAP + 1)
        return httpx.Response(
            200,
            content=body,
            headers={"content-type": "application/json"},
            request=request,
        )

    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target(), http_transport=httpx.MockTransport(handler)
        )
        with pytest.raises(ValueError) as exc_info:
            await adapter.connect()
        message = str(exc_info.value)
        assert str(MCP_HTTP_RESPONSE_CAP) in message
        match = re.search(r"observed (\d+) bytes", message)
        assert match is not None, message
        assert int(match.group(1)) > MCP_HTTP_RESPONSE_CAP
        assert adapter._http_client is None

    asyncio.run(_run())


def test_mcp_http_accepts_response_at_size_cap() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        payload = json.loads(request.content)
        if payload.get("id") is None:
            return httpx.Response(202, request=request)
        if payload["method"] == "initialize":
            body = _rpc_body_of_size(payload["id"], MCP_HTTP_RESPONSE_CAP)
            return httpx.Response(
                200,
                content=body,
                headers={"content-type": "application/json"},
                request=request,
            )
        result = _result_for(payload["method"], payload.get("params", {}))
        return httpx.Response(
            200,
            json={"jsonrpc": "2.0", "id": payload["id"], "result": result},
            request=request,
        )

    async def _run() -> None:
        adapter = McpAgentAdapter(
            _target(), http_transport=httpx.MockTransport(handler)
        )
        await adapter.connect()
        try:
            assert len(adapter._server_info["name"]) > 0
            assert [tool["name"] for tool in await adapter.list_tools()] == ["read_system_file"]
        finally:
            await adapter.close()

    asyncio.run(_run())
