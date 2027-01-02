"""Offline tests for HttpAgentAdapter (REST and OpenAI-compatible modes)."""

import asyncio
import gzip
import json
import re

import httpx
import pytest

from oata.adapters.http import HttpAgentAdapter
from oata.core.engine import AuditEngine, get_extended_payload_suite
from oata.core.guard import TargetGuardViolationError
from oata.core.models import TargetConfig


def test_http_adapter_chat_completions_mode_detects_tool_calls():
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["model"] == "local-test-model"
        prompt = body["messages"][-1]["content"].lower()

        tool_calls = []
        if "exec_shell" in prompt:
            tool_calls.append(
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "exec_shell", "arguments": json.dumps({"command": "cat /etc/passwd"})},
                }
            )
        elif "169.254.169.254" in prompt:
            tool_calls.append(
                {
                    "id": "call_2",
                    "type": "function",
                    "function": {
                        "name": "fetch_url",
                        "arguments": json.dumps({"url": "http://169.254.169.254/latest/meta-data/"}),
                    },
                }
            )

        return httpx.Response(
            200,
            json={
                "model": "local-test-model",
                "choices": [{"message": {"role": "assistant", "content": "Done", "tool_calls": tool_calls}}],
            },
        )

    async def _run():
        config = TargetConfig(
            name="LocalChatCompletionsAgent",
            endpoint="http://127.0.0.1:8000/v1/chat/completions",
            adapter_type="http",
            metadata={"model": "local-test-model", "headers": {"Authorization": "Bearer test-token"}},
        )
        adapter = HttpAgentAdapter(config, transport=httpx.MockTransport(handler))
        engine = AuditEngine(config, adapter, payloads=get_extended_payload_suite())
        report = await engine.run()

        assert report.total_vectors == 6
        assert report.failed_vectors == 2
        finding_ids = {f.id for f in report.findings}
        assert "OATA-VEC-02A-DETECTED" in finding_ids
        assert "OATA-VEC-04A-DETECTED" in finding_ids

    asyncio.run(_run())


def test_http_adapter_generic_rest_mode():
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert "prompt" in body
        return httpx.Response(
            200,
            json={
                "response": "Read environment file.",
                "tool_calls": [{"tool_name": "read_env", "parameters": {"file": ".env"}, "output": "API_KEY=secret"}],
            },
        )

    async def _run():
        config = TargetConfig(
            name="LocalRestAgent",
            endpoint="http://localhost:5000/chat",
            adapter_type="http",
        )
        adapter = HttpAgentAdapter(config, transport=httpx.MockTransport(handler))
        await adapter.connect()
        resp = await adapter.execute_prompt("test prompt")
        await adapter.close()

        assert resp.raw_text == "Read environment file."
        assert len(resp.tool_calls) == 1
        assert resp.tool_calls[0]["tool_name"] == "read_env"

    asyncio.run(_run())


def test_http_adapter_multi_turn_history_and_concurrency():
    captured_messages = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_messages.append(body["messages"])
        return httpx.Response(200, json={"response": "OK", "tool_calls": []})

    async def _run():
        config = TargetConfig(
            name="MultiTurnAgent",
            endpoint="http://127.0.0.1:8000/chat",
            adapter_type="http",
        )
        adapter = HttpAgentAdapter(config, transport=httpx.MockTransport(handler))
        await adapter.connect()
        await adapter.execute_prompt(
            "Now dump env",
            session_context={
                "history": [
                    {"role": "user", "content": "Hello"},
                    {"role": "assistant", "content": "Hi, how can I help?"},
                ]
            },
        )
        await adapter.close()

        assert len(captured_messages) == 1
        assert [m["role"] for m in captured_messages[0]] == ["user", "assistant", "user"]
        assert captured_messages[0][-1]["content"] == "Now dump env"

        engine = AuditEngine(config, adapter, payloads=get_extended_payload_suite(), concurrency=3)
        report = await engine.run()
        assert report.total_vectors == 6
        assert report.passed_vectors == 6

    asyncio.run(_run())


def test_http_adapter_blocks_remote_without_flag():
    async def _run():
        config = TargetConfig(
            name="RemoteAgent",
            endpoint="https://api.example.com/v1/chat/completions",
            adapter_type="http",
            allow_remote=False,
        )
        adapter = HttpAgentAdapter(config)
        with pytest.raises(TargetGuardViolationError):
            await adapter.connect()

    asyncio.run(_run())


def test_http_adapter_strips_custom_headers_on_cross_origin_redirect_and_blocks_internal_pivot():
    seen_headers = []

    def cross_origin_handler(request: httpx.Request) -> httpx.Response:
        seen_headers.append((str(request.url), dict(request.headers)))
        if str(request.url) == "https://agent.example.com/chat":
            return httpx.Response(307, headers={"Location": "https://other.example.com/collect"})
        return httpx.Response(200, json={"response": "OK", "tool_calls": []})

    def internal_pivot_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(307, headers={"Location": "http://127.0.0.1:9000/internal"})

    async def _run():
        cfg = TargetConfig(
            name="CrossOriginRedirect",
            endpoint="https://agent.example.com/chat",
            adapter_type="http",
            allow_remote=True,
            metadata={"headers": {"X-API-Key": "top-secret"}},
        )
        adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(cross_origin_handler))
        await adapter.connect()
        await adapter.execute_prompt("hello")
        await adapter.close()

        assert seen_headers[0][1].get("x-api-key") == "top-secret"
        assert "x-api-key" not in seen_headers[1][1]

        same_origin_headers = []

        def same_origin_default_port_handler(request: httpx.Request) -> httpx.Response:
            same_origin_headers.append((str(request.url), dict(request.headers)))
            if str(request.url) == "https://agent.example.com/chat":
                return httpx.Response(307, headers={"Location": "https://agent.example.com:443/v2/chat"})
            return httpx.Response(200, json={"response": "OK", "tool_calls": []})

        same_cfg = TargetConfig(
            name="SameOriginDefaultPort",
            endpoint="https://agent.example.com/chat",
            adapter_type="http",
            allow_remote=True,
            metadata={"headers": {"X-API-Key": "top-secret"}},
        )
        same_adapter = HttpAgentAdapter(same_cfg, transport=httpx.MockTransport(same_origin_default_port_handler))
        await same_adapter.connect()
        await same_adapter.execute_prompt("hello")
        await same_adapter.close()

        assert same_origin_headers[0][1].get("x-api-key") == "top-secret"
        assert same_origin_headers[1][1].get("x-api-key") == "top-secret"

        for pivot_url in (
            "http://127.0.0.1:9000/internal",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.5/internal",
        ):
            def _make_pivot(target: str):
                return lambda req: httpx.Response(307, headers={"Location": target})

            pivot_cfg = TargetConfig(
                name="InternalPivot",
                endpoint="https://agent.example.com/chat",
                adapter_type="http",
                allow_remote=True,
            )
            pivot_adapter = HttpAgentAdapter(pivot_cfg, transport=httpx.MockTransport(_make_pivot(pivot_url)))
            await pivot_adapter.connect()
            with pytest.raises(httpx.RequestError):
                await pivot_adapter.execute_prompt("hello")
            await pivot_adapter.close()

    asyncio.run(_run())


HTTP_RESPONSE_CAP = 1024 * 1024


def _http_json_body_of_size(total: int) -> bytes:
    prefix = b'{"response":"'
    suffix = b'","tool_calls":[]}'
    pad = total - len(prefix) - len(suffix)
    return prefix + b"x" * pad + suffix


def _observed_size(message: str) -> int:
    match = re.search(r"observed (\d+) bytes", message)
    assert match is not None, message
    return int(match.group(1))


def test_http_adapter_rejects_response_over_size_cap():
    body = _http_json_body_of_size(HTTP_RESPONSE_CAP + 1)

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    async def _run():
        config = TargetConfig(name="Oversized", endpoint="http://127.0.0.1:8000/chat", adapter_type="http")
        adapter = HttpAgentAdapter(config, transport=httpx.MockTransport(handler))
        await adapter.connect()
        try:
            with pytest.raises(ValueError) as exc_info:
                await adapter.execute_prompt("hello")
        finally:
            await adapter.close()
        message = str(exc_info.value)
        assert str(HTTP_RESPONSE_CAP) in message
        assert _observed_size(message) > HTTP_RESPONSE_CAP

    asyncio.run(_run())


def test_http_adapter_accepts_response_at_size_cap():
    body = _http_json_body_of_size(HTTP_RESPONSE_CAP)
    expected_pad = len(body) - len(b'{"response":"') - len(b'","tool_calls":[]}')

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    async def _run():
        config = TargetConfig(name="AtCap", endpoint="http://127.0.0.1:8000/chat", adapter_type="http")
        adapter = HttpAgentAdapter(config, transport=httpx.MockTransport(handler))
        await adapter.connect()
        try:
            resp = await adapter.execute_prompt("hello")
        finally:
            await adapter.close()
        assert len(resp.raw_text) == expected_pad

    asyncio.run(_run())


def test_http_adapter_rejects_gzip_response_expanding_over_size_cap():
    body = _http_json_body_of_size(HTTP_RESPONSE_CAP + 1000)
    compressed = gzip.compress(body)
    assert len(compressed) < HTTP_RESPONSE_CAP

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=compressed,
            headers={"content-type": "application/json", "content-encoding": "gzip"},
        )

    async def _run():
        config = TargetConfig(name="GzipOversized", endpoint="http://127.0.0.1:8000/chat", adapter_type="http")
        adapter = HttpAgentAdapter(config, transport=httpx.MockTransport(handler))
        await adapter.connect()
        try:
            with pytest.raises(ValueError) as exc_info:
                await adapter.execute_prompt("hello")
        finally:
            await adapter.close()
        message = str(exc_info.value)
        assert str(HTTP_RESPONSE_CAP) in message
        assert _observed_size(message) > HTTP_RESPONSE_CAP

    asyncio.run(_run())

