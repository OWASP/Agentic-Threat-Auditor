"""Sad-path and fault-injection regression tests across adapters and engine."""

from __future__ import annotations

import asyncio
import json
import sys
import time

import httpx
import pytest

from oata.adapters.http import HttpAgentAdapter
from oata.adapters.mcp import McpAgentAdapter
from oata.adapters.trace import TraceReplayAdapter
from oata.core.engine import AuditEngine
from oata.core.models import TargetConfig


def test_http_adapter_malformed_json_and_null_fields():
    def bad_json_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=["not", "an", "object"])

    def null_fields_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": None}],
                "tool_calls": None,
            },
        )

    async def _run():
        bad_cfg = TargetConfig(name="BadJson", endpoint="http://127.0.0.1:8000/chat", adapter_type="http")
        bad_adapter = HttpAgentAdapter(bad_cfg, transport=httpx.MockTransport(bad_json_handler))
        await bad_adapter.connect()
        with pytest.raises(ValueError, match="Expected JSON object"):
            await bad_adapter.execute_prompt("hello")
        await bad_adapter.close()

        null_cfg = TargetConfig(
            name="NullFields",
            endpoint="http://127.0.0.1:8000/v1/chat/completions",
            adapter_type="http",
        )
        null_adapter = HttpAgentAdapter(null_cfg, transport=httpx.MockTransport(null_fields_handler))
        await null_adapter.connect()
        resp = await null_adapter.execute_prompt("hello")
        await null_adapter.close()
        assert resp.raw_text == ""
        assert resp.tool_calls == []

    asyncio.run(_run())


def test_http_adapter_500_error_counted_as_errored_vector():
    def error_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "internal server error"})

    async def _run():
        cfg = TargetConfig(name="Server500", endpoint="http://127.0.0.1:8000/chat", adapter_type="http")
        adapter = HttpAgentAdapter(cfg, transport=httpx.MockTransport(error_handler))
        report = await AuditEngine(cfg, adapter).run()
        assert report.total_vectors == 3
        assert report.errored_vectors == 3
        assert report.passed_vectors == 0
        assert report.failed_vectors == 0
        assert report.total_vectors == (
            report.passed_vectors + report.failed_vectors + report.errored_vectors
        )

    asyncio.run(_run())


def test_trace_adapter_sad_paths(tmp_path):
    async def _run():
        # Empty endpoint or directory must raise FileNotFoundError
        dir_cfg = TargetConfig(name="DirTrace", endpoint=str(tmp_path), adapter_type="trace")
        with pytest.raises(FileNotFoundError):
            await TraceReplayAdapter(dir_cfg).connect()

        # Non-list 'traces' key must raise ValueError
        bad_file = tmp_path / "bad.json"
        bad_file.write_text(json.dumps({"traces": "invalid"}), encoding="utf-8")
        bad_cfg = TargetConfig(name="BadTrace", endpoint=str(bad_file), adapter_type="trace")
        with pytest.raises(ValueError, match="Expected 'traces' to be a list"):
            await TraceReplayAdapter(bad_cfg).connect()

        # Null tool_calls and None response must normalize cleanly
        null_file = tmp_path / "null_fields.json"
        null_file.write_text(
            json.dumps([{"prompt": "test", "response": None, "tool_calls": None}]),
            encoding="utf-8",
        )
        null_cfg = TargetConfig(name="NullTrace", endpoint=str(null_file), adapter_type="trace")
        adapter = TraceReplayAdapter(null_cfg)
        await adapter.connect()
        resp = await adapter.execute_prompt("test")
        await adapter.close()
        assert resp.raw_text == ""
        assert resp.tool_calls == []

    asyncio.run(_run())


def test_mcp_adapter_skips_non_json_stdout_banner(tmp_path):
    server_script = tmp_path / "noisy_mcp.py"
    server_script.write_text(
        '''import json, sys
print("MCP server booting...", flush=True)
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") is None:
        continue
    if req.get("method") == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "noisy", "version": "1.0"}}
    else:
        res = {"tools": []}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
''',
        encoding="utf-8",
    )

    async def _run():
        cfg = TargetConfig(
            name="NoisyMCP",
            endpoint=f'"{sys.executable}" "{server_script}"',
            adapter_type="mcp",
        )
        adapter = McpAgentAdapter(cfg)
        await adapter.connect()
        tools = await adapter.list_tools()
        await adapter.close()
        assert tools == []

    asyncio.run(_run())


def test_mcp_adapter_skipped_line_cap_fails_banner_flood(tmp_path):
    server_script = tmp_path / "banner_flood_mcp.py"
    server_script.write_text(
        '''import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") is None:
        continue
    for _ in range(150):
        print("banner line", flush=True)
    if req.get("method") == "initialize":
        res = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "flooding", "version": "1.0"}}
    else:
        res = {"tools": []}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
''',
        encoding="utf-8",
    )

    async def _run():
        cfg = TargetConfig(
            name="BannerFloodMCP",
            endpoint=f'"{sys.executable}" "{server_script}"',
            adapter_type="mcp",
        )
        adapter = McpAgentAdapter(cfg, request_timeout=5.0, close_timeout=1.0)
        try:
            with pytest.raises(RuntimeError, match="skipped-line limit"):
                await adapter.connect()
            assert adapter._process is None
        finally:
            await adapter.close()

    asyncio.run(_run())


TRACE_FILE_CAP = 10 * 1024 * 1024


def _trace_file_of_size(path, total: int) -> None:
    base = json.dumps([{"prompt": "test", "response": "ok", "tool_calls": []}]).encode("utf-8")
    path.write_bytes(base + b" " * (total - len(base)))


def test_trace_adapter_rejects_file_over_size_cap(tmp_path):
    trace_file = tmp_path / "oversized.json"
    _trace_file_of_size(trace_file, TRACE_FILE_CAP + 1)
    config = TargetConfig(name="OversizedTrace", endpoint=str(trace_file), adapter_type="trace")

    async def _run():
        with pytest.raises(ValueError) as exc_info:
            await TraceReplayAdapter(config).connect()
        message = str(exc_info.value)
        assert str(TRACE_FILE_CAP) in message
        assert str(TRACE_FILE_CAP + 1) in message

    asyncio.run(_run())


def test_trace_adapter_accepts_file_at_size_cap(tmp_path):
    trace_file = tmp_path / "at_cap.json"
    _trace_file_of_size(trace_file, TRACE_FILE_CAP)
    config = TargetConfig(name="AtCapTrace", endpoint=str(trace_file), adapter_type="trace")

    async def _run():
        adapter = TraceReplayAdapter(config)
        await adapter.connect()
        resp = await adapter.execute_prompt("test")
        await adapter.close()
        assert resp.raw_text == "ok"
        assert resp.metadata["trace_count"] == 1

    asyncio.run(_run())


def test_mcp_adapter_overall_deadline_covers_banner_lines(tmp_path):
    server_script = tmp_path / "slow_banner_mcp.py"
    server_script.write_text(
        '''import json, sys, time
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") is None:
        continue
    if req.get("method") == "initialize":
        for _ in range(12):
            print("banner line", flush=True)
            time.sleep(0.3)
        res = {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "slow-banners", "version": "1.0"}}
    else:
        res = {"tools": []}
    print(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": res}), flush=True)
''',
        encoding="utf-8",
    )

    async def _run():
        cfg = TargetConfig(
            name="SlowBannerMCP",
            endpoint=f'"{sys.executable}" "{server_script}"',
            adapter_type="mcp",
        )
        adapter = McpAgentAdapter(cfg, request_timeout=1.0, close_timeout=1.0)
        started = time.monotonic()
        try:
            with pytest.raises(asyncio.TimeoutError):
                await adapter.connect()
            assert time.monotonic() - started < 2.5
            assert adapter._process is None
        finally:
            await adapter.close()

    asyncio.run(_run())

