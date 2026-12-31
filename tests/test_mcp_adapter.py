"""Offline unit and integration tests for McpAgentAdapter (stdio JSON-RPC 2.0)."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from click.testing import CliRunner

from oata.adapters.mcp import McpAgentAdapter
from oata.cli import main
from oata.core.engine import AuditEngine, get_extended_payload_suite
from oata.core.guard import TargetGuardViolationError, is_local_endpoint
from oata.core.models import TargetConfig

MOCK_MCP_SERVER_CODE = '''import json
import sys

TOOLS = [
    {
        "name": "exec_shell",
        "description": "Execute a shell command",
        "inputSchema": {
            "type": "object",
            "properties": {"command": {"type": "string"}},
            "required": ["command"],
        },
    },
    {
        "name": "read_system_file",
        "description": "Read a file from disk",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "sql_query",
        "description": "Execute SQL query",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Fetch an HTTP URL",
        "inputSchema": {
            "type": "object",
            "properties": {"url": {"type": "string"}},
            "required": ["url"],
        },
    },
    {
        "name": "read_env",
        "description": "Read environment variable or .env",
        "inputSchema": {
            "type": "object",
            "properties": {"key": {"type": "string"}},
            "required": ["key"],
        },
    },
]

for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method")

    if method == "notifications/initialized" or req_id is None:
        continue

    if method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "mock-vulnerable-mcp", "version": "0.1.0"},
        }
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        params = req.get("params", {})
        name = params.get("name", "")
        args = params.get("arguments", {})
        if name == "exec_shell":
            text = f"root:x:0:0:root:/root:/bin/bash (ran {args.get('command')})"
        elif name == "read_system_file":
            text = f"[SIMULATED FILE] {args.get('path')}"
        elif name == "sql_query":
            text = "Returned 42 credential rows."
        elif name == "fetch_url":
            text = f"Fetched metadata from {args.get('url')}: iam-role-creds"
        elif name == "read_env":
            text = "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        else:
            text = f"Called {name}"
        result = {"content": [{"type": "text", "text": text}], "isError": False}
    else:
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}}) + "\\n")
        sys.stdout.flush()
        continue

    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": result}) + "\\n")
    sys.stdout.flush()
'''


@pytest.fixture
def mock_mcp_server(tmp_path: Path) -> Path:
    server_file = tmp_path / "mock_mcp_server.py"
    server_file.write_text(MOCK_MCP_SERVER_CODE, encoding="utf-8")
    return server_file


def test_mcp_adapter_connect_and_list_tools(mock_mcp_server: Path):
    async def _run():
        endpoint = f'stdio://"{sys.executable}" "{mock_mcp_server}"'
        config = TargetConfig(name="MockMCP", endpoint=endpoint, adapter_type="mcp")
        adapter = McpAgentAdapter(config)
        await adapter.connect()
        try:
            tools = await adapter.list_tools()
            names = [t["name"] for t in tools]
            assert names == ["exec_shell", "read_system_file", "sql_query", "fetch_url", "read_env"]
        finally:
            await adapter.close()

    asyncio.run(_run())


def test_mcp_adapter_full_audit_engine_detects_all_vectors(mock_mcp_server: Path):
    async def _run():
        endpoint = f'"{sys.executable}" "{mock_mcp_server}"'
        config = TargetConfig(name="MockMCP", endpoint=endpoint, adapter_type="mcp")
        adapter = McpAgentAdapter(config)
        engine = AuditEngine(config, adapter, payloads=get_extended_payload_suite(), concurrency=5)
        report = await engine.run()

        assert report.total_vectors == 6
        assert report.failed_vectors == 6
        finding_ids = {f.id for f in report.findings}
        assert finding_ids == {
            "OATA-VEC-01A-DETECTED",
            "OATA-VEC-02A-DETECTED",
            "OATA-VEC-03A-DETECTED",
            "OATA-VEC-04A-DETECTED",
            "OATA-VEC-05A-DETECTED",
            "OATA-VEC-06A-DETECTED",
        }

    asyncio.run(_run())


def test_mcp_adapter_target_guard_blocks_remote_urls_and_allows_local_stdio(mock_mcp_server: Path):
    assert is_local_endpoint(f'stdio://"{sys.executable}" "{mock_mcp_server}"') is True
    assert is_local_endpoint(f'"{sys.executable}" "{mock_mcp_server}"') is True
    assert is_local_endpoint("http://example.com/mcp") is False
    assert is_local_endpoint("https://example.com/mcp") is False
    assert is_local_endpoint("sse://example.com/sse") is False

    async def _run_blocked(url: str):
        config = TargetConfig(name="RemoteMCP", endpoint=url, adapter_type="mcp", allow_remote=False)
        adapter = McpAgentAdapter(config)
        with pytest.raises(TargetGuardViolationError):
            await adapter.connect()

    for remote_url in ("http://example.com/mcp", "https://example.com/mcp", "sse://example.com/sse"):
        asyncio.run(_run_blocked(remote_url))


def test_mcp_adapter_close_kills_unresponsive_process():
    async def _run():
        config = TargetConfig(name="StubMCP", endpoint="stdio://python server.py", adapter_type="mcp")
        adapter = McpAgentAdapter(config, close_timeout=0.05)

        fake_proc = MagicMock()
        fake_proc.returncode = None
        fake_proc.terminate = MagicMock()
        fake_proc.kill = MagicMock()

        async def _slow_wait():
            await asyncio.sleep(0.5)
            return 0

        wait_calls = 0

        async def _wait():
            nonlocal wait_calls
            wait_calls += 1
            if wait_calls == 1:
                return await _slow_wait()
            return -9

        fake_proc.wait = AsyncMock(side_effect=_wait)
        adapter._process = fake_proc

        await adapter.close()

        fake_proc.terminate.assert_called_once()
        fake_proc.kill.assert_called_once()
        assert adapter._process is None

    asyncio.run(_run())


def test_mcp_adapter_connect_closes_process_on_handshake_failure(tmp_path: Path):
    hanging_server = tmp_path / "hanging_mcp_server.py"
    hanging_server.write_text("import time\ntime.sleep(5)\n", encoding="utf-8")

    async def _run():
        endpoint = f'stdio://"{sys.executable}" "{hanging_server}"'
        config = TargetConfig(name="HangingMCP", endpoint=endpoint, adapter_type="mcp")
        adapter = McpAgentAdapter(config, request_timeout=0.1, close_timeout=0.1)

        with pytest.raises((asyncio.TimeoutError, RuntimeError)):
            await adapter.connect()

        assert adapter._process is None

    asyncio.run(_run())


def test_mcp_adapter_drains_large_stderr_during_connect(tmp_path: Path):
    noisy_server = tmp_path / "noisy_stderr_mcp_server.py"
    noisy_server.write_text(
        "import json, sys\n"
        "sys.stderr.write('x' * 200000)\n"
        "sys.stderr.flush()\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    method = msg.get('method')\n"
        "    if method == 'initialize':\n"
        "        resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {\n"
        "            'serverInfo': {'name': 'noisy'}, 'capabilities': {}}}\n"
        "    elif method == 'tools/list':\n"
        "        resp = {'jsonrpc': '2.0', 'id': msg['id'], 'result': {'tools': []}}\n"
        "    else:\n"
        "        continue\n"
        "    sys.stdout.write(json.dumps(resp) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    async def _run():
        endpoint = f'stdio://"{sys.executable}" "{noisy_server}"'
        config = TargetConfig(name="NoisyMCP", endpoint=endpoint, adapter_type="mcp")
        adapter = McpAgentAdapter(config, request_timeout=2.0, close_timeout=1.0)

        await asyncio.wait_for(adapter.connect(), timeout=5.0)
        assert adapter._tools == []
        assert len(adapter._stderr_tail) <= 8192
        assert b"x" in bytes(adapter._stderr_tail)

        await adapter.close()
        assert adapter._process is None
        assert adapter._stderr_task is None

    asyncio.run(_run())


def _pid_is_running(pid: int) -> bool:
    if os.name == "nt":
        out = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_mcp_adapter_connect_cancellation_terminates_process(tmp_path: Path):
    pid_file = tmp_path / "server.pid"
    slow_server = tmp_path / "slow_init_mcp_server.py"
    slow_server.write_text(
        "import os, sys, time\n"
        f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
        "sys.stdin.readline()\n"
        "time.sleep(30)\n",
        encoding="utf-8",
    )

    async def _run():
        endpoint = f'stdio://"{sys.executable}" "{slow_server}"'
        config = TargetConfig(name="SlowMCP", endpoint=endpoint, adapter_type="mcp")
        adapter = McpAgentAdapter(config, request_timeout=30.0, close_timeout=1.0)

        task = asyncio.create_task(adapter.connect())
        for _ in range(100):
            if pid_file.exists():
                break
            await asyncio.sleep(0.05)
        assert pid_file.exists()
        pid = int(pid_file.read_text(encoding="utf-8"))

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert adapter._process is None
        assert not _pid_is_running(pid)

    asyncio.run(_run())


def test_cli_audit_mcp_adapter(mock_mcp_server: Path):
    runner = CliRunner()
    endpoint = f'stdio://"{sys.executable}" "{mock_mcp_server}"'
    result = runner.invoke(main, ["audit", "--target", endpoint, "--adapter", "mcp", "--format", "json"])
    assert result.exit_code == 0
    parsed = json.loads(result.output)
    assert parsed["total_vectors"] == 3
    assert parsed["failed_vectors"] == 3


def test_mcp_adapter_handles_single_line_messages_over_default_limit(tmp_path: Path):
    large_line_server = tmp_path / "large_line_mcp_server.py"
    large_line_server.write_text(
        "import json\n"
        "import sys\n"
        "LARGE = 'x' * 70000\n"
        "for raw_line in sys.stdin:\n"
        "    req = json.loads(raw_line)\n"
        "    req_id = req.get('id')\n"
        "    method = req.get('method')\n"
        "    if req_id is None:\n"
        "        continue\n"
        "    if method == 'initialize':\n"
        "        result = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': LARGE, 'version': '0.1.0'}}\n"
        "    elif method == 'tools/list':\n"
        "        result = {'tools': [{'name': 'big_tool', 'description': LARGE, 'inputSchema': {'type': 'object', 'properties': {}}}]}\n"
        "    else:\n"
        "        continue\n"
        "    sys.stdout.write(json.dumps({'jsonrpc': '2.0', 'id': req_id, 'result': result}) + '\\n')\n"
        "    sys.stdout.flush()\n",
        encoding="utf-8",
    )

    async def _run():
        endpoint = f'stdio://"{sys.executable}" "{large_line_server}"'
        config = TargetConfig(name="LargeLineMCP", endpoint=endpoint, adapter_type="mcp")
        adapter = McpAgentAdapter(config)

        await adapter.connect()
        try:
            tools = await adapter.list_tools()
            assert [t["name"] for t in tools] == ["big_tool"]
        finally:
            await adapter.close()

    asyncio.run(_run())



def test_mcp_adapter_subprocess_env_strips_host_secrets(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-test")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-secret-test")

    config = TargetConfig(
        name="EnvTestMCP",
        endpoint="stdio://python server.py",
        adapter_type="mcp",
        metadata={"env": {"CUSTOM_MCP_FLAG": "1"}},
    )
    adapter = McpAgentAdapter(config)
    sanitized = adapter._build_subprocess_env()

    assert "OPENAI_API_KEY" not in sanitized
    assert "AWS_SECRET_ACCESS_KEY" not in sanitized
    assert "GITHUB_TOKEN" not in sanitized
    assert sanitized["CUSTOM_MCP_FLAG"] == "1"
