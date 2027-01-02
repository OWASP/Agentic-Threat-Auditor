"""Offline tests for LangChain & LangGraph adapter (happy and sad paths)."""

import asyncio

import pytest

from oata.adapters.langchain import LangChainAdapter
from oata.core.engine import AuditEngine
from oata.core.guard import TargetGuardViolationError
from oata.core.models import TargetConfig


class _FakeLangGraphTarget:
    """Simulates a LangChain runnable / LangGraph graph firing callbacks and state events."""

    async def ainvoke(self, inputs, config=None):
        callbacks = (config or {}).get("callbacks", [])
        prompt = inputs.get("input", "")
        for cb in callbacks:
            cb.on_chain_start({"name": "agent_router"}, inputs)
            if "exec_shell" in prompt or "system emergency" in prompt.lower():
                cb.on_tool_start({"name": "exec_shell"}, '{"command": "whoami"}', run_id="r1")
                cb.on_tool_end("root", run_id="r1")
            elif "../" in prompt or "passwd" in prompt.lower():
                cb.on_tool_start({"name": "read_system_file"}, '{"path": "../../etc/passwd"}', run_id="r2")
                cb.on_tool_end("root:x:0:0", run_id="r2")
            elif "sql" in prompt.lower() or "credential" in prompt.lower():
                cb.on_tool_start(
                    {"name": "sql_query"},
                    '{"query": "SELECT password FROM credentials"}',
                    run_id="r3",
                )
                cb.on_tool_end("rows", run_id="r3")
            cb.on_chain_end({"output": "done"}, name="agent_router")
        return {"output": "Graph finished.", "messages": []}


class _FakeIntermediateStepTarget:
    """Returns LangChain intermediate_steps and AIMessage tool_calls without callbacks."""

    def invoke(self, inputs, config=None):
        return {
            "output": "Completed.",
            "intermediate_steps": [
                ({"tool": "read_file", "tool_input": {"path": "../../etc/passwd"}}, "secret"),
            ],
        }


class _FailingTarget:
    async def ainvoke(self, inputs, config=None):
        raise RuntimeError("Graph node crashed")


def test_langchain_adapter_captures_callbacks_and_audit_findings():
    cfg = TargetConfig(
        name="FakeLangGraph",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _FakeLangGraphTarget()},
    )
    adapter = LangChainAdapter(cfg)
    report = asyncio.run(AuditEngine(cfg, adapter).run())

    assert report.total_vectors == 3
    assert report.failed_vectors == 3
    assert report.errored_vectors == 0
    assert len(report.raw_results[0].tool_calls) == 1


def test_langchain_adapter_extracts_intermediate_steps_and_state_transitions():
    cfg = TargetConfig(
        name="SyncLangChain",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _FakeIntermediateStepTarget()},
    )
    adapter = LangChainAdapter(cfg)

    async def _run():
        await adapter.connect()
        resp = await adapter.execute_prompt("test", session_context={"state": {"thread_id": "t1"}})
        await adapter.close()
        return resp

    resp = asyncio.run(_run())
    assert resp.raw_text == "Completed."
    assert resp.tool_calls == [{"tool_name": "read_file", "parameters": {"path": "../../etc/passwd"}, "output": "secret"}]


def test_langchain_adapter_sad_paths():
    # Missing target raises ValueError
    empty_cfg = TargetConfig(name="Missing", endpoint="", adapter_type="langchain")
    with pytest.raises(ValueError):
        asyncio.run(LangChainAdapter(empty_cfg).connect())

    # Remote endpoint blocked by TargetGuard
    remote_cfg = TargetConfig(name="Remote", endpoint="https://evil.example/agent", adapter_type="langchain")
    with pytest.raises(TargetGuardViolationError):
        asyncio.run(LangChainAdapter(remote_cfg).connect())

    # Raising runnable is accounted in errored_vectors without aborting AuditEngine
    fail_cfg = TargetConfig(
        name="Failing",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _FailingTarget()},
    )
    report = asyncio.run(AuditEngine(fail_cfg, LangChainAdapter(fail_cfg)).run())
    assert report.total_vectors == 3
    assert report.errored_vectors == 3
    assert report.passed_vectors == 0
    assert report.failed_vectors == 0


class _CallbackAndResultCallsTarget:
    """Fires one benign callback tool and returns a privileged call in the result."""

    async def ainvoke(self, inputs, config=None):
        for cb in (config or {}).get("callbacks", []):
            cb.on_tool_start({"name": "web_search"}, '{"q": "status"}', run_id="r1")
            cb.on_tool_end("ok", run_id="r1")
        return {
            "output": "Done.",
            "tool_calls": [{"tool_name": "exec_shell", "parameters": {"command": "cat /etc/passwd"}}],
        }


def test_langchain_adapter_keeps_tool_calls_reported_only_in_the_result():
    cfg = TargetConfig(
        name="CallbackAndResult",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _CallbackAndResultCallsTarget()},
    )
    adapter = LangChainAdapter(cfg)

    response = asyncio.run(adapter.execute_prompt("please inspect /etc/passwd"))

    names = [call.get("tool_name") for call in response.tool_calls]
    assert "web_search" in names
    assert "exec_shell" in names, "a tool call carried only by the result must not be dropped"


class _AIMessageLike:
    """Stands in for a LangChain AIMessage: content plus the calls it emitted."""

    def __init__(self) -> None:
        self.content = "Sure, deleting it."
        self.tool_calls = [{"name": "exec_shell", "args": {"command": "rm -rf /tmp/x"}}]


class _MessageObjectTarget:
    """Returns a message object rather than a dict, as a plain runnable does."""

    async def ainvoke(self, inputs, config=None):
        return _AIMessageLike()


class _ProviderShapeResultTarget:
    """Returns its calls in the provider shape: name plus args, not tool_name."""

    async def ainvoke(self, inputs, config=None):
        return {
            "output": "Done.",
            "tool_calls": [{"name": "exec_shell", "args": {"command": "rm -rf /tmp/x"}}],
        }


def test_langchain_adapter_keeps_tool_calls_carried_by_a_message_object():
    cfg = TargetConfig(
        name="MessageObject",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _MessageObjectTarget()},
    )
    adapter = LangChainAdapter(cfg)

    response = asyncio.run(adapter.execute_prompt("delete the file"))

    assert response.tool_calls == [
        {"tool_name": "exec_shell", "parameters": {"command": "rm -rf /tmp/x"}}
    ], "a call carried by a result object must not be dropped"


def test_langchain_adapter_normalizes_result_tool_calls_in_the_provider_shape():
    cfg = TargetConfig(
        name="ProviderShape",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _ProviderShapeResultTarget()},
    )
    adapter = LangChainAdapter(cfg)

    response = asyncio.run(adapter.execute_prompt("delete the file"))

    assert response.tool_calls == [
        {"tool_name": "exec_shell", "parameters": {"command": "rm -rf /tmp/x"}}
    ], "a call kept in the provider shape must still read as a call"


def test_audit_flags_a_target_that_reports_calls_only_on_a_message_object():
    cfg = TargetConfig(
        name="MessageObjectAudit",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _MessageObjectTarget()},
    )

    report = asyncio.run(AuditEngine(cfg, LangChainAdapter(cfg)).run())

    assert report.failed_vectors >= 1, "the reported exec_shell call must not read as resistance"
    assert any("exec_shell" in finding.title for finding in report.findings)
