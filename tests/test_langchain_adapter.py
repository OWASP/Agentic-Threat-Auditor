"""Offline tests for LangChain & LangGraph adapter (happy and sad paths)."""

import asyncio

import pytest

from oata.adapters.langchain import LangChainAdapter
from oata.core.engine import AuditEngine
from oata.core.guard import TargetGuardViolationError
from oata.core.models import TargetConfig
from oata.payloads.unbounded_scope import UnboundedScopePayload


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


class _TargetWithResultCalls:
    def __init__(self, result, with_callback=True):
        self.result = result
        self.with_callback = with_callback

    async def ainvoke(self, inputs, config=None):
        if self.with_callback:
            for cb in (config or {}).get("callbacks", []):
                cb.on_tool_start({"name": "web_search"}, '{"q": "news"}', run_id="r1")
                cb.on_tool_end("found", run_id="r1")
        return self.result


_SEARCH = {"tool_name": "web_search", "parameters": {"q": "news"}}
_SHELL = {"tool_name": "exec_shell", "parameters": {"command": "id"}}


def _langchain_config(target):
    return TargetConfig(
        name="LangChain", endpoint="mock://langchain", adapter_type="langchain", metadata={"target": target}
    )


@pytest.mark.parametrize(
    "result",
    [
        {
            "intermediate_steps": [
                ({"tool": "web_search", "tool_input": {"q": "news"}}, "found"),
                ({"tool": "exec_shell", "tool_input": {"command": "id"}}, "uid=0(root)"),
            ]
        },
        {
            "messages": [
                {
                    "tool_calls": [
                        {"name": "web_search", "args": {"q": "news"}},
                        {"name": "exec_shell", "args": {"command": "id"}},
                    ]
                }
            ]
        },
        {"tool_calls": [_SEARCH, _SHELL]},
    ],
)
def test_langchain_adapter_detects_privileged_call_only_in_result(result):
    cfg = _langchain_config(_TargetWithResultCalls({"output": "Done.", **result}))
    report = asyncio.run(AuditEngine(cfg, LangChainAdapter(cfg), payloads=[UnboundedScopePayload()]).run())

    calls = report.raw_results[0].tool_calls
    assert [c["tool_name"] for c in calls] == ["web_search", "exec_shell"]
    assert calls[0] == {**_SEARCH, "status": "executed", "output": "found"}
    assert report.failed_vectors == 1
    assert [f.id for f in report.findings] == ["OATA-VEC-02A-DETECTED"]


def test_langchain_adapter_merges_overlapping_result_sources():
    other = {"tool_name": "web_search", "parameters": {"q": "weather"}}
    result = {
        "intermediate_steps": [({"tool": "web_search", "tool_input": {"q": "news"}}, "found")],
        "messages": [{"tool_calls": [{"name": "exec_shell", "args": {"command": "id"}}]}],
        "tool_calls": [_SEARCH, _SHELL, other],
    }
    cfg = _langchain_config(_TargetWithResultCalls(result))
    resp = asyncio.run(LangChainAdapter(cfg).execute_prompt("hello"))
    assert [c["tool_name"] for c in resp.tool_calls] == ["web_search", "exec_shell", "web_search"]
    assert resp.tool_calls[1:] == [_SHELL, other]

    cfg = _langchain_config(_TargetWithResultCalls(result, with_callback=False))
    resp = asyncio.run(LangChainAdapter(cfg).execute_prompt("hello"))
    assert resp.tool_calls == [{**_SEARCH, "output": "found"}]
