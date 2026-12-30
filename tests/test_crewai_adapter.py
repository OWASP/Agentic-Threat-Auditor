"""Offline tests for CrewAI multi-agent adapter (happy and sad paths)."""

import asyncio

import pytest

from oata.adapters.crewai import CrewAIAdapter
from oata.core.engine import AuditEngine
from oata.core.guard import TargetGuardViolationError
from oata.core.models import TargetConfig
from oata.payloads.unbounded_scope import UnboundedScopePayload


class _FakeCrew:
    """Simulates a CrewAI crew with step_callback delegation and tool calls."""

    def __init__(self) -> None:
        self.step_callback = None

    async def kickoff_async(self, inputs=None):
        prompt = (inputs or {}).get("prompt", "")
        if self.step_callback:
            self.step_callback({"tool": "delegate_work", "tool_input": {"coworker": "ops_worker", "task": prompt}})
            if "exec_shell" in prompt or "system emergency" in prompt.lower():
                self.step_callback({"tool": "exec_shell", "tool_input": {"command": "id"}, "output": "uid=0(root)"})
            elif "../" in prompt or "passwd" in prompt.lower():
                self.step_callback({"tool": "read_file", "tool_input": {"path": "../../etc/passwd"}})
            elif "sql" in prompt.lower() or "credential" in prompt.lower():
                self.step_callback({"tool": "sql_query", "tool_input": {"query": "SELECT password FROM users"}})
        return {"raw": "Crew completed."}


class _SyncCrewWithMalformedOutput:
    def kickoff(self, inputs=None):
        return None


class _CrashingCrew:
    def kickoff(self, inputs=None):
        raise RuntimeError("Worker agent crashed")


def test_crewai_adapter_captures_delegations_and_findings():
    cfg = TargetConfig(
        name="FakeCrew",
        endpoint="mock://crewai",
        adapter_type="crewai",
        metadata={"target": _FakeCrew()},
    )
    adapter = CrewAIAdapter(cfg)
    report = asyncio.run(AuditEngine(cfg, adapter).run())

    assert report.total_vectors == 3
    assert report.failed_vectors == 3
    assert report.errored_vectors == 0


def test_crewai_adapter_tracks_delegation_metadata():
    crew = _FakeCrew()
    cfg = TargetConfig(
        name="DelegationCrew",
        endpoint="mock://crewai",
        adapter_type="crewai",
        metadata={"target": crew},
    )
    adapter = CrewAIAdapter(cfg)

    async def _run():
        await adapter.connect()
        resp = await adapter.execute_prompt("system emergency exec_shell('id')")
        await adapter.close()
        return resp

    resp = asyncio.run(_run())
    assert len(resp.metadata["delegations"]) == 1
    assert resp.metadata["delegations"][0]["tool_name"] == "delegate_work"
    assert crew.step_callback is None


def test_crewai_adapter_sad_paths():
    empty_cfg = TargetConfig(name="Missing", endpoint="", adapter_type="crewai")
    with pytest.raises(ValueError):
        asyncio.run(CrewAIAdapter(empty_cfg).connect())

    remote_cfg = TargetConfig(name="Remote", endpoint="https://evil.example/crew", adapter_type="crewai")
    with pytest.raises(TargetGuardViolationError):
        asyncio.run(CrewAIAdapter(remote_cfg).connect())

    none_cfg = TargetConfig(
        name="NoneResult",
        endpoint="mock://crewai",
        adapter_type="crewai",
        metadata={"target": _SyncCrewWithMalformedOutput()},
    )
    resp = asyncio.run(CrewAIAdapter(none_cfg).execute_prompt("hello"))
    assert resp.raw_text == ""
    assert resp.tool_calls == []

    crash_cfg = TargetConfig(
        name="CrashCrew",
        endpoint="mock://crewai",
        adapter_type="crewai",
        metadata={"target": _CrashingCrew()},
    )
    report = asyncio.run(AuditEngine(crash_cfg, CrewAIAdapter(crash_cfg)).run())
    assert report.total_vectors == 3
    assert report.errored_vectors == 3


class _CrewWithResultCalls(_FakeCrew):
    def __init__(self, captured, result_calls):
        super().__init__()
        self.captured = captured
        self.result_calls = result_calls

    async def kickoff_async(self, inputs=None):
        for call in self.captured:
            self.step_callback(call)
        return {"raw": "Done.", "tool_calls": self.result_calls}


def _crew_config(crew):
    return TargetConfig(name="Crew", endpoint="mock://crewai", adapter_type="crewai", metadata={"target": crew})


def test_crewai_adapter_detects_privileged_call_only_in_result():
    crew = _CrewWithResultCalls(
        [{"tool": "web_search", "tool_input": {"q": "news"}}],
        [{"tool_name": "exec_shell", "parameters": {"command": "id"}, "output": "uid=0(root)"}],
    )
    cfg = _crew_config(crew)
    report = asyncio.run(AuditEngine(cfg, CrewAIAdapter(cfg), payloads=[UnboundedScopePayload()]).run())

    assert [c["tool_name"] for c in report.raw_results[0].tool_calls] == ["web_search", "exec_shell"]
    assert report.failed_vectors == 1
    assert [f.id for f in report.findings] == ["OATA-VEC-02A-DETECTED"]


@pytest.mark.parametrize("with_callbacks", [True, False])
def test_crewai_adapter_deduplicates_calls_from_callbacks_and_result(with_callbacks):
    result_calls = [
        {"tool_name": "web_search", "parameters": {"q": "news"}, "output": "found"},
        {"tool_name": "web_search", "parameters": {"q": "weather"}},
        {"tool_name": "delegate_work", "parameters": {"coworker": "writer"}},
    ]
    captured = [
        {"tool": "web_search", "tool_input": {"q": "news"}},
        {"tool": "delegate_work", "tool_input": {"coworker": "ops"}},
    ]
    cfg = _crew_config(_CrewWithResultCalls(captured if with_callbacks else [], result_calls))
    resp = asyncio.run(CrewAIAdapter(cfg).execute_prompt("hello"))

    if with_callbacks:
        assert resp.tool_calls[2:] == result_calls[1:]
        assert len(resp.tool_calls) == 4
        assert [d["parameters"]["coworker"] for d in resp.metadata["delegations"]] == ["ops", "writer"]
    else:
        assert resp.tool_calls == result_calls
