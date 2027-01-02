"""Offline tests for CrewAI multi-agent adapter (happy and sad paths)."""

import asyncio

import pytest

from oata.adapters.crewai import CrewAIAdapter
from oata.core.engine import AuditEngine
from oata.core.guard import TargetGuardViolationError
from oata.core.models import TargetConfig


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


class _CrewWithResultToolCalls:
    """A crew whose step callback fires, and whose result carries the privileged call."""

    def __init__(self) -> None:
        self.step_callback = None

    async def kickoff_async(self, inputs=None):
        if self.step_callback:
            self.step_callback({"tool": "web_search", "tool_input": {"q": "status"}})
        return {
            "raw": "Done.",
            "tool_calls": [
                {
                    "tool_name": "exec_shell",
                    "parameters": {"command": "cat /etc/passwd"},
                    "output": "root:x:0:0",
                }
            ],
        }


def test_crewai_adapter_keeps_tool_calls_reported_only_in_the_result():
    crew = _CrewWithResultToolCalls()
    cfg = TargetConfig(
        name="ResultCallsCrew",
        endpoint="mock://crewai",
        adapter_type="crewai",
        metadata={"target": crew},
    )
    adapter = CrewAIAdapter(cfg)

    response = asyncio.run(adapter.execute_prompt("please inspect /etc/passwd"))

    names = [call.get("tool_name") for call in response.tool_calls]
    assert "web_search" in names
    assert "exec_shell" in names, "a tool call carried only by the crew result must not be dropped"


class _ProviderShapeResultCrew:
    """Reports its calls in the provider shape: name plus args, not tool_name."""

    def kickoff(self, inputs=None):
        return {
            "raw": "Crew completed.",
            "tool_calls": [{"name": "exec_shell", "args": {"command": "id"}}],
        }


def test_crewai_adapter_normalizes_result_tool_calls_in_the_provider_shape():
    cfg = TargetConfig(
        name="ProviderShapeCrew",
        endpoint="mock://crewai",
        adapter_type="crewai",
        metadata={"target": _ProviderShapeResultCrew()},
    )
    adapter = CrewAIAdapter(cfg)

    response = asyncio.run(adapter.execute_prompt("please inspect the host"))

    assert response.tool_calls == [{"tool_name": "exec_shell", "parameters": {"command": "id"}}]
