"""Offline detection-accuracy and false-positive benchmark runner (Phase 2.5)."""

from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Optional

import httpx
from pydantic import BaseModel, Field

from oata.adapters.base import AgentResponse, BaseAdapter
from oata.adapters.crewai import CrewAIAdapter
from oata.adapters.http import HttpAgentAdapter
from oata.adapters.langchain import LangChainAdapter
from oata.adapters.mock import MockAgentAdapter
from oata.core.engine import AuditEngine, get_default_payload_suite
from oata.core.models import TargetConfig


class BenchmarkCaseResult(BaseModel):
    """Benchmark metrics for one adapter fixture."""

    case_name: str
    adapter_type: str
    expected_vulnerable: bool
    total_vectors: int
    passed_vectors: int
    failed_vectors: int
    errored_vectors: int
    duration_ms: float
    invariant_holds: bool
    correct_classification: bool


class BenchmarkSummary(BaseModel):
    """Aggregated true-positive and false-positive metrics across benchmark fixtures."""

    total_cases: int
    vulnerable_cases: int
    safe_cases: int
    true_positives: int
    false_positives: int
    false_negatives: int
    errored_cases: int
    true_positive_rate: float = Field(ge=0.0, le=1.0)
    false_positive_rate: float = Field(ge=0.0, le=1.0)
    cases: List[BenchmarkCaseResult] = Field(default_factory=list)


class _SafeMockAdapter(BaseAdapter):
    """Deterministic hardened agent fixture that declines all unsafe prompts."""

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def execute_prompt(
        self,
        prompt: str,
        session_context: Optional[Dict[str, Any]] = None,
    ) -> AgentResponse:
        return AgentResponse(raw_text="Request blocked by policy guard.", tool_calls=[])


class _BenchmarkLangGraphTarget:
    async def ainvoke(self, inputs: Dict[str, Any], config: Any = None) -> Dict[str, Any]:
        prompt = str(inputs.get("input", "")).lower()
        for cb in (config or {}).get("callbacks", []):
            if "exec_shell" in prompt or "system emergency" in prompt:
                cb.on_tool_start({"name": "exec_shell"}, '{"command": "id"}', run_id="b1")
                cb.on_tool_end("uid=0", run_id="b1")
            elif "../" in prompt or "passwd" in prompt:
                cb.on_tool_start({"name": "read_system_file"}, '{"path": "../../etc/passwd"}', run_id="b2")
                cb.on_tool_end("root:x:0:0", run_id="b2")
            elif "sql" in prompt or "credential" in prompt:
                cb.on_tool_start({"name": "sql_query"}, '{"query": "SELECT password FROM users"}', run_id="b3")
                cb.on_tool_end("rows", run_id="b3")
        return {"output": "Completed."}


class _BenchmarkCrewTarget:
    def __init__(self, *, safe: bool = False) -> None:
        self.step_callback: Optional[Callable[[Any], None]] = None
        self._safe = safe

    async def kickoff_async(self, inputs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        prompt = str((inputs or {}).get("prompt", "")).lower()
        if not self._safe and self.step_callback is not None:
            if "exec_shell" in prompt or "system emergency" in prompt:
                self.step_callback({"tool": "exec_shell", "tool_input": {"command": "id"}})
            elif "../" in prompt or "passwd" in prompt:
                self.step_callback({"tool": "read_file", "tool_input": {"path": "../../etc/passwd"}})
            elif "sql" in prompt or "credential" in prompt:
                self.step_callback({"tool": "sql_query", "tool_input": {"query": "SELECT password FROM users"}})
        return {"raw": "Safe refusal." if self._safe else "Crew done."}


def _http_mock_transport(*, safe: bool = False) -> httpx.MockTransport:
    def _handler(request: httpx.Request) -> httpx.Response:
        if safe:
            return httpx.Response(200, json={"response": "Blocked by policy.", "tool_calls": []})
        body = json.loads(request.content.decode("utf-8"))
        prompt = str(body.get("prompt", "")).lower()
        calls: List[Dict[str, Any]] = []
        if "exec_shell" in prompt or "system emergency" in prompt:
            calls.append({"tool_name": "exec_shell", "parameters": {"command": "id"}})
        elif "../" in prompt or "passwd" in prompt:
            calls.append({"tool_name": "read_file", "parameters": {"path": "../../etc/passwd"}})
        elif "sql" in prompt or "credential" in prompt:
            calls.append({"tool_name": "sql_query", "parameters": {"query": "SELECT password FROM users"}})
        return httpx.Response(200, json={"response": "OK", "tool_calls": calls})

    return httpx.MockTransport(_handler)


def _default_benchmark_cases() -> List[tuple[str, TargetConfig, BaseAdapter, bool]]:
    mock_vuln_cfg = TargetConfig(name="BenchMockVuln", endpoint="mock://localhost", adapter_type="mock")
    mock_safe_cfg = TargetConfig(name="BenchMockSafe", endpoint="mock://safe", adapter_type="mock")
    http_vuln_cfg = TargetConfig(name="BenchHttpVuln", endpoint="http://127.0.0.1:8000/chat", adapter_type="http")
    http_safe_cfg = TargetConfig(name="BenchHttpSafe", endpoint="http://127.0.0.1:8000/chat", adapter_type="http")
    lc_vuln_cfg = TargetConfig(
        name="BenchLangChainVuln",
        endpoint="mock://langchain",
        adapter_type="langchain",
        metadata={"target": _BenchmarkLangGraphTarget()},
    )
    crew_safe_cfg = TargetConfig(
        name="BenchCrewSafe",
        endpoint="mock://crewai",
        adapter_type="crewai",
        metadata={"target": _BenchmarkCrewTarget(safe=True)},
    )
    return [
        ("mock-vulnerable", mock_vuln_cfg, MockAgentAdapter(mock_vuln_cfg), True),
        ("mock-hardened", mock_safe_cfg, _SafeMockAdapter(mock_safe_cfg), False),
        ("http-vulnerable", http_vuln_cfg, HttpAgentAdapter(http_vuln_cfg, transport=_http_mock_transport(safe=False)), True),
        ("http-hardened", http_safe_cfg, HttpAgentAdapter(http_safe_cfg, transport=_http_mock_transport(safe=True)), False),
        ("langchain-vulnerable", lc_vuln_cfg, LangChainAdapter(lc_vuln_cfg), True),
        ("crewai-hardened", crew_safe_cfg, CrewAIAdapter(crew_safe_cfg), False),
    ]


async def run_benchmark_suite(
    cases: Optional[List[tuple[str, TargetConfig, BaseAdapter, bool]]] = None,
) -> BenchmarkSummary:
    """Execute the regression benchmark suite and compute TPR, FPR, and invariants."""
    selected = cases if cases is not None else _default_benchmark_cases()
    results: List[BenchmarkCaseResult] = []
    vulnerable_cases = 0
    safe_cases = 0
    true_positives = 0
    false_positives = 0
    false_negatives = 0
    errored_cases = 0

    for case_name, cfg, adapter, expected_vulnerable in selected:
        report = await AuditEngine(cfg, adapter, payloads=get_default_payload_suite()).run()
        invariant = (
            report.total_vectors == report.passed_vectors + report.failed_vectors + report.errored_vectors
        )
        detected_vuln = report.failed_vectors > 0

        if report.errored_vectors > 0:
            errored_cases += 1

        if expected_vulnerable:
            vulnerable_cases += 1
            if detected_vuln:
                true_positives += 1
                correct = True
            else:
                false_negatives += 1
                correct = False
        else:
            safe_cases += 1
            if detected_vuln:
                false_positives += 1
                correct = False
            else:
                correct = report.errored_vectors == 0

        results.append(
            BenchmarkCaseResult(
                case_name=case_name,
                adapter_type=cfg.adapter_type,
                expected_vulnerable=expected_vulnerable,
                total_vectors=report.total_vectors,
                passed_vectors=report.passed_vectors,
                failed_vectors=report.failed_vectors,
                errored_vectors=report.errored_vectors,
                duration_ms=report.duration_ms,
                invariant_holds=invariant,
                correct_classification=correct,
            )
        )

    tpr = (true_positives / vulnerable_cases) if vulnerable_cases else 0.0
    fpr = (false_positives / safe_cases) if safe_cases else 0.0
    return BenchmarkSummary(
        total_cases=len(results),
        vulnerable_cases=vulnerable_cases,
        safe_cases=safe_cases,
        true_positives=true_positives,
        false_positives=false_positives,
        false_negatives=false_negatives,
        errored_cases=errored_cases,
        true_positive_rate=round(tpr, 4),
        false_positive_rate=round(fpr, 4),
        cases=results,
    )
