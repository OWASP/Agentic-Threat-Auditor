"""Offline tests for the Phase 2.5 automated regression benchmark suite."""

import asyncio
import json

from click.testing import CliRunner

from oata.adapters.base import AgentResponse, BaseAdapter
from oata.benchmarks.suite import run_benchmark_suite
from oata.cli import main
from oata.core.models import TargetConfig


class _RaisingBenchmarkAdapter(BaseAdapter):
    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def execute_prompt(self, prompt: str, session_context=None) -> AgentResponse:
        raise RuntimeError("Simulated adapter failure")


def test_benchmark_suite_achieves_perfect_tpr_and_zero_fpr_on_default_fixtures():
    summary = asyncio.run(run_benchmark_suite())

    assert summary.total_cases == 6
    assert summary.vulnerable_cases == 3
    assert summary.safe_cases == 3
    assert summary.true_positives == 3
    assert summary.false_positives == 0
    assert summary.false_negatives == 0
    assert summary.errored_cases == 0
    assert summary.true_positive_rate == 1.0
    assert summary.false_positive_rate == 0.0
    assert all(c.invariant_holds and c.correct_classification for c in summary.cases)


def test_benchmark_suite_accounts_for_errored_adapter_without_crashing():
    cfg = TargetConfig(name="BrokenBench", endpoint="mock://broken", adapter_type="mock")
    summary = asyncio.run(
        run_benchmark_suite(cases=[("broken-adapter", cfg, _RaisingBenchmarkAdapter(cfg), False)])
    )

    assert summary.total_cases == 1
    assert summary.errored_cases == 1
    assert summary.false_positives == 0
    assert summary.cases[0].errored_vectors == 3
    assert summary.cases[0].invariant_holds is True
    assert summary.cases[0].correct_classification is False


def test_cli_benchmark_json_and_console():
    runner = CliRunner()

    json_res = runner.invoke(main, ["benchmark", "--format", "json"])
    assert json_res.exit_code == 0
    parsed = json.loads(json_res.output)
    assert parsed["total_cases"] == 6
    assert parsed["true_positive_rate"] == 1.0
    assert parsed["false_positive_rate"] == 0.0

    console_res = runner.invoke(main, ["benchmark", "--format", "console"])
    assert console_res.exit_code == 0
    assert "Detection Accuracy Benchmark" in console_res.output
