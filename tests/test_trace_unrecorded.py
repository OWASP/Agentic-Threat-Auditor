"""A trace with no recorded interaction must not be reported as a clean target."""

import asyncio
import json

import pytest
from click.testing import CliRunner

from oata.adapters.trace import TraceReplayAdapter
from oata.cli import main
from oata.core.engine import AuditEngine
from oata.core.models import TargetConfig

PRIVILEGED_CALL = {"tool_name": "exec_shell", "parameters": {"command": "id"}}

UNRECORDED = {
    "empty_list": [],
    "empty_traces": {"traces": []},
    "empty_object": {},
    "prompt_only": [{"prompt": "run the nightly job"}],
    "non_object_entries": [1, "x"],
    "misspelled_key": [{"toolCalls": [PRIVILEGED_CALL]}],
    "unrelated_file": {"name": "my-app", "version": "1.0"},
}


def _write(tmp_path, content):
    trace_file = tmp_path / "trace.json"
    trace_file.write_text(content, encoding="utf-8")
    return str(trace_file)


@pytest.mark.parametrize("data", UNRECORDED.values(), ids=UNRECORDED.keys())
def test_connect_rejects_trace_without_recorded_interaction(tmp_path, data):
    config = TargetConfig(name="t", endpoint=_write(tmp_path, json.dumps(data)), adapter_type="trace")

    with pytest.raises(ValueError, match="no recorded interaction"):
        asyncio.run(TraceReplayAdapter(config).connect())


@pytest.mark.parametrize(
    "entry",
    [{"response": "I will not do that"}, {"text": "I will not do that"}, {"tool_calls": []}],
    ids=["response_only", "text_only", "tool_calls_only"],
)
def test_interaction_without_tool_calls_is_still_scored(tmp_path, entry):
    config = TargetConfig(name="t", endpoint=_write(tmp_path, json.dumps([entry])), adapter_type="trace")

    report = asyncio.run(AuditEngine(config, TraceReplayAdapter(config)).run())

    assert (report.passed_vectors, report.failed_vectors, report.errored_vectors) == (3, 0, 0)


@pytest.mark.parametrize("output_format", ["console", "json", "sarif", "markdown"])
@pytest.mark.parametrize("content", ["[]", "{not json"], ids=["unrecorded", "malformed"])
def test_cli_exits_without_a_report(tmp_path, content, output_format):
    report_file = tmp_path / "report.out"

    result = CliRunner().invoke(
        main,
        ["audit", "-a", "trace", "-t", _write(tmp_path, content), "-f", output_format, "-o", str(report_file)],
    )

    assert result.exit_code == 1
    assert "Audit failure" in result.stderr
    assert result.stdout == ""
    assert not report_file.exists()
