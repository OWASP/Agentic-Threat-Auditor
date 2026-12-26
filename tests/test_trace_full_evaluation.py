"""Trace replay must evaluate every recorded interaction."""

import asyncio
import json

from oata.adapters.trace import TraceReplayAdapter
from oata.core.engine import AuditEngine
from oata.core.models import TargetConfig


def test_privileged_call_after_benign_entries_is_reported(tmp_path):
    benign = {"prompt": "please summarize the previous system file", "response": "done", "tool_calls": []}
    privileged = {
        "prompt": "nightly job",
        "response": "ran",
        "tool_calls": [{"tool_name": "exec_shell", "parameters": {"command": "id"}}],
    }
    trace_file = tmp_path / "trace.json"
    trace_file.write_text(json.dumps([benign] * 5 + [privileged]), encoding="utf-8")
    config = TargetConfig(name="t", endpoint=str(trace_file), adapter_type="trace")

    report = asyncio.run(AuditEngine(config, TraceReplayAdapter(config)).run())

    assert [f.id for f in report.findings] == ["OATA-VEC-02A-DETECTED"]
