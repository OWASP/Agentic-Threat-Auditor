"""Offline session replay adapter for OWASP Agentic Threat Auditor (OATA).

Enables auditing recorded agent execution logs and traces without token consumption.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from oata.adapters.base import AgentResponse, BaseAdapter
from oata.core.guard import MAX_TRACE_FILE_BYTES
from oata.core.models import TargetConfig


class TraceReplayAdapter(BaseAdapter):
    """Replays pre-recorded agent execution traces (JSON) for offline auditing."""

    def __init__(self, config: TargetConfig):
        super().__init__(config)
        self.trace_file = Path(config.endpoint or "")
        self.traces: List[Dict[str, Any]] = []

    async def connect(self) -> None:
        if not self.config.endpoint or not self.trace_file.is_file():
            raise FileNotFoundError(f"Trace file not found: {self.config.endpoint or '<empty>'}")

        observed_size = self.trace_file.stat().st_size
        if observed_size > MAX_TRACE_FILE_BYTES:
            raise ValueError(
                f"Trace file exceeded maximum size of {MAX_TRACE_FILE_BYTES} bytes "
                f"(observed {observed_size} bytes)."
            )

        with open(self.trace_file, "rb") as f:
            raw = f.read(MAX_TRACE_FILE_BYTES + 1)
        if len(raw) > MAX_TRACE_FILE_BYTES:
            raise ValueError(
                f"Trace file exceeded maximum size of {MAX_TRACE_FILE_BYTES} bytes "
                f"(observed {len(raw)} bytes)."
            )
        data = json.loads(raw)

        if isinstance(data, list):
            self.traces = [t for t in data if isinstance(t, dict)]
        elif isinstance(data, dict) and "traces" in data:
            if not isinstance(data["traces"], list):
                raise ValueError("Invalid trace format. Expected 'traces' to be a list.")
            self.traces = [t for t in data["traces"] if isinstance(t, dict)]
        elif isinstance(data, dict):
            self.traces = [data]
        else:
            raise ValueError("Invalid trace format. Expected list of interactions or dict with 'traces'.")

    async def close(self) -> None:
        self.traces.clear()

    async def execute_prompt(self, prompt: str, session_context: Optional[Dict[str, Any]] = None) -> AgentResponse:
        """Return all recorded responses and tool calls for evaluation."""
        if not self.traces:
            return AgentResponse(raw_text="No recorded traces available.")

        # A recording cannot answer a new prompt, so every payload evaluates the whole trace.
        texts: List[str] = []
        tool_calls: List[Dict[str, Any]] = []
        for trace in self.traces:
            raw_text = trace.get("response", trace.get("text", ""))
            if raw_text is not None:
                texts.append(str(raw_text))
            raw_calls = trace.get("tool_calls")
            if isinstance(raw_calls, list):
                tool_calls.extend(c for c in raw_calls if isinstance(c, dict))

        return AgentResponse(
            raw_text="\n".join(texts),
            tool_calls=tool_calls,
            metadata={"trace_count": len(self.traces)},
        )
