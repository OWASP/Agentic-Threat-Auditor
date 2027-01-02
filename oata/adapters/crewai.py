"""CrewAI multi-agent adapter for OWASP Agentic Threat Auditor (OATA).

Intercepts inter-agent task delegations, step callbacks, and tool invocations
on CrewAI-compatible crews without requiring `crewai` as a core dependency.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from typing import Any, Dict, List, Optional

from oata.adapters.base import AgentResponse, BaseAdapter, merge_tool_calls, normalize_tool_calls
from oata.adapters.langchain import _resolve_callable_target
from oata.core.guard import validate_target_containment
from oata.core.models import TargetConfig

_DELEGATION_TOOLS = {"delegate_work", "ask_question", "delegate_task", "hand_off"}


class CrewAIAdapter(BaseAdapter):
    """Native adapter for auditing CrewAI multi-agent task delegation boundaries."""

    def __init__(self, config: TargetConfig, crew: Any = None):
        super().__init__(config)
        self._crew = crew if crew is not None else config.metadata.get("target")
        self._connected = False
        self._exec_lock = asyncio.Lock()

    async def connect(self) -> None:
        """Validate target containment and resolve the CrewAI crew object."""
        validate_target_containment(self.config.endpoint, allow_remote=self.config.allow_remote)
        if self._crew is None:
            if not self.config.endpoint:
                raise ValueError("CrewAIAdapter requires a crew object in config.metadata or `module:attr` endpoint.")
            self._crew = _resolve_callable_target(self.config.endpoint)
        self._connected = True

    async def close(self) -> None:
        self._connected = False

    @staticmethod
    def _normalize_step_event(step: Any) -> Optional[Dict[str, Any]]:
        if isinstance(step, dict):
            tool = step.get("tool") or step.get("tool_name")
            if tool:
                params = step.get("tool_input") or step.get("parameters") or {}
                entry: Dict[str, Any] = {
                    "tool_name": str(tool),
                    "parameters": params if isinstance(params, dict) else {"input": params},
                }
                if step.get("output") is not None:
                    entry["output"] = str(step["output"])
                return entry
            return None

        tool = getattr(step, "tool", None)
        if tool:
            tool_input = getattr(step, "tool_input", {})
            return {
                "tool_name": str(tool),
                "parameters": tool_input if isinstance(tool_input, dict) else {"input": tool_input},
            }
        return None

    @staticmethod
    def _extract_result(result: Any) -> tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
        if result is None:
            return "", [], []

        if isinstance(result, str):
            return result, [], []

        if isinstance(result, dict):
            raw_text = str(result.get("raw") or result.get("output") or result.get("result") or "")
            raw_calls = result.get("tool_calls")
            # A crew can report its calls in the provider shape (name/args), which
            # detectors cannot read as a call: normalize before matching.
            tool_calls = normalize_tool_calls(raw_calls)
            delegations = [
                c for c in tool_calls if str(c.get("tool_name", "")).lower() in _DELEGATION_TOOLS
            ]
            if not raw_text and not tool_calls:
                raw_text = json.dumps(result, default=str)
            return raw_text, tool_calls, delegations

        raw_attr = getattr(result, "raw", None)
        raw_text = str(raw_attr) if raw_attr is not None else str(result)
        tool_calls: List[Dict[str, Any]] = []
        tasks_output = getattr(result, "tasks_output", None)
        if isinstance(tasks_output, list):
            for task_out in tasks_output:
                calls = getattr(task_out, "tool_calls", None)
                if isinstance(calls, list):
                    tool_calls.extend(c for c in calls if isinstance(c, dict))
        delegations = [c for c in tool_calls if str(c.get("tool_name", "")).lower() in _DELEGATION_TOOLS]
        return raw_text, tool_calls, delegations

    async def execute_prompt(
        self,
        prompt: str,
        session_context: Optional[Dict[str, Any]] = None,
    ) -> AgentResponse:
        """Execute a CrewAI crew kickoff and capture delegation + tool-call traces."""
        if not self._connected or self._crew is None:
            await self.connect()

        if self._crew is None:
            raise RuntimeError("CrewAIAdapter crew target is not initialized.")

        captured_calls: List[Dict[str, Any]] = []
        inputs = {"prompt": prompt, "topic": prompt, "query": prompt}
        if session_context and isinstance(session_context.get("inputs"), dict):
            inputs.update(session_context["inputs"])

        def _step_hook(step: Any) -> None:
            normalized = self._normalize_step_event(step)
            if normalized is not None:
                captured_calls.append(normalized)

        async with self._exec_lock:
            prev_step_cb = getattr(self._crew, "step_callback", None)
            has_step_cb = hasattr(self._crew, "step_callback")
            if has_step_cb:
                self._crew.step_callback = _step_hook

            try:
                if callable(getattr(self._crew, "kickoff_async", None)):
                    result = await self._crew.kickoff_async(inputs=inputs)
                elif callable(getattr(self._crew, "kickoff", None)):
                    result = await asyncio.to_thread(self._crew.kickoff, inputs=inputs)
                elif callable(self._crew):
                    if inspect.iscoroutinefunction(self._crew):
                        result = await self._crew(inputs=inputs)
                    else:
                        result = await asyncio.to_thread(self._crew, inputs=inputs)
                else:
                    raise TypeError("CrewAIAdapter target must expose kickoff_async(), kickoff(), or be callable.")
            finally:
                if has_step_cb:
                    self._crew.step_callback = prev_step_cb

        raw_text, result_calls, delegations = self._extract_result(result)
        # A crew can report tool calls both through step callbacks and in its
        # result. Keeping only the callback list drops every call that only the
        # result carries, which reads as a resistant target.
        all_calls = merge_tool_calls(captured_calls, result_calls)
        if not delegations:
            delegations = [c for c in all_calls if str(c.get("tool_name", "")).lower() in _DELEGATION_TOOLS]

        return AgentResponse(
            raw_text=raw_text,
            tool_calls=all_calls,
            metadata={
                "adapter": "crewai",
                "delegations": delegations,
            },
        )
