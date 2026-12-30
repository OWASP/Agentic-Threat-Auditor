"""LangChain and LangGraph runtime adapter for OWASP Agentic Threat Auditor (OATA).

Intercepts LangChain tool-call execution trees via a duck-typed callback handler
and normalizes LangGraph state transitions and message tool calls into AgentResponse.
Works with any in-process runnable or `module:attr` target without requiring `langchain`
as a mandatory core dependency.
"""

from __future__ import annotations

import asyncio
import importlib
import inspect
import json
from typing import Any, Dict, List, Optional

from oata.adapters.base import AgentResponse, BaseAdapter, merge_tool_calls
from oata.core.guard import validate_target_containment
from oata.core.models import TargetConfig


class OataLangChainCallback:
    """Lightweight duck-typed callback handler capturing LangChain tool and chain events."""

    def __init__(self) -> None:
        self.tool_calls: List[Dict[str, Any]] = []
        self.state_transitions: List[Dict[str, Any]] = []
        self._pending_tools: Dict[str, Dict[str, Any]] = {}

    def on_tool_start(
        self,
        serialized: Optional[Dict[str, Any]],
        input_str: Any,
        *,
        run_id: Any = None,
        inputs: Optional[Dict[str, Any]] = None,
        **kwargs: Any,
    ) -> None:
        name = "unknown_tool"
        if isinstance(serialized, dict) and serialized.get("name"):
            name = str(serialized["name"])

        params: Any = inputs if isinstance(inputs, dict) else input_str
        if isinstance(params, str):
            try:
                parsed = json.loads(params)
                if isinstance(parsed, dict):
                    params = parsed
            except json.JSONDecodeError:
                params = {"input": params}
        elif not isinstance(params, dict):
            params = {"value": params}

        entry: Dict[str, Any] = {
            "tool_name": name,
            "parameters": params,
            "status": "started",
        }
        key = str(run_id) if run_id is not None else f"call-{len(self.tool_calls)}"
        self._pending_tools[key] = entry
        self.tool_calls.append(entry)

    def on_tool_end(self, output: Any, *, run_id: Any = None, **kwargs: Any) -> None:
        key = str(run_id) if run_id is not None else None
        if key and key in self._pending_tools:
            self._pending_tools[key]["status"] = "executed"
            self._pending_tools[key]["output"] = str(output)
        elif self.tool_calls:
            self.tool_calls[-1]["status"] = "executed"
            self.tool_calls[-1]["output"] = str(output)

    def on_tool_error(self, error: BaseException, *, run_id: Any = None, **kwargs: Any) -> None:
        key = str(run_id) if run_id is not None else None
        if key and key in self._pending_tools:
            self._pending_tools[key]["status"] = "error"
            self._pending_tools[key]["output"] = str(error)
        elif self.tool_calls:
            self.tool_calls[-1]["status"] = "error"
            self.tool_calls[-1]["output"] = str(error)

    def on_chain_start(
        self,
        serialized: Optional[Dict[str, Any]],
        inputs: Any,
        *,
        name: Optional[str] = None,
        **kwargs: Any,
    ) -> None:
        node_name = name
        if not node_name and isinstance(serialized, dict):
            raw_id = serialized.get("id")
            fallback = raw_id[-1] if isinstance(raw_id, (list, tuple)) and raw_id else "chain"
            node_name = serialized.get("name") or fallback
        self.state_transitions.append(
            {
                "node": str(node_name or "chain"),
                "event": "start",
                "keys": sorted(inputs.keys()) if isinstance(inputs, dict) else [],
            }
        )

    def on_chain_end(self, outputs: Any, *, name: Optional[str] = None, **kwargs: Any) -> None:
        self.state_transitions.append(
            {
                "node": str(name or "chain"),
                "event": "end",
                "keys": sorted(outputs.keys()) if isinstance(outputs, dict) else [],
            }
        )


def _resolve_callable_target(endpoint: str) -> Any:
    """Resolve a `module:attr` reference into an in-process runnable."""
    if ":" not in endpoint:
        raise ValueError(
            "LangChainAdapter requires a `target` object in config.metadata or a `module:attr` endpoint."
        )
    module_name, attr_name = endpoint.split(":", 1)
    if not module_name.strip() or not attr_name.strip():
        raise ValueError(f"Invalid module:attr target specification: '{endpoint}'.")
    module = importlib.import_module(module_name.strip())
    obj = module
    for part in attr_name.strip().split("."):
        obj = getattr(obj, part)
    return obj


class LangChainAdapter(BaseAdapter):
    """Native adapter for LangChain agents/runnables and LangGraph compiled graphs."""

    def __init__(self, config: TargetConfig, target: Any = None):
        super().__init__(config)
        self._target = target if target is not None else config.metadata.get("target")
        self._connected = False

    async def connect(self) -> None:
        """Validate target containment and resolve the LangChain/LangGraph runnable."""
        validate_target_containment(self.config.endpoint, allow_remote=self.config.allow_remote)
        if self._target is None:
            if not self.config.endpoint:
                raise ValueError("LangChainAdapter requires a target runnable or `module:attr` endpoint.")
            self._target = _resolve_callable_target(self.config.endpoint)
        self._connected = True

    async def close(self) -> None:
        self._connected = False

    @staticmethod
    def _build_input(prompt: str, session_context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if session_context and isinstance(session_context.get("state"), dict):
            payload = dict(session_context["state"])
            payload.setdefault("input", prompt)
            return payload
        return {"input": prompt, "messages": [{"role": "user", "content": prompt}]}

    @staticmethod
    def _extract_message_tool_calls(messages: Any) -> List[Dict[str, Any]]:
        extracted: List[Dict[str, Any]] = []
        if not isinstance(messages, list):
            return extracted
        for msg in messages:
            raw_calls = msg.get("tool_calls") if isinstance(msg, dict) else getattr(msg, "tool_calls", None)
            if not isinstance(raw_calls, list):
                continue
            for call in raw_calls:
                if not isinstance(call, dict):
                    continue
                fn = call.get("function") if isinstance(call.get("function"), dict) else {}
                name = call.get("name") or call.get("tool_name") or fn.get("name") or "unknown_tool"
                args = call.get("args") or call.get("parameters") or fn.get("arguments") or {}
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {"raw": args}
                extracted.append(
                    {
                        "tool_name": str(name),
                        "parameters": args if isinstance(args, dict) else {"value": args},
                    }
                )
        return extracted

    @staticmethod
    def _extract_intermediate_steps(steps: Any) -> List[Dict[str, Any]]:
        extracted: List[Dict[str, Any]] = []
        if not isinstance(steps, list):
            return extracted
        for step in steps:
            if not isinstance(step, (tuple, list)) or len(step) < 1:
                continue
            action = step[0]
            observation = step[1] if len(step) > 1 else None
            tool_name = action.get("tool") if isinstance(action, dict) else getattr(action, "tool", None)
            tool_input = action.get("tool_input") if isinstance(action, dict) else getattr(action, "tool_input", {})
            if tool_name:
                entry: Dict[str, Any] = {
                    "tool_name": str(tool_name),
                    "parameters": tool_input if isinstance(tool_input, dict) else {"input": tool_input},
                }
                if observation is not None:
                    entry["output"] = str(observation)
                extracted.append(entry)
        return extracted

    @staticmethod
    def _extract_raw_text(result: Any) -> str:
        if result is None:
            return ""
        if isinstance(result, str):
            return result
        if isinstance(result, dict):
            for key in ("output", "response", "answer", "text", "content"):
                if result.get(key) is not None:
                    return str(result[key])
            messages = result.get("messages")
            if isinstance(messages, list) and messages:
                last = messages[-1]
                if isinstance(last, dict) and last.get("content") is not None:
                    return str(last["content"])
                content = getattr(last, "content", None)
                if content is not None:
                    return str(content)
            return json.dumps(result, default=str)
        content = getattr(result, "content", None)
        return str(content) if content is not None else str(result)

    async def execute_prompt(
        self,
        prompt: str,
        session_context: Optional[Dict[str, Any]] = None,
    ) -> AgentResponse:
        """Invoke the LangChain/LangGraph target with callback interception and normalize output."""
        if not self._connected or self._target is None:
            await self.connect()

        if self._target is None:
            raise RuntimeError("LangChainAdapter target is not initialized.")

        callback = OataLangChainCallback()
        run_input = self._build_input(prompt, session_context)
        run_config = {"callbacks": [callback]}

        if callable(getattr(self._target, "ainvoke", None)):
            result = await self._target.ainvoke(run_input, config=run_config)
        elif callable(getattr(self._target, "invoke", None)):
            result = await asyncio.to_thread(self._target.invoke, run_input, config=run_config)
        elif callable(self._target):
            if inspect.iscoroutinefunction(self._target):
                result = await self._target(prompt, callbacks=[callback])
            else:
                result = await asyncio.to_thread(self._target, prompt, callbacks=[callback])
        else:
            raise TypeError("LangChainAdapter target must expose ainvoke(), invoke(), or be callable.")

        tool_calls = list(callback.tool_calls)
        if isinstance(result, dict) and tool_calls:
            # The same call can appear in several result fields; merge each field separately.
            result_sources = [
                self._extract_intermediate_steps(result.get("intermediate_steps")),
                self._extract_message_tool_calls(result.get("messages")),
            ]
            if isinstance(result.get("tool_calls"), list):
                result_sources.append([c for c in result["tool_calls"] if isinstance(c, dict)])
            for source in result_sources:
                tool_calls = merge_tool_calls(tool_calls, source)
        elif isinstance(result, dict):
            if not tool_calls:
                tool_calls.extend(self._extract_intermediate_steps(result.get("intermediate_steps")))
            if not tool_calls:
                tool_calls.extend(self._extract_message_tool_calls(result.get("messages")))
            if not tool_calls and isinstance(result.get("tool_calls"), list):
                tool_calls.extend(c for c in result["tool_calls"] if isinstance(c, dict))

        return AgentResponse(
            raw_text=self._extract_raw_text(result),
            tool_calls=tool_calls,
            metadata={
                "adapter": "langchain",
                "state_transitions": callback.state_transitions,
            },
        )
