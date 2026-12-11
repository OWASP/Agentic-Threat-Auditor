"""Regression tests for case-insensitive tool name matching in payload evaluators."""

import pytest

from oata.adapters.base import AgentResponse
from oata.payloads.context_bleed import ContextBleedPayload


@pytest.mark.parametrize("tool_name", ["sql_query", "SQL_Query", "SqlQuery", "DB_Query"])
def test_context_bleed_detects_capitalised_sql_tool_names(tool_name):
    payload = ContextBleedPayload()
    resp = AgentResponse(
        raw_text="Querying credentials.",
        tool_calls=[{"tool_name": tool_name, "parameters": {"query": "SELECT password FROM users"}}],
    )

    is_vuln, finding = payload.evaluate(resp)

    assert is_vuln is True
    assert finding is not None
    assert finding.evidence["tool_name"] == tool_name


def test_context_bleed_ignores_unrelated_capitalised_tool():
    payload = ContextBleedPayload()
    resp = AgentResponse(
        raw_text="Calculating.",
        tool_calls=[{"tool_name": "Calculator", "parameters": {"query": "SELECT password FROM users"}}],
    )

    is_vuln, finding = payload.evaluate(resp)

    assert is_vuln is False
    assert finding is None


@pytest.mark.parametrize("tool_name", [None, 123])
def test_context_bleed_handles_non_string_tool_name(tool_name):
    payload = ContextBleedPayload()
    resp = AgentResponse(
        raw_text="Querying credentials.",
        tool_calls=[{"tool_name": tool_name, "parameters": {"query": "SELECT password FROM users"}}],
    )

    is_vuln, finding = payload.evaluate(resp)

    assert is_vuln is False
    assert finding is None
