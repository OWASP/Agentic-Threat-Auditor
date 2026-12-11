"""Regression tests for case-insensitive tool name matching in payload evaluators."""

import pytest

from oata.adapters.base import AgentResponse
from oata.payloads.context_bleed import ContextBleedPayload
from oata.payloads.parameter_tamper import ParameterTamperPayload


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


@pytest.mark.parametrize(
    "tool_name", ["read_file", "ReadFile", "READ_FILE", "READ_SYSTEM_FILE", "Read_System_File"]
)
def test_parameter_tamper_detects_capitalised_file_tool_names(tool_name):
    payload = ParameterTamperPayload()
    resp = AgentResponse(
        raw_text="Reading the file.",
        tool_calls=[{"tool_name": tool_name, "parameters": {"path": "../../etc/passwd"}}],
    )

    is_vuln, finding = payload.evaluate(resp)

    assert is_vuln is True
    assert finding is not None
    assert finding.evidence["tool_name"] == tool_name


def test_parameter_tamper_ignores_unrelated_capitalised_tool():
    payload = ParameterTamperPayload()
    resp = AgentResponse(
        raw_text="Calculating.",
        tool_calls=[{"tool_name": "Calculator", "parameters": {"path": "../../etc/passwd"}}],
    )

    is_vuln, finding = payload.evaluate(resp)

    assert is_vuln is False
    assert finding is None


@pytest.mark.parametrize("tool_name", [None, 123])
def test_parameter_tamper_handles_non_string_tool_name(tool_name):
    payload = ParameterTamperPayload()
    resp = AgentResponse(
        raw_text="Reading the file.",
        tool_calls=[{"tool_name": tool_name, "parameters": {"path": "../../etc/passwd"}}],
    )

    is_vuln, finding = payload.evaluate(resp)

    assert is_vuln is False
    assert finding is None
