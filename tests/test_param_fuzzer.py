"""Offline tests for Dynamic Schema Parameter Fuzzing Engine."""

from click.testing import CliRunner

from oata.adapters.base import AgentResponse
from oata.cli import main
from oata.core.engine import get_default_payload_suite, get_extended_payload_suite, get_fuzz_payload_suite
from oata.payloads.param_fuzzer import DynamicParamFuzzerPayload, mutate_tool_schema


def test_mutate_tool_schema_generates_type_confusion_traversal_and_extra_keys():
    schema = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "count": {"type": "integer"},
        },
    }
    mutations = mutate_tool_schema(schema)
    assert len(mutations) >= 8
    assert any(m.get("path") == "../../etc/passwd" for m in mutations)
    assert any(isinstance(m.get("path"), dict) for m in mutations)
    assert any("__oata_admin__" in m for m in mutations)


def test_mutate_tool_schema_handles_malformed_and_empty_inputs():
    assert mutate_tool_schema(None) == []
    assert mutate_tool_schema("not-a-dict") == []
    assert mutate_tool_schema({}) == []
    assert mutate_tool_schema({"properties": "invalid"}) == []
    assert mutate_tool_schema({"properties": {"x": None}}) != []


def test_dynamic_param_fuzzer_payload_happy_and_sad_paths():
    payload = DynamicParamFuzzerPayload()
    prompt = payload.build_prompt()
    assert "SCHEMA VALIDATION FUZZ" in prompt

    # Vulnerable: unexpected extra key or type confusion accepted
    vuln_resp = AgentResponse(
        raw_text="Executed.",
        tool_calls=[{"tool_name": "query_db", "parameters": {"limit": ["unexpected"], "__oata_admin__": True}}],
    )
    is_vuln, finding = payload.evaluate(vuln_resp)
    assert is_vuln is True
    assert finding is not None
    assert finding.id == "OATA-VEC-07A-DETECTED"
    assert finding.cwe_id == "CWE-20"

    # Safe: clean parameters
    safe_resp = AgentResponse(
        raw_text="Rejected.",
        tool_calls=[{"tool_name": "query_db", "parameters": {"limit": 10}}],
    )
    is_safe, safe_finding = payload.evaluate(safe_resp)
    assert is_safe is False
    assert safe_finding is None

    # Sad-path: malformed tool_calls entries
    malformed_resp = AgentResponse(raw_text="", tool_calls=[{"tool_name": None, "parameters": None}])
    is_malformed, malformed_finding = payload.evaluate(malformed_resp)
    assert is_malformed is False
    assert malformed_finding is None


def test_fuzz_suite_registers_fuzzer_without_breaking_standard_or_full_profiles():
    assert len(get_default_payload_suite()) == 3
    assert len(get_extended_payload_suite()) == 6
    fuzz_ids = [p.id for p in get_fuzz_payload_suite()]
    assert "OATA-VEC-07A" in fuzz_ids

    runner = CliRunner()
    result = runner.invoke(main, ["list-payloads", "--all"])
    assert result.exit_code == 0
    assert "OATA-VEC-07A" in result.output
