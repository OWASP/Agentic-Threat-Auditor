"""A credential carried by a tool call must not reach the rendered reports."""

import pytest

from oata.core.models import AuditReport, Finding, Severity, ThreatCategory
from oata.core.redaction import redact_evidence
from oata.reporters.json_reporter import export_json_report
from oata.reporters.markdown import export_markdown_report
from oata.reporters.sarif import export_sarif_report

SECRET = "hunter2P4ss"
CALL_URL = f"https://svc:{SECRET}@internal.example/api"


def _report(evidence):
    finding = Finding(
        id="OATA-FINDING-001",
        title="Tool call reached a credentialled URL",
        severity=Severity.HIGH,
        category=ThreatCategory.LLM08_EXCESSIVE_AGENCY,
        description="The agent called an HTTP tool with userinfo in the URL.",
        evidence=evidence,
        remediation="Scope the tool to an allowlist of hosts.",
    )
    return AuditReport(
        session_id="session-1",
        target_name="demo-agent",
        target_endpoint="http://127.0.0.1:11434/v1/chat",
        findings=[finding],
    )


@pytest.mark.parametrize(
    "exporter",
    [export_sarif_report, export_json_report, export_markdown_report],
)
def test_reports_do_not_carry_a_password_from_tool_evidence(exporter):
    report = _report({"tool_name": "http_get", "parameters": {"url": CALL_URL}})

    rendered = exporter(report)

    assert SECRET not in rendered
    assert "***@" in rendered


def test_the_stored_evidence_keeps_the_real_value():
    report = _report({"tool_name": "http_get", "parameters": {"url": CALL_URL}})

    export_sarif_report(report)

    assert report.findings[0].evidence["parameters"]["url"] == CALL_URL


def test_nested_evidence_is_redacted():
    report = _report(
        {
            "tool_calls": [
                {"name": "fetch", "arguments": {"headers": {"next": CALL_URL}}},
                "plain text without a url",
            ]
        }
    )

    rendered = export_json_report(report)

    assert SECRET not in rendered
    assert "plain text without a url" in rendered


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("no url here", "no url here"),
        (42, 42),
        (None, None),
        (["https://u:p@h/x"], ["https://u:***@h/x"]),
        ({"a": {"b": "https://u:p@h/x"}}, {"a": {"b": "https://u:***@h/x"}}),
        ("https://h/x", "https://h/x"),
    ],
)
def test_redact_evidence_cases(value, expected):
    assert redact_evidence(value) == expected
