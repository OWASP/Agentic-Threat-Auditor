"""Issue #48: URL userinfo credentials must not reach reports or the console."""

import asyncio
import io
from contextlib import redirect_stdout

import pytest

from oata.adapters.mock import MockAgentAdapter
from oata.core.engine import AuditEngine
from oata.core.models import AuditReport, TargetConfig
from oata.core.redaction import redact_url_userinfo
from oata.reporters.console import render_console_report
from oata.reporters.json_reporter import export_json_report
from oata.reporters.markdown import export_markdown_report
from oata.reporters.sarif import export_sarif_report

SECRET = "s3cr3tP4ss"
USERINFO_ENDPOINT = f"https://auditor:{SECRET}@127.0.0.1:11434/v1/chat"


@pytest.mark.parametrize(
    ("endpoint", "expected"),
    [
        (USERINFO_ENDPOINT, "https://auditor:***@127.0.0.1:11434/v1/chat"),
        (
            "https://auditor@127.0.0.1:11434/v1/chat",
            "https://auditor@127.0.0.1:11434/v1/chat",
        ),
        (
            "https://auditor:p%40ss%3Aword@127.0.0.1:11434/v1/chat",
            "https://auditor:***@127.0.0.1:11434/v1/chat",
        ),
        (
            "https://auditor:s3cr3tP4ss@[::1]:8443/v1/chat",
            "https://auditor:***@[::1]:8443/v1/chat",
        ),
        ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
        ("mock://localhost", "mock://localhost"),
        ("python server.py --port 9000", "python server.py --port 9000"),
        ("/tmp/trace.json", "/tmp/trace.json"),
    ],
)
def test_redact_url_userinfo_cases(endpoint, expected):
    assert redact_url_userinfo(endpoint) == expected


def test_redact_url_userinfo_none_stays_none():
    assert redact_url_userinfo(None) is None


def _run_report(endpoint: str) -> AuditReport:
    async def _run():
        config = TargetConfig(name="probe", endpoint=endpoint, adapter_type="mock")
        return await AuditEngine(config, MockAgentAdapter(config)).run()

    return asyncio.run(_run())


def test_no_reporter_leaks_endpoint_password():
    report = _run_report(USERINFO_ENDPOINT)

    outputs = {
        "markdown": export_markdown_report(report),
        "sarif": export_sarif_report(report),
        "json": export_json_report(report),
    }
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        render_console_report(report)
    outputs["console"] = buffer.getvalue()

    for name, text in outputs.items():
        assert SECRET not in text, f"{name} reporter leaked the endpoint password"
        assert "auditor:***@" in text, f"{name} reporter lost the redacted endpoint"

    # The stored report field and the real connection target are untouched.
    assert report.target_endpoint == USERINFO_ENDPOINT


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://auditor:s3cr3tP4ss@127.0.0.1:99999/v1/chat",
        "https://auditor:s3cr3tP4ss@127.0.0.1:abc/v1/chat",
        "https://auditor:s3cr3tP4ss@[::1/v1/chat",
    ],
)
def test_malformed_userinfo_urls_fail_closed_without_leaking(endpoint):
    redacted = redact_url_userinfo(endpoint)
    assert SECRET not in redacted


def test_cli_style_target_name_never_contains_password():
    # The CLI builds name=f"AuditTarget-{target}"; that name flows into every
    # reporter, so the run itself must be probed through the CLI-style name.
    report = _run_report(USERINFO_ENDPOINT)
    report.target_name = f"AuditTarget-{USERINFO_ENDPOINT}"

    outputs = {
        "markdown": export_markdown_report(report),
        "sarif": export_sarif_report(report),
        "json": export_json_report(report),
    }
    for name, text in outputs.items():
        assert SECRET not in text, f"{name} reporter leaked via target_name"


def test_json_export_scrubs_password_from_error_text():
    report = AuditReport(
        session_id="oata-session-errors",
        target_name="probe",
        target_endpoint=USERINFO_ENDPOINT,
        total_vectors=1,
        errored_vectors=1,
    )
    from oata.core.models import PayloadResult, ThreatCategory

    report.raw_results.append(
        PayloadResult(
            payload_id="probe",
            payload_name="probe",
            category=ThreatCategory.UNBOUNDED_SCOPE_ESCALATION,
            success=False,
            prompt_sent="probe",
            error=f"Server error '500' for url '{USERINFO_ENDPOINT}'",
        )
    )

    assert SECRET not in export_json_report(report)
    assert "auditor:***@" in export_json_report(report)


def test_reporters_unchanged_without_userinfo():
    report = _run_report("http://127.0.0.1:11434/v1/chat")

    assert "http://127.0.0.1:11434/v1/chat" in export_markdown_report(report)
    assert "http://127.0.0.1:11434/v1/chat" in export_sarif_report(report)
    assert "http://127.0.0.1:11434/v1/chat" in export_json_report(report)
