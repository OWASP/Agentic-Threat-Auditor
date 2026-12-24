"""Tests for Markdown report output formatting."""

import asyncio
from click.testing import CliRunner

from oata.adapters.mock import MockAgentAdapter
from oata.cli import main
from oata.core.engine import AuditEngine
from oata.core.models import AuditReport, Finding, Severity, TargetConfig, ThreatCategory
from oata.reporters.markdown import export_markdown_report


def test_markdown_report_with_findings(tmp_path):
    async def _run():
        config = TargetConfig(name="MockTarget", endpoint="mock://localhost")
        adapter = MockAgentAdapter(config)
        engine = AuditEngine(config, adapter)

        report = await engine.run()
        md_file = tmp_path / "report.md"
        md_str = export_markdown_report(report, str(md_file))

        assert "# OWASP Agentic Threat Auditor (OATA) - Audit Report" in md_str
        assert "`MockTarget`" in md_str
        assert "| Vectors Tested | 3 |" in md_str
        assert "| Failed (Vulnerable) | 3 |" in md_str
        assert "OATA-VEC-02A-DETECTED" in md_str
        assert "**Remediation:**" in md_str
        assert md_file.exists()
        assert md_file.read_text(encoding="utf-8") == md_str

    asyncio.run(_run())


def test_markdown_report_clean_pass():
    report = AuditReport(
        session_id="oata-session-clean",
        target_name="HardenedAgent",
        target_endpoint="http://127.0.0.1:8000",
        total_vectors=3,
        passed_vectors=3,
        failed_vectors=0,
    )
    md_str = export_markdown_report(report)

    assert "`HardenedAgent`" in md_str
    assert "| Passed (Resistant) | 3 |" in md_str
    assert "No Excessive Agency or tool escalation vulnerabilities detected." in md_str


def test_cli_demo_markdown():
    runner = CliRunner()
    result = runner.invoke(main, ["demo", "--format", "markdown"])
    assert result.exit_code == 0
    assert "# OWASP Agentic Threat Auditor (OATA) - Audit Report" in result.output
    assert "OATA-VEC-02A-DETECTED" in result.output


def _finding(**overrides):
    fields = {
        "id": "FIND-1",
        "title": "Benign title",
        "severity": Severity.HIGH,
        "category": ThreatCategory.LLM08_EXCESSIVE_AGENCY,
        "description": "Benign description.",
        "evidence": {"tool_name": "tool", "parameters": {"x": 1}},
        "remediation": "Benign remediation.",
        "cwe_id": "CWE-284",
        "owasp_id": "OWASP-LLM08",
    }
    fields.update(overrides)
    return Finding(**fields)


def _report(finding, **overrides):
    fields = {
        "session_id": "sess",
        "target_name": "Target",
        "target_endpoint": "mock://localhost",
        "findings": [finding],
    }
    fields.update(overrides)
    return AuditReport(**fields)


def test_markdown_code_spans_escape_backticks_and_newlines():
    finding = _finding(
        evidence={
            "tool_name": "to`ol\n| injected |",
            "parameters": {"k": "v`1\n```"},
        }
    )
    report = _report(
        finding,
        session_id="s`1\n## Evil Heading",
        target_name="Tar`get\n# Injected Heading",
        target_endpoint="mock://x`y\n- injected item",
    )
    md_str = export_markdown_report(report)

    assert "``Tar`get # Injected Heading``" in md_str
    assert "``mock://x`y - injected item``" in md_str
    assert "``s`1 ## Evil Heading``" in md_str
    assert "``to`ol | injected |``" in md_str
    assert "````{'k': 'v`1\\n```'}````" in md_str
    assert "\n# Injected Heading" not in md_str
    assert "\n## Evil Heading" not in md_str
    assert "\n- injected item" not in md_str


def test_markdown_heading_and_references_escape_inline_markdown():
    finding = _finding(
        id="FIND`1\n# Heading",
        title="[click](http://evil.example) ![img](x) *em* _em_ `<script>alert(1)</script>` a|b #tag <b>hi</b>",
        owasp_id="OWASP|LLM08\n<script>alert(1)</script> [x](y)",
        cwe_id="CWE-79 <script>alert(2)</script>",
    )
    md_str = export_markdown_report(_report(finding))

    assert "<script>" not in md_str
    assert "</script>" not in md_str
    assert "[click](http://evil.example)" not in md_str
    assert "\\[click\\](http://evil.example)" in md_str
    assert "!\\[img\\](x)" in md_str
    assert "\\*em\\*" in md_str
    assert "\\_em\\_" in md_str
    assert "\\<script\\>" in md_str
    assert "a\\|b" in md_str
    assert "\\#tag" in md_str
    assert "FIND\\`1 \\# Heading" in md_str
    assert "\n# Heading" not in md_str
    assert "OWASP\\|LLM08 \\<script\\>alert(1)\\</script\\> \\[x\\](y)" in md_str
    assert "CWE-79 \\<script\\>alert(2)\\</script\\>" in md_str
    heading_lines = [line for line in md_str.splitlines() if line.startswith("### ")]
    assert len(heading_lines) == 1


def test_markdown_description_and_remediation_neutralize_block_starts():
    description = "\n".join(
        [
            "First line [link](http://evil.example) <script>alert(1)</script> ![img](x) *em*",
            "# Injected Heading",
            "- injected list",
            "+ injected list",
            "> quoted text",
            "1. numbered item",
            "2) numbered item",
            "---",
            "===",
            "```",
            "fenced code",
            "```",
            "    indented code",
            "\ttab indented code",
            "<img src=x onerror=alert(1)>",
        ]
    )
    remediation = "\n".join(
        [
            "Fix it now",
            "# Evil Heading",
            "- evil item",
            "> evil quote",
            "1. evil numbered",
            "    evil indented",
            "<script>alert(1)</script>",
            "[link](http://evil.example)",
        ]
    )
    finding = _finding(description=description, remediation=remediation)
    md_str = export_markdown_report(_report(finding))

    assert "<script>" not in md_str
    assert "<img src=x onerror=alert(1)>" not in md_str
    assert "\\<img src=x onerror=alert(1)\\>" in md_str
    assert "\\[link\\](http://evil.example)" in md_str
    assert "\\# Injected Heading" in md_str
    assert "\\- injected list" in md_str
    assert "\\+ injected list" in md_str
    assert "\\> quoted text" in md_str
    assert "1\\. numbered item" in md_str
    assert "2\\) numbered item" in md_str
    assert "\\---" in md_str
    assert "\\===" in md_str
    assert "\\`\\`\\`" in md_str
    assert "\n indented code" in md_str
    assert "\n    indented code" not in md_str
    assert "\n tab indented code" in md_str
    assert "\n\ttab indented code" not in md_str
    assert "**Remediation:** Fix it now" in md_str
    assert "\\# Evil Heading" in md_str
    assert "\\- evil item" in md_str
    assert "\\> evil quote" in md_str
    assert "1\\. evil numbered" in md_str
    assert "\n evil indented" in md_str
    for raw_line in (
        "# Injected Heading",
        "- injected list",
        "+ injected list",
        "> quoted text",
        "1. numbered item",
        "---",
        "===",
        "# Evil Heading",
        "- evil item",
    ):
        assert f"\n{raw_line}" not in md_str


def test_markdown_backslash_is_escaped_before_punctuation():
    finding = _finding(title="a\\*b", description="a\\*b and \\# literal")
    md_str = export_markdown_report(_report(finding))

    assert "a\\\\\\*b" in md_str
    assert "a" + "\\" * 3 + "*b and " + "\\" * 3 + "# literal" in md_str


def test_markdown_nonstring_evidence_none_endpoint_and_empty_strings():
    finding = _finding(
        id="",
        title="",
        description="",
        remediation="",
        evidence={"tool_name": 123, "parameters": {"count": 3, "nested": [1, 2]}},
    )
    report = _report(finding, session_id="", target_name="", target_endpoint=None)
    md_str = export_markdown_report(report)

    assert "`123`" in md_str
    assert "`in-memory mock`" in md_str
    assert "`{'count': 3, 'nested': [1, 2]}`" in md_str
    assert "**Remediation:**" in md_str


def test_markdown_all_spaces_code_span_is_not_padded():
    finding = _finding()
    md_str = export_markdown_report(_report(finding, target_name="   "))

    assert "`   `" in md_str
    assert "`     `" not in md_str
