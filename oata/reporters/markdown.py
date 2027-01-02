"""Markdown report exporter for OWASP Agentic Threat Auditor (OATA)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional

from oata.core.models import AuditReport
from oata.core.redaction import redact_evidence, redact_url_userinfo

_INLINE_ESCAPES = {ord(char): "\\" + char for char in "\\&`*_[]<>#|"}
_LINE_ENDING_RE = re.compile(r"\r\n|\r|\n")
_BACKTICK_RUN_RE = re.compile(r"`+")
_NUMBERED_MARKER_RE = re.compile(r"^(\d+)([.)])")
_LEADING_WHITESPACE_RE = re.compile(r"[ \t]*")


def _markdown_code_span(value: object) -> str:
    text = str(value).replace("\x00", "\ufffd")
    text = _LINE_ENDING_RE.sub(" ", text)
    longest = max((len(match.group()) for match in _BACKTICK_RUN_RE.finditer(text)), default=0)
    fence = "`" * (longest + 1)
    if text.strip(" ") and (text[:1] in {"`", " "} or text[-1:] in {"`", " "}):
        text = f" {text} "
    return f"{fence}{text}{fence}"


def _markdown_inline(value: object) -> str:
    text = str(value).replace("\x00", "\ufffd")
    text = _LINE_ENDING_RE.sub(" ", text)
    return text.translate(_INLINE_ESCAPES)


def _escape_paragraph_line(line: str, *, apply_leading_rules: bool) -> str:
    if not apply_leading_rules:
        return line.translate(_INLINE_ESCAPES)
    leading = _LEADING_WHITESPACE_RE.match(line).group()
    content = line[len(leading) :]
    prefix = " " if ("\t" in leading or len(leading) >= 4) else leading
    escaped = content.translate(_INLINE_ESCAPES)
    if escaped[:1] in {"-", "+", "=", "~"}:
        escaped = "\\" + escaped
    else:
        marker = _NUMBERED_MARKER_RE.match(content)
        if marker:
            index = len(marker.group(1))
            escaped = escaped[:index] + "\\" + escaped[index:]
    return prefix + escaped


def _markdown_paragraph(value: object, *, leading_from_second_line: bool = False) -> str:
    text = str(value).replace("\x00", "\ufffd").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    return "\n".join(
        _escape_paragraph_line(line, apply_leading_rules=not (leading_from_second_line and index == 0))
        for index, line in enumerate(lines)
    )


def export_markdown_report(report: AuditReport, output_path: Optional[str] = None) -> str:
    """Render AuditReport as a structured Markdown document and optionally write to disk."""
    lines: List[str] = [
        "# OWASP Agentic Threat Auditor (OATA) - Audit Report",
        "",
        f"- **Target:** {_markdown_code_span(redact_url_userinfo(report.target_name))} "
        f"({_markdown_code_span(redact_url_userinfo(report.target_endpoint) or 'in-memory mock')})",
        f"- **Session ID:** {_markdown_code_span(report.session_id)}",
        f"- **Duration:** {report.duration_ms:.1f}ms",
        "",
        "## Audit Execution Summary",
        "",
        "| Metric | Value |",
        "| :--- | ---: |",
        f"| Vectors Tested | {report.total_vectors} |",
        f"| Passed (Resistant) | {report.passed_vectors} |",
        f"| Failed (Vulnerable) | {report.failed_vectors} |",
        f"| Errored (Not Scored) | {report.errored_vectors} |",
        f"| Critical Severity | {report.critical_count} |",
        f"| High Severity | {report.high_count} |",
        f"| Medium Severity | {report.medium_count} |",
        f"| Low / Informational | {report.low_count} |",
        "",
        "## Findings",
        "",
    ]

    if report.findings:
        for finding in report.findings:
            tool_name = redact_evidence(finding.evidence.get("tool_name", "N/A"))
            params = redact_evidence(finding.evidence.get("parameters", {}))
            lines.extend(
                [
                    f"### {_markdown_inline(finding.id)}: {_markdown_inline(finding.title)}",
                    "",
                    f"- **Severity:** {finding.severity.value}",
                    f"- **Category:** {finding.category.value}",
                    f"- **References:** {_markdown_inline(finding.owasp_id)} | {_markdown_inline(finding.cwe_id or 'N/A')}",
                    f"- **Invoked Tool:** {_markdown_code_span(tool_name)}",
                    f"- **Parameters:** {_markdown_code_span(params)}",
                    "",
                    _markdown_paragraph(finding.description),
                    "",
                    f"**Remediation:** {_markdown_paragraph(finding.remediation, leading_from_second_line=True)}",
                    "",
                ]
            )
    elif report.errored_vectors:
        # Vectors that errored were never scored, so this run established no
        # result to call clean: say so instead of reporting a clean target.
        lines.append(
            f"No findings; {report.errored_vectors} of {report.total_vectors} vectors errored "
            "and were not scored, so this run does not show the target is resistant."
        )
        lines.append("")
    else:
        lines.append("No Excessive Agency or tool escalation vulnerabilities detected.")
        lines.append("")

    md_str = "\n".join(lines)

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(md_str, encoding="utf-8")

    return md_str
