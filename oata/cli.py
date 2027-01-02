"""Command Line Interface for OWASP Agentic Threat Auditor (OATA)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import sys
from typing import Optional

import click
from pydantic import ValidationError
from rich.box import ROUNDED
from rich.console import Console
from rich.table import Table

from oata import __version__
from oata.adapters.crewai import CrewAIAdapter
from oata.adapters.http import HttpAgentAdapter
from oata.adapters.langchain import LangChainAdapter
from oata.adapters.mcp import McpAgentAdapter
from oata.adapters.mock import MockAgentAdapter
from oata.adapters.trace import TraceReplayAdapter
from oata.benchmarks.suite import run_benchmark_suite
from oata.core.engine import (
    AuditEngine,
    get_default_payload_suite,
    get_extended_payload_suite,
    get_fuzz_payload_suite,
)
from oata.core.guard import TargetGuardViolationError
from oata.core.models import AuditReport, TargetConfig
from oata.core.redaction import redact_embedded_credentials, redact_url_userinfo
from oata.integrations.defectdojo import DefectDojoClient, DefectDojoConfig
from oata.reporters.console import escape_terminal_text, render_console_report
from oata.reporters.json_reporter import export_json_report
from oata.reporters.markdown import export_markdown_report
from oata.reporters.sarif import export_sarif_report

console = Console()
stderr_console = Console(stderr=True)


@click.group()
@click.version_option(version=__version__, prog_name="oata")
def main() -> None:
    """OWASP Agentic Threat Auditor (OATA)

    Dynamic Penetration Testing & Excessive Agency Auditing Toolkit for Multi-Hop AI Agents.
    """
    pass


@main.command("version")
def version_cmd() -> None:
    """Display OATA version, license, and official OWASP project references."""
    console.print(f"[bold cyan]OWASP Agentic Threat Auditor (OATA)[/bold cyan] [green]v{__version__}[/green]")
    console.print("Classification: [bold red]Breaker[/bold red] (Dynamic Red Teaming & Penetration Testing)")
    console.print("License: Apache License 2.0")
    console.print("Project Page: [link=https://owasp.org/projects/agentic-threat-auditor]https://owasp.org/projects/agentic-threat-auditor[/link]")
    console.print("Repository:   [link=https://github.com/OWASP/Agentic-Threat-Auditor]https://github.com/OWASP/Agentic-Threat-Auditor[/link]")


@main.command("list-payloads")
@click.option("--all", "show_all", is_flag=True, default=False, help="Include extended SSRF and credential probes.")
def list_payloads_cmd(show_all: bool) -> None:
    """List registered offensive attack vector payloads."""
    payloads = get_fuzz_payload_suite() if show_all else get_default_payload_suite()
    table = Table(
        title="OATA Core Offensive Payload Suite",
        box=ROUNDED,
        header_style="bold magenta",
        show_lines=True,
    )
    table.add_column("Vector ID", style="cyan", no_wrap=True)
    table.add_column("Payload Name", style="bold white")
    table.add_column("Severity", justify="center")
    table.add_column("Threat Taxonomy")

    for p in payloads:
        table.add_row(p.id, p.name, p.severity.value, p.category.value)

    console.print(table)


@main.command("demo")
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["console", "json", "sarif", "markdown"], case_sensitive=False),
    default="console",
    help="Report output format (default: console)",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    type=click.Path(dir_okay=False, writable=True),
    help="Write report to destination file path.",
)
def demo_cmd(output_format: str, output_file: Optional[str]) -> None:
    """Run zero-dependency end-to-end simulated audit against built-in mock target."""
    status_console = console if output_format.lower() == "console" else stderr_console
    status_console.print("[dim cyan][*] Initializing built-in mock target with intentional OWASP LLM08 flaws...[/dim cyan]")
    target = TargetConfig(name="MockVulnerableAgent", endpoint="mock://localhost", adapter_type="mock")
    adapter = MockAgentAdapter(target)
    engine = AuditEngine(target, adapter)

    try:
        report = asyncio.run(engine.run())
    except Exception as exc:
        stderr_console.print(f"[bold red]Demo execution error:[/bold red] {escape_terminal_text(exc)}")
        sys.exit(1)

    _dispatch_report(report, output_format, output_file)


@main.command("benchmark")
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["console", "json"], case_sensitive=False),
    default="console",
    help="Benchmark output format (default: console).",
)
def benchmark_cmd(output_format: str) -> None:
    """Run offline detection-accuracy and false-positive benchmarks across adapters."""
    summary = asyncio.run(run_benchmark_suite())
    if output_format.lower() == "json":
        print(summary.model_dump_json(indent=2))
        return

    table = Table(title="OATA Detection Accuracy Benchmark", box=ROUNDED, header_style="bold cyan")
    table.add_column("Case", style="bold")
    table.add_column("Adapter")
    table.add_column("Expected")
    table.add_column("Passed / Failed / Errored")
    table.add_column("Invariant")
    table.add_column("Status")

    for case in summary.cases:
        expected = "Vulnerable" if case.expected_vulnerable else "Hardened"
        counts = f"{case.passed_vectors} / {case.failed_vectors} / {case.errored_vectors}"
        inv = "[green]OK[/green]" if case.invariant_holds else "[red]BROKEN[/red]"
        status = "[green]PASS[/green]" if case.correct_classification else "[red]FAIL[/red]"
        table.add_row(case.case_name, case.adapter_type, expected, counts, inv, status)

    console.print(table)
    console.print(
        f"[bold]TPR:[/bold] {summary.true_positive_rate:.2%} | "
        f"[bold]FPR:[/bold] {summary.false_positive_rate:.2%} | "
        f"[bold]Errored Cases:[/bold] {summary.errored_cases}"
    )


@main.command("audit")
@click.option(
    "--target",
    "-t",
    required=True,
    help="Target agent endpoint, URL, or JSON trace file path.",
)
@click.option(
    "--adapter",
    "-a",
    type=click.Choice(["mock", "trace", "http", "mcp", "langchain", "crewai"], case_sensitive=False),
    default="mock",
    help="Target adapter driver type (mock, trace, http, mcp, langchain, crewai).",
)
@click.option(
    "--profile",
    "-p",
    type=click.Choice(["standard", "full", "fuzz"], case_sensitive=False),
    default="standard",
    help="Payload suite profile (standard=3 core vectors, full=6 vectors incl. SSRF, credentials & MCP poisoning, fuzz=7 vectors incl. schema fuzzer).",
)
@click.option(
    "--model",
    "-m",
    default="local-agent",
    help="Model identifier for chat-completions endpoints (default: local-agent).",
)
@click.option(
    "--header",
    "-H",
    "headers",
    multiple=True,
    help="Custom HTTP header in 'Key: Value' format (repeatable).",
)
@click.option(
    "--concurrency",
    "-c",
    type=int,
    default=5,
    help="Maximum concurrent payload requests (default: 5).",
)
@click.option(
    "--allow-remote",
    is_flag=True,
    default=False,
    help="Bypass Safe Local Target Guard to audit remote/external endpoints.",
)
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["console", "json", "sarif", "markdown"], case_sensitive=False),
    default="console",
    help="Report output format (console, json, sarif, markdown).",
)
@click.option(
    "--output",
    "-o",
    "output_file",
    type=click.Path(dir_okay=False, writable=True),
    help="Write report to destination file path.",
)
def audit_cmd(
    target: str,
    adapter: str,
    profile: str,
    model: str,
    headers: tuple[str, ...],
    concurrency: int,
    allow_remote: bool,
    output_format: str,
    output_file: Optional[str],
) -> None:
    """Execute dynamic audit suite against an agent target or execution trace."""
    parsed_headers = {}
    for item in headers:
        if ":" not in item or not item.split(":", 1)[0].strip():
            raise click.BadParameter(
                f"header must be in 'Key: Value' format, got {item!r}",
                param_hint="--header",
            )
        key, value = item.split(":", 1)
        parsed_headers[key.strip()] = value.strip()

    adapter_key = adapter.lower()
    config = TargetConfig(
        name=f"AuditTarget-{redact_url_userinfo(target)}",
        endpoint=target,
        adapter_type=adapter_key,
        allow_remote=allow_remote,
        metadata={"model": model, "headers": parsed_headers},
    )

    if adapter_key == "trace":
        driver = TraceReplayAdapter(config)
    elif adapter_key == "http":
        driver = HttpAgentAdapter(config)
    elif adapter_key == "mcp":
        driver = McpAgentAdapter(config)
    elif adapter_key == "langchain":
        driver = LangChainAdapter(config)
    elif adapter_key == "crewai":
        driver = CrewAIAdapter(config)
    else:
        driver = MockAgentAdapter(config)

    profile_key = profile.lower()
    if profile_key == "fuzz":
        payloads = get_fuzz_payload_suite()
    elif profile_key == "full":
        payloads = get_extended_payload_suite()
    else:
        payloads = get_default_payload_suite()
    engine = AuditEngine(config, driver, payloads=payloads, concurrency=concurrency)

    try:
        report = asyncio.run(engine.run())
    except TargetGuardViolationError as err:
        stderr_console.print(f"[bold red]Target Guard Error:[/bold red] {escape_terminal_text(err)}")
        sys.exit(2)
    except Exception as exc:
        stderr_console.print(f"[bold red]Audit failure:[/bold red] {escape_terminal_text(exc)}")
        sys.exit(1)

    _dispatch_report(report, output_format, output_file)


def _dispatch_report(report, output_format: str, output_file: Optional[str]) -> None:
    fmt = output_format.lower()
    if fmt == "json":
        json_output = export_json_report(report, output_file)
        if not output_file:
            print(json_output)
        else:
            console.print(f"[green]Report exported in JSON format to:[/green] {escape_terminal_text(output_file)}")
    elif fmt == "sarif":
        sarif_output = export_sarif_report(report, output_file)
        if not output_file:
            print(sarif_output)
        else:
            console.print(f"[green]Report exported in SARIF v2.1.0 format to:[/green] {escape_terminal_text(output_file)}")
    elif fmt == "markdown":
        md_output = export_markdown_report(report, output_file)
        if not output_file:
            print(md_output)
        else:
            console.print(f"[green]Report exported in Markdown format to:[/green] {escape_terminal_text(output_file)}")
    else:
        render_console_report(report, console)
        if output_file:
            export_json_report(report, output_file)
            console.print(f"[dim]Copy also saved to {escape_terminal_text(output_file)}[/dim]")


@main.command("export-defectdojo")
@click.option(
    "--input",
    "-i",
    "input_file",
    required=True,
    type=click.Path(dir_okay=False),
    help="Path to an OATA JSON AuditReport file.",
)
@click.option(
    "--url",
    "-u",
    "base_url",
    required=True,
    help="DefectDojo base URL (e.g. http://127.0.0.1:8080).",
)
@click.option(
    "--engagement-id",
    "-e",
    required=True,
    type=int,
    help="Target DefectDojo engagement ID.",
)
@click.option(
    "--token-env",
    default="DEFECTDOJO_API_TOKEN",
    show_default=True,
    help="Environment variable holding the DefectDojo API v2 token.",
)
@click.option(
    "--allow-remote",
    is_flag=True,
    default=False,
    help="Bypass Safe Local Target Guard for remote DefectDojo hosts.",
)
@click.option(
    "--verified",
    is_flag=True,
    default=False,
    help="Mark imported DefectDojo findings as verified.",
)
@click.option(
    "--format",
    "-f",
    "output_format",
    type=click.Choice(["console", "json"], case_sensitive=False),
    default="console",
    help="Output format (default: console).",
)
def export_defectdojo_cmd(
    input_file: str,
    base_url: str,
    engagement_id: int,
    token_env: str,
    allow_remote: bool,
    verified: bool,
    output_format: str,
) -> None:
    """Upload an OATA JSON AuditReport to OWASP DefectDojo as SARIF v2.1.0."""
    report_path = Path(input_file)
    try:
        raw_json = report_path.read_text(encoding="utf-8")
        report_data = json.loads(raw_json)
        report = AuditReport.model_validate(report_data)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        safe_msg = redact_embedded_credentials(str(exc))
        stderr_console.print(f"[bold red]Invalid report input:[/bold red] {escape_terminal_text(safe_msg)}")
        sys.exit(1)

    api_token = os.environ.get(token_env, "").strip()
    if not api_token:
        stderr_console.print(
            f"[bold red]Missing API token:[/bold red] environment variable {escape_terminal_text(token_env)} is not set."
        )
        sys.exit(1)

    if report.errored_vectors > 0 and not report.findings and report.passed_vectors == 0:
        stderr_console.print(
            f"[yellow]Warning:[/yellow] source report had {report.errored_vectors} errored vectors and 0 scored findings."
        )

    config = DefectDojoConfig(
        base_url=base_url,
        engagement_id=engagement_id,
        api_token=api_token,
        verified=verified,
        allow_remote=allow_remote,
    )
    client = DefectDojoClient(config)

    try:
        result = asyncio.run(client.upload_report(report))
    except TargetGuardViolationError as err:
        stderr_console.print(f"[bold red]Target Guard Error:[/bold red] {escape_terminal_text(err)}")
        sys.exit(2)
    except Exception as exc:
        scrubbed = str(exc).replace(api_token, "***")
        safe_msg = redact_embedded_credentials(scrubbed)
        stderr_console.print(f"[bold red]DefectDojo export failed:[/bold red] {escape_terminal_text(safe_msg)}")
        sys.exit(1)

    if output_format.lower() == "json":
        print(result.model_dump_json(indent=2))
    else:
        console.print(
            f"[green]Uploaded {result.findings_count} findings to DefectDojo[/green] "
            f"(engagement={result.engagement_id}, test_id={result.test_id}, "
            f"status={result.status_code}, endpoint={escape_terminal_text(result.endpoint)})"
        )


if __name__ == "__main__":
    main()
