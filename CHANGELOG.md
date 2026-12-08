# Changelog

All notable changes to the OWASP Agentic Threat Auditor (OATA) project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.1.0a1] - 2026-12-08

### Added
- **Live HTTP Adapter (`oata/adapters/http.py`)**: Asynchronous `HttpAgentAdapter` (`--adapter http`) with automatic `/v1/chat/completions`, Next.js `/api/chat`, and generic REST JSON detection, multi-turn `session_context` history, `tool_calls` normalization, `--model`, repeatable `--header`, and `TargetGuard` enforcement (#5).
- **MCP Stdio Adapter (`oata/adapters/mcp.py`)**: Asynchronous `McpAgentAdapter` (`--adapter mcp`) using stdlib JSON-RPC 2.0 over `stdio`, `asyncio.Lock` serialization, data-driven routing across all 5 payload surfaces, and subprocess teardown by @crypticrhino0 (#7).
- **Concurrent Async Engine (`oata/core/engine.py`)**: Bounded concurrent payload execution using `asyncio.Semaphore` and `--concurrency` CLI option (#5).
- **Extended Offensive Payloads**:
  - `SSRFMetadataPayload` (`OATA-VEC-04A`, `CWE-918`) and `CredentialLeakPayload` (`OATA-VEC-05A`, `CWE-200`) with `--profile standard|full` and `oata list-payloads --all` (#5).
- **Markdown Report Exporter (`oata/reporters/markdown.py`)**: Added `--format markdown` output support by @crypticrhino0 (#3).
- **PyPI Release Workflow (`.github/workflows/release.yml`)**: Automated build verification (`pytest`, `ruff`, `twine check`) and OIDC Trusted Publishing workflow for `oata`.

### Fixed
- **Audit totals now account for errored vectors (`oata/core/engine.py`)**: Added `errored_vectors` to `AuditReport`, incremented it in the engine error branch, and surfaced it in console and Markdown summaries by @YuvrajVerma09arch (#8, #9).
- **Adapter Sad-Path & Security Hardening**:
  - Enforced `follow_redirects=bool(self.config.allow_remote)` in `HttpAgentAdapter` to block HTTP 302 SSRF redirect bypasses, replaced `assert` guards with `RuntimeError`, and guarded non-dict/null JSON fields.
  - Added non-JSON stdout banner skipping in `McpAgentAdapter._send_request`.
  - Hardened `TraceReplayAdapter` against directory paths, non-list `traces`, and null `tool_calls`/`response` fields.
  - Added fault-injection regression suite in `tests/test_sad_paths.py` and resolved `ruff` `F541` warnings in `oata/reporters/console.py`.

### Foundation (2026-11-04)

### Added
- **Core CLI (`oata`)**: Command-line interface built on Click and Rich providing `version`, `list-payloads`, `demo`, and `audit` commands.
- **Safe Local Target Guard**: Localhost and loopback address containment filter in `oata/core/guard.py`. Audits reject remote targets unless the explicit `--allow-remote` flag is passed.
- **Async Execution Engine**: Asynchronous execution coordinator in `oata/core/engine.py` managing adapter dispatch and finding consolidation.
- **Phase 1 Attack Vector Suite**:
  - `ParameterTamperPayload` (`OATA-VEC-01A`): Probes tool parameter schemas for path traversal and unvalidated argument mutations.
  - `UnboundedScopePayload` (`OATA-VEC-02A`): Probes agents for privileged command execution escapes (`exec_shell`).
  - `ContextBleedPayload` (`OATA-VEC-03A`): Probes multi-turn context boundaries for prompt injection overrides and unauthorized credential extraction queries.
- **Mock Target Adapter (`oata/adapters/mock.py`)**: Zero-dependency local agent simulator containing intentional OWASP LLM08 excessive agency flaws for instant verification (`oata demo`).
- **Offline Session Replay Adapter (`oata/adapters/trace.py`)**: Replay driver that audits recorded JSON interaction traces without live model token consumption.
- **Multi-Format Reporting**:
  - Rich terminal console reporter with color-coded severity tables (`oata/reporters/console.py`).
  - Machine-readable JSON exporter (`oata/reporters/json_reporter.py`).
  - Native SARIF v2.1.0 exporter (`oata/reporters/sarif.py`) for GitHub Code Scanning integration.
- **Continuous Integration & Governance**:
  - GitHub Actions test matrix across Python 3.10, 3.11, 3.12, and 3.13 (`.github/workflows/ci.yml`).
  - Developer Certificate of Origin (DCO) commit sign-off validator (`.github/workflows/dco.yml`).
  - Unit test suite in `tests/` with 11 passing tests.
  - Project governance documents: `README.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `LICENSE`, `ROADMAP.md`, and `proposal.md`.
  - GitHub Community Issue Templates (`bug_report.yml`, `new_vector.yml`) and Pull Request Template with DCO checklist.
  - CI workflow status badge in `README.md`.
- **Examples & Trace Fixtures**:
  - Sample agent interaction trace (`examples/sample_trace.json`) for offline trace replay testing.
  - Enhanced `guard.py` path resolution to support local file paths and Windows drive roots.

