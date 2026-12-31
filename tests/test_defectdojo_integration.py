"""Offline unit and CLI tests for OWASP DefectDojo SARIF integration (Phase 3.2)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, List

import httpx
import pytest
from click.testing import CliRunner

from oata import __version__
from oata.adapters.mock import MockAgentAdapter
from oata.cli import main
from oata.core.engine import AuditEngine
from oata.core.guard import MAX_REDIRECTS, TargetGuardViolationError
from oata.core.models import AuditReport, TargetConfig
from oata.integrations.defectdojo import DefectDojoClient, DefectDojoConfig

SECRET_TOKEN = "dd-secret-token-99999"
URL_PASS = "s3cr3tDojoPass"


def _sample_report(with_findings: bool = True) -> AuditReport:
    if not with_findings:
        return AuditReport(
            session_id="oata-session-clean",
            target_name="CleanAgent",
            target_endpoint="http://127.0.0.1:8000",
            total_vectors=3,
            passed_vectors=3,
            failed_vectors=0,
        )

    async def _run() -> AuditReport:
        cfg = TargetConfig(name="MockTarget", endpoint="mock://localhost")
        return await AuditEngine(cfg, MockAgentAdapter(cfg)).run()

    return asyncio.run(_run())


def test_defectdojo_config_hides_api_token_in_repr_and_dump():
    cfg = DefectDojoConfig(
        base_url="http://127.0.0.1:8080",
        engagement_id=42,
        api_token=SECRET_TOKEN,
    )
    assert SECRET_TOKEN not in repr(cfg)
    assert "api_token" not in cfg.model_dump()
    assert SECRET_TOKEN not in cfg.model_dump_json()


def test_defectdojo_upload_valid_sarif_multipart():
    captured: Dict[str, Any] = {}
    report = _sample_report(with_findings=True)

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = request.content.decode("utf-8", errors="replace")
        return httpx.Response(
            201,
            json={"test": 101, "engagement": 42},
            request=request,
        )

    async def _run():
        cfg = DefectDojoConfig(
            base_url="http://127.0.0.1:8080/",
            engagement_id=42,
            api_token=SECRET_TOKEN,
        )
        client = DefectDojoClient(cfg, transport=httpx.MockTransport(handler))
        result = await client.upload_report(report)

        assert captured["method"] == "POST"
        assert captured["url"] == "http://127.0.0.1:8080/api/v2/import-scan/"
        assert captured["auth"] == f"Token {SECRET_TOKEN}"
        assert 'name="scan_type"' in captured["body"]
        assert "SARIF" in captured["body"]
        assert __version__ in captured["body"]
        assert "OATA-VEC-02A-DETECTED" in captured["body"]

        assert result.test_id == 101
        assert result.engagement_id == 42
        assert result.findings_count == len(report.findings)
        assert result.status_code == 201
        assert result.endpoint == "http://127.0.0.1:8080/api/v2/import-scan/"

    asyncio.run(_run())


def test_defectdojo_response_parsing_uses_explicit_types():
    def handler_dict_test(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={"test": {"id": 77}, "engagement": 0}, request=request)

    def handler_zero_test(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={"test": 0, "id": 99}, request=request)

    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(base_url="http://127.0.0.1:8080", engagement_id=12, api_token=SECRET_TOKEN)

        res1 = await DefectDojoClient(cfg, transport=httpx.MockTransport(handler_dict_test)).upload_report(report)
        assert res1.test_id == 77
        assert res1.engagement_id == 0

        res2 = await DefectDojoClient(cfg, transport=httpx.MockTransport(handler_zero_test)).upload_report(report)
        assert res2.test_id == 0
        assert res2.engagement_id == 12

    asyncio.run(_run())


def test_defectdojo_blocks_remote_without_allow_remote():
    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(
            base_url="https://dojo.example.com",
            engagement_id=1,
            api_token=SECRET_TOKEN,
            allow_remote=False,
        )
        with pytest.raises(TargetGuardViolationError):
            await DefectDojoClient(cfg).upload_report(report)

    asyncio.run(_run())


def test_defectdojo_blocks_redirect_to_internal_ip_and_strips_auth_on_cross_origin():
    seen_headers: List[Dict[str, str]] = []

    def redirect_to_metadata(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            307,
            headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            request=request,
        )

    def cross_origin_redirect(request: httpx.Request) -> httpx.Response:
        seen_headers.append(dict(request.headers))
        if request.url.host == "dojo1.example.com":
            return httpx.Response(
                307,
                headers={"Location": "https://dojo2.example.com/api/v2/import-scan/"},
                request=request,
            )
        return httpx.Response(201, json={"test": 5}, request=request)

    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(
            base_url="https://dojo1.example.com",
            engagement_id=1,
            api_token=SECRET_TOKEN,
            allow_remote=True,
        )

        with pytest.raises(RuntimeError, match="Blocked redirect"):
            await DefectDojoClient(cfg, transport=httpx.MockTransport(redirect_to_metadata)).upload_report(report)

        res = await DefectDojoClient(cfg, transport=httpx.MockTransport(cross_origin_redirect)).upload_report(report)
        assert res.test_id == 5
        assert len(seen_headers) == 2
        assert "authorization" in seen_headers[0]
        assert "authorization" not in seen_headers[1]

    asyncio.run(_run())


def test_defectdojo_redacts_userinfo_and_api_token_in_errors():
    def error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"detail": f"bad token {SECRET_TOKEN}"}, request=request)

    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(
            base_url=f"http://admin:{URL_PASS}@127.0.0.1:8080",
            engagement_id=1,
            api_token=SECRET_TOKEN,
        )
        with pytest.raises(RuntimeError) as exc_info:
            await DefectDojoClient(cfg, transport=httpx.MockTransport(error_handler)).upload_report(report)

        msg = str(exc_info.value)
        assert URL_PASS not in msg
        assert SECRET_TOKEN not in msg
        assert "***@" in msg

    asyncio.run(_run())


def test_defectdojo_handles_malformed_json_and_non_dict_response():
    def html_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>502 Bad Gateway</html>", request=request)

    def list_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=[1, 2, 3], request=request)

    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(base_url="http://127.0.0.1:8080", engagement_id=1, api_token=SECRET_TOKEN)

        with pytest.raises(RuntimeError, match="non-JSON"):
            await DefectDojoClient(cfg, transport=httpx.MockTransport(html_handler)).upload_report(report)

        with pytest.raises(RuntimeError, match="unexpected JSON payload type"):
            await DefectDojoClient(cfg, transport=httpx.MockTransport(list_handler)).upload_report(report)

    asyncio.run(_run())


@pytest.mark.parametrize(
    "bad_url",
    [
        "ftp://127.0.0.1:8080",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:8080?foo=bar",
        "http://127.0.0.1:8080#frag",
    ],
)
def test_defectdojo_rejects_invalid_or_query_fragment_urls(bad_url: str):
    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(base_url=bad_url, engagement_id=1, api_token=SECRET_TOKEN)
        with pytest.raises(ValueError):
            await DefectDojoClient(cfg).upload_report(report)

    asyncio.run(_run())


def test_defectdojo_rejects_missing_token():
    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(base_url="http://127.0.0.1:8080", engagement_id=1, api_token="   ")
        with pytest.raises(ValueError, match="API token"):
            await DefectDojoClient(cfg).upload_report(report)

    asyncio.run(_run())


def test_defectdojo_client_disables_trust_env_and_caps_redirects(monkeypatch: pytest.MonkeyPatch):
    recorded: Dict[str, Any] = {}
    real_async_client = httpx.AsyncClient

    class _InspectClient(real_async_client):
        def __init__(self, *args: Any, **kwargs: Any):
            recorded["trust_env"] = kwargs.get("trust_env")
            recorded["follow_redirects"] = kwargs.get("follow_redirects")
            recorded["max_redirects"] = kwargs.get("max_redirects")
            super().__init__(*args, **kwargs)

    monkeypatch.setattr("oata.integrations.defectdojo.httpx.AsyncClient", _InspectClient)

    def ok_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(201, json={"test": 11}, request=request)

    async def _run():
        report = _sample_report(with_findings=False)
        cfg = DefectDojoConfig(
            base_url="http://127.0.0.1:8080",
            engagement_id=1,
            api_token=SECRET_TOKEN,
            allow_remote=False,
        )
        await DefectDojoClient(cfg, transport=httpx.MockTransport(ok_handler)).upload_report(report)

    asyncio.run(_run())
    assert recorded["trust_env"] is False
    assert recorded["follow_redirects"] is False
    assert recorded["max_redirects"] == MAX_REDIRECTS


def test_cli_export_defectdojo_json_report_and_invalid_inputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    report = _sample_report(with_findings=True)
    report_file = tmp_path / "audit.json"
    report_file.write_text(report.model_dump_json(indent=2), encoding="utf-8")

    async def _fake_upload(self, rep: AuditReport):
        from oata.integrations.defectdojo import DefectDojoUploadResult

        return DefectDojoUploadResult(
            test_id=55,
            engagement_id=self.config.engagement_id,
            findings_count=len(rep.findings),
            status_code=201,
            endpoint="http://127.0.0.1:8080/api/v2/import-scan/",
        )

    monkeypatch.setattr(DefectDojoClient, "upload_report", _fake_upload)
    monkeypatch.setenv("DEFECTDOJO_API_TOKEN", SECRET_TOKEN)

    runner = CliRunner()
    res_ok = runner.invoke(
        main,
        [
            "export-defectdojo",
            "--input",
            str(report_file),
            "--url",
            "http://127.0.0.1:8080",
            "--engagement-id",
            "42",
            "--format",
            "json",
        ],
    )
    assert res_ok.exit_code == 0
    payload = json.loads(res_ok.stdout)
    assert payload["test_id"] == 55
    assert payload["engagement_id"] == 42
    assert payload["findings_count"] == len(report.findings)

    # Missing file fails cleanly on stderr without polluting stdout
    res_missing = runner.invoke(
        main,
        [
            "export-defectdojo",
            "--input",
            str(tmp_path / "does_not_exist.json"),
            "--url",
            "http://127.0.0.1:8080",
            "--engagement-id",
            "42",
        ],
    )
    assert res_missing.exit_code == 1
    assert res_missing.stdout == ""
    assert "Invalid report input" in res_missing.stderr

    # Malformed JSON file fails cleanly on stderr without polluting stdout
    bad_file = tmp_path / "bad.json"
    bad_file.write_text("{not valid json", encoding="utf-8")
    res_bad = runner.invoke(
        main,
        [
            "export-defectdojo",
            "--input",
            str(bad_file),
            "--url",
            "http://127.0.0.1:8080",
            "--engagement-id",
            "42",
        ],
    )
    assert res_bad.exit_code == 1
    assert res_bad.stdout == ""
    assert "Invalid report input" in res_bad.stderr
