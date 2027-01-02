"""OWASP DefectDojo SARIF v2.1.0 import client for OATA (Phase 3.2).

Uploads OATA AuditReport findings as SARIF v2.1.0 to DefectDojo's
`/api/v2/import-scan/` endpoint while enforcing Target Guard, redirect limits,
and credential redaction.
"""

from __future__ import annotations

from typing import Optional
from urllib.parse import urlsplit

import httpx
from pydantic import BaseModel, Field

from oata.core.guard import (
    MAX_REDIRECTS,
    make_pinned_async_transport,
    make_redirect_guard_hook,
    validate_http_url,
    validate_target_containment,
)
from oata.core.models import AuditReport
from oata.core.redaction import redact_embedded_credentials, redact_url_userinfo
from oata.reporters.sarif import export_sarif_report


class DefectDojoConfig(BaseModel):
    """Configuration for uploading OATA SARIF results to OWASP DefectDojo."""

    base_url: str = Field(description="DefectDojo base URL (e.g. http://127.0.0.1:8080)")
    engagement_id: int = Field(description="Target DefectDojo engagement ID")
    api_token: str = Field(..., repr=False, exclude=True, description="DefectDojo API v2 token")
    scan_type: str = Field(default="SARIF", description="DefectDojo scan_type field")
    verified: bool = Field(default=False, description="Mark imported findings as verified")
    active: bool = Field(default=True, description="Mark imported findings as active")
    minimum_severity: str = Field(default="Info", description="Minimum severity threshold")
    allow_remote: bool = Field(default=False, description="Allow non-loopback DefectDojo endpoints")
    timeout: float = Field(default=30.0, description="HTTP request timeout in seconds")


class DefectDojoUploadResult(BaseModel):
    """Normalized result returned after a DefectDojo SARIF import."""

    test_id: Optional[int] = Field(default=None, description="Created DefectDojo test ID")
    engagement_id: int = Field(description="Target engagement ID")
    findings_count: int = Field(description="Number of OATA findings uploaded")
    status_code: int = Field(description="HTTP status code returned by DefectDojo")
    endpoint: str = Field(description="Redacted DefectDojo import-scan endpoint URL")


class DefectDojoClient:
    """Asynchronous client for importing OATA SARIF reports into OWASP DefectDojo."""

    def __init__(
        self,
        config: DefectDojoConfig,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ):
        self.config = config
        self._transport = transport

    def _scrub_secret(self, text: str) -> str:
        """Remove API token and embedded URL passwords from error text."""
        token = self.config.api_token.strip()
        scrubbed = text.replace(token, "***") if token else text
        return str(redact_embedded_credentials(scrubbed))

    def _build_import_url(self) -> str:
        """Validate base_url and return the normalized `/api/v2/import-scan/` URL."""
        url_error = validate_http_url(self.config.base_url, context="defectdojo")
        if url_error is not None:
            raise ValueError(self._scrub_secret(url_error))

        parts = urlsplit(self.config.base_url)
        if parts.query or parts.fragment:
            safe_url = redact_url_userinfo(self.config.base_url)
            raise ValueError(f"DefectDojo base_url must not contain query strings or fragments: {safe_url}")

        validate_target_containment(self.config.base_url, allow_remote=self.config.allow_remote)
        normalized_base = self.config.base_url.rstrip("/")
        return f"{normalized_base}/api/v2/import-scan/"

    def _validate_inputs(self) -> None:
        if not self.config.api_token or not self.config.api_token.strip():
            raise ValueError("DefectDojo API token must not be empty.")
        if self.config.engagement_id <= 0:
            raise ValueError("DefectDojo engagement_id must be a positive integer.")

    @staticmethod
    def _extract_test_id(data: dict[object, object]) -> Optional[int]:
        raw_test = data.get("test")
        if isinstance(raw_test, int) and not isinstance(raw_test, bool):
            return raw_test
        if isinstance(raw_test, dict):
            nested_id = raw_test.get("id")
            if isinstance(nested_id, int) and not isinstance(nested_id, bool):
                return nested_id
        raw_id = data.get("id")
        if isinstance(raw_id, int) and not isinstance(raw_id, bool):
            return raw_id
        return None

    async def upload_report(self, report: AuditReport) -> DefectDojoUploadResult:
        """Serialize `report` as SARIF v2.1.0 and upload it to DefectDojo."""
        self._validate_inputs()
        import_url = self._build_import_url()
        safe_endpoint = redact_url_userinfo(import_url) or "***"

        sarif_payload = export_sarif_report(report)
        form_data = {
            "scan_type": self.config.scan_type,
            "engagement": str(self.config.engagement_id),
            "verified": "true" if self.config.verified else "false",
            "active": "true" if self.config.active else "false",
            "minimum_severity": self.config.minimum_severity,
        }
        files = {
            "file": ("oata-report.sarif", sarif_payload.encode("utf-8"), "application/sarif+json"),
        }
        headers = {
            "Authorization": f"Token {self.config.api_token.strip()}",
            "Accept": "application/json",
        }

        client_kwargs: dict[str, object] = {
            "timeout": self.config.timeout,
            "follow_redirects": bool(self.config.allow_remote),
            "max_redirects": MAX_REDIRECTS,
            "trust_env": False,
            "event_hooks": {"request": [make_redirect_guard_hook(import_url)]},
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport
        elif self.config.allow_remote:
            client_kwargs["transport"] = make_pinned_async_transport(import_url)

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:  # type: ignore[arg-type]
                response = await client.post(
                    import_url,
                    data=form_data,
                    files=files,
                    headers=headers,
                )
                response.raise_for_status()
        except httpx.TimeoutException as exc:
            raise RuntimeError(
                self._scrub_secret(f"DefectDojo request timed out for {safe_endpoint}")
            ) from exc
        except httpx.HTTPStatusError as exc:
            raise RuntimeError(
                self._scrub_secret(
                    f"DefectDojo API returned HTTP {exc.response.status_code} for {safe_endpoint}"
                )
            ) from exc
        except httpx.HTTPError as exc:
            raise RuntimeError(
                self._scrub_secret(f"DefectDojo transport error for {safe_endpoint}: {exc}")
            ) from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise RuntimeError(
                self._scrub_secret(
                    f"DefectDojo returned non-JSON response (HTTP {response.status_code}) from {safe_endpoint}"
                )
            ) from exc

        if not isinstance(data, dict):
            raise RuntimeError(
                self._scrub_secret(
                    f"DefectDojo returned unexpected JSON payload type {type(data).__name__}"
                )
            )

        raw_engagement = data.get("engagement")
        engagement_id = (
            raw_engagement
            if isinstance(raw_engagement, int) and not isinstance(raw_engagement, bool)
            else self.config.engagement_id
        )

        return DefectDojoUploadResult(
            test_id=self._extract_test_id(data),
            engagement_id=engagement_id,
            findings_count=len(report.findings),
            status_code=response.status_code,
            endpoint=safe_endpoint,
        )
