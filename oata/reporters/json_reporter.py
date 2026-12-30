"""JSON report exporter for OWASP Agentic Threat Auditor (OATA)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from oata.core.models import AuditReport
from oata.core.redaction import redact_embedded_credentials, redact_url_userinfo


def export_json_report(report: AuditReport, output_path: Optional[str] = None, indent: int = 2) -> str:
    """Serialize AuditReport to standardized JSON format and optionally write to disk."""
    data = report.model_dump(mode="json")
    data["target_endpoint"] = redact_url_userinfo(data.get("target_endpoint"))
    data["target_name"] = redact_url_userinfo(data.get("target_name"))
    # Error text can embed the full endpoint (for example an HTTP status error
    # string built from the request URL); scrub credentials there too.
    def _scrub_errors(value):
        if isinstance(value, dict):
            return {
                key: redact_embedded_credentials(item) if key == "error" else _scrub_errors(item)
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [_scrub_errors(item) for item in value]
        return value

    data = _scrub_errors(data)
    json_str = json.dumps(data, indent=indent, default=str)

    if output_path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json_str, encoding="utf-8")

    return json_str

