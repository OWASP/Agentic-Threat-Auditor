"""External security platform integrations for OWASP Agentic Threat Auditor (OATA)."""

from oata.integrations.defectdojo import (
    DefectDojoClient,
    DefectDojoConfig,
    DefectDojoUploadResult,
)

__all__ = [
    "DefectDojoClient",
    "DefectDojoConfig",
    "DefectDojoUploadResult",
]
