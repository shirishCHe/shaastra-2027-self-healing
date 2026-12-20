"""Framework-driven investigation playbooks package."""

from src.playbooks.base import (
    HypothesisTemplate,
    InvestigationPlaybook,
    InvestigationStep,
    PlaybookMatch,
    TelemetryProfile,
)
from src.playbooks.builtins import (
    BUILTIN_PLAYBOOKS,
    PLAYBOOK_API_RATE_LIMIT_DEPENDENCY,
    PLAYBOOK_APP_CODE_DEFECT,
    PLAYBOOK_AUTH_PERMISSIONS_CONNECTIVITY,
    PLAYBOOK_CLOUD_SERVICE_DEGRADATION,
    PLAYBOOK_DATA_PIPELINE_FAILURE,
    PLAYBOOK_DATA_QUALITY_SOURCE,
    PLAYBOOK_GENERIC_FALLBACK,
    PLAYBOOK_INFRA_CONFIG_CHANGE,
    PLAYBOOK_SCHEMA_CONTRACT_CHANGE,
    PLAYBOOK_SQL_TRANSFORMATION_ERROR,
)
from src.playbooks.registry import (
    PlaybookRegistrationError,
    PlaybookRegistry,
    create_default_registry,
)

__all__ = [
    "BUILTIN_PLAYBOOKS",
    "HypothesisTemplate",
    "InvestigationPlaybook",
    "InvestigationStep",
    "PLAYBOOK_API_RATE_LIMIT_DEPENDENCY",
    "PLAYBOOK_APP_CODE_DEFECT",
    "PLAYBOOK_AUTH_PERMISSIONS_CONNECTIVITY",
    "PLAYBOOK_CLOUD_SERVICE_DEGRADATION",
    "PLAYBOOK_DATA_PIPELINE_FAILURE",
    "PLAYBOOK_DATA_QUALITY_SOURCE",
    "PLAYBOOK_GENERIC_FALLBACK",
    "PLAYBOOK_INFRA_CONFIG_CHANGE",
    "PLAYBOOK_SCHEMA_CONTRACT_CHANGE",
    "PLAYBOOK_SQL_TRANSFORMATION_ERROR",
    "PlaybookMatch",
    "PlaybookRegistrationError",
    "PlaybookRegistry",
    "TelemetryProfile",
    "create_default_registry",
]
