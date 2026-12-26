"""SHAASTRA 2027 Incident Intelligence & Self-Healing Approval Package Agent."""

from __future__ import annotations

from typing import Any

from src.agent.llm import (
    DEFAULT_GEMINI_MODEL,
    GeminiLLMClient,
    LLMClient,
    LLMConfigurationError,
    LLMProviderError,
    LLMResponse,
    OfflineDeterministicLLMClient,
    create_llm_client,
    invoke_redacted_llm,
)
from src.agent.orchestrator import (
    EvidenceItem,
    EvidenceStore,
    IncidentOrchestrator,
    OrchestratorResult,
    RunConfig,
)
from src.agent.schema_validator import (
    ContractValidationError,
    validate_against_schema,
    validate_with_schema_file,
)


def __getattr__(name: str) -> Any:
    """Lazy-export ``execute_bundle`` to avoid runpy RuntimeWarning on ``python -m src.agent.cli``."""
    if name == "execute_bundle":
        from src.agent.cli import execute_bundle

        return execute_bundle
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "ContractValidationError",
    "DEFAULT_GEMINI_MODEL",
    "EvidenceItem",
    "EvidenceStore",
    "GeminiLLMClient",
    "IncidentOrchestrator",
    "LLMClient",
    "LLMConfigurationError",
    "LLMProviderError",
    "LLMResponse",
    "OfflineDeterministicLLMClient",
    "OrchestratorResult",
    "RunConfig",
    "create_llm_client",
    "execute_bundle",
    "invoke_redacted_llm",
    "validate_against_schema",
    "validate_with_schema_file",
]
