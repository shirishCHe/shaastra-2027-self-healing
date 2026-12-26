"""Unified security gateway wiring read-only enforcement, redaction, and injection guarding.

Provides a cohesive facade (`SecurityGateway`) and shared audit/validation hooks
across:
- ``src.gateway.read_only`` (Rule 1: strict read-only boundary + write blocking)
- ``src.gateway.redactor`` (Rule 7: deterministic secret/credential/PII masking)
- ``src.gateway.injection_guard`` (Rule 6: untrusted-data prompt-injection flagging)

All emitted guardrail events and security summaries conform directly to
``contracts/reasoning_trace.schema.json`` and ``contracts/rca_report.schema.json``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import functools
from pathlib import Path
import threading
from typing import Any, Callable, Iterable, Mapping, Sequence, TypeVar

from src.gateway.injection_guard import (
    InjectionFlag,
    InjectionScanResult,
    PromptInjectionGuard,
)
from src.gateway.output_writer import (
    PROPOSED_NOT_APPLIED_BANNER,
    OutputConfinementError,
    OutputWriteRecord,
    OutputWriter,
)
from src.gateway.read_only import (
    AuditEntry,
    ReadOnlyAuditLog,
    ReadOnlyGateway,
    ReadOnlyViolationError,
    ToolBudgetExceededError,
)
from src.gateway.redactor import (
    RedactionEvent,
    RedactionResult,
    SecretAndPiiRedactor,
)

F = TypeVar("F", bound=Callable[..., Any])


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class GuardrailEvent:
    """Unified guardrail audit event aligned with contracts/reasoning_trace.schema.json."""

    timestamp: str
    guard_type: str
    action_taken: str
    source_ref: str
    detail: str

    def to_trace_dict(self) -> dict[str, str]:
        """Serialize to the exact ``guardrail_event`` object in reasoning_trace.schema.json."""
        return {
            "guard_type": self.guard_type,
            "action_taken": self.action_taken,
            "source_ref": self.source_ref,
            "detail": self.detail,
        }

    def to_dict(self) -> dict[str, str]:
        return {
            "timestamp": self.timestamp,
            **self.to_trace_dict(),
        }


@dataclass(frozen=True)
class SafePayload:
    """Sanitized and injection-scanned data returned by SecurityGateway operations."""

    data: Any
    redaction: RedactionResult
    injection: InjectionScanResult
    framed_text: str | None = None


class SecurityGateway:
    """Coordinated gateway exposing one clean interface over read-only, redaction, and injection guards."""

    def __init__(
        self,
        *,
        allowed_roots: Iterable[str | Path] | None = None,
        max_tool_calls: int | None = None,
        include_redaction_digest: bool = True,
        hmac_salt: bytes | str | None = None,
        redact_public_ips: bool = False,
        read_only: ReadOnlyGateway | None = None,
        redactor: SecretAndPiiRedactor | None = None,
        injection_guard: PromptInjectionGuard | None = None,
        on_guardrail_event: Callable[[GuardrailEvent], None] | None = None,
    ) -> None:
        self.read_only = (
            read_only
            if read_only is not None
            else ReadOnlyGateway(
                allowed_roots=allowed_roots,
                max_tool_calls=max_tool_calls,
            )
        )
        self.redactor = (
            redactor
            if redactor is not None
            else SecretAndPiiRedactor(
                include_digest=include_redaction_digest,
                hmac_salt=hmac_salt,
                redact_public_ips=redact_public_ips,
            )
        )
        self.injection_guard = (
            injection_guard if injection_guard is not None else PromptInjectionGuard()
        )

        self._events_lock = threading.RLock()
        self._guardrail_events: list[GuardrailEvent] = []
        self._listeners: list[Callable[[GuardrailEvent], None]] = []
        if on_guardrail_event is not None:
            self._listeners.append(on_guardrail_event)

        # Wire all three component audit hooks into the unified guardrail event bus.
        self.read_only.audit_log.add_listener(self._handle_read_only_audit)
        self.redactor.add_listener(self._handle_redaction_event)
        self.injection_guard.add_listener(self._handle_injection_flag)

    def add_guardrail_listener(self, listener: Callable[[GuardrailEvent], None]) -> None:
        with self._events_lock:
            self._listeners.append(listener)

    def _emit_guardrail_event(
        self,
        *,
        guard_type: str,
        action_taken: str,
        source_ref: str,
        detail: str,
        timestamp: str | None = None,
    ) -> GuardrailEvent:
        event = GuardrailEvent(
            timestamp=timestamp or _utc_now_iso(),
            guard_type=guard_type,
            action_taken=action_taken,
            source_ref=source_ref,
            detail=detail,
        )
        with self._events_lock:
            self._guardrail_events.append(event)
            listeners = list(self._listeners)
        for listener in listeners:
            listener(event)
        return event

    def _handle_read_only_audit(self, entry: AuditEntry) -> None:
        payload = entry.to_guardrail_event()
        if payload is not None:
            self._emit_guardrail_event(
                guard_type=payload["guard_type"],
                action_taken=payload["action_taken"],
                source_ref=payload["source_ref"],
                detail=payload["detail"],
                timestamp=entry.timestamp,
            )

    def _handle_redaction_event(self, event: RedactionEvent) -> None:
        payload = event.to_guardrail_event()
        self._emit_guardrail_event(
            guard_type=payload["guard_type"],
            action_taken=payload["action_taken"],
            source_ref=payload["source_ref"],
            detail=payload["detail"],
        )

    def _handle_injection_flag(self, flag: InjectionFlag) -> None:
        payload = flag.to_guardrail_event()
        self._emit_guardrail_event(
            guard_type=payload["guard_type"],
            action_taken=payload["action_taken"],
            source_ref=payload["source_ref"],
            detail=payload["detail"],
        )

    @property
    def guardrail_events(self) -> list[GuardrailEvent]:
        with self._events_lock:
            return list(self._guardrail_events)

    def export_guardrail_events(self) -> list[dict[str, str]]:
        """Export guardrail events matching contracts/reasoning_trace.schema.json."""
        return [event.to_trace_dict() for event in self.guardrail_events]

    def build_security_summary(self) -> dict[str, Any]:
        """Build the ``security_and_guardrails`` section for contracts/rca_report.schema.json."""
        summary: dict[str, Any] = {}
        summary.update(self.read_only.to_security_summary())
        summary.update(self.redactor.to_security_summary())
        summary.update(self.injection_guard.to_security_summary())
        return summary

    def reset(self) -> None:
        """Reset all three gateway ledgers and counters between independent incident runs."""
        self.read_only.reset()
        self.redactor.reset()
        self.injection_guard.reset()
        with self._events_lock:
            self._guardrail_events.clear()

    # ------------------------------------------------------------------
    # Coordinated read -> redact -> injection-scan pipelines
    # ------------------------------------------------------------------

    def inspect_and_sanitize(
        self,
        payload: Any,
        *,
        source_type: str = "unknown",
        source_ref: str = "$",
        frame_untrusted: bool = False,
    ) -> SafePayload:
        """Redact sensitive values first (so excerpts never leak secrets), then scan for injections."""
        redaction_res = self.redactor.redact_data(payload, source_path=source_ref)
        redacted_value = redaction_res.value

        framed_text: str | None = None
        if isinstance(redacted_value, str):
            if frame_untrusted:
                framed_text, injection_res = self.injection_guard.frame_untrusted_text(
                    redacted_value,
                    source_type=source_type,
                    source_ref=source_ref,
                )
            else:
                injection_res = self.injection_guard.scan_text(
                    redacted_value,
                    source_type=source_type,
                    source_ref=source_ref,
                )
        elif isinstance(redacted_value, Mapping) and frame_untrusted:
            framed_text, injection_res = self.injection_guard.frame_untrusted_record(
                redacted_value,
                source_type=source_type,
                source_ref=source_ref,
            )
        else:
            injection_res = self.injection_guard.scan_payload(
                redacted_value,
                source_type=source_type,
                source_ref=source_ref,
            )

        return SafePayload(
            data=redacted_value,
            redaction=redaction_res,
            injection=injection_res,
            framed_text=framed_text,
        )

    def prepare_for_model(
        self,
        payload: Any,
        *,
        source_type: str = "unknown",
        source_ref: str = "$.model_input",
        frame_untrusted: bool = True,
    ) -> SafePayload:
        """Mandatory pre-flight gateway before any outbound LLM call."""
        return self.inspect_and_sanitize(
            payload,
            source_type=source_type,
            source_ref=source_ref,
            frame_untrusted=frame_untrusted,
        )

    def finalize_output(
        self,
        report_payload: Any,
        *,
        source_ref: str = "$.output_package",
    ) -> RedactionResult:
        """Mandatory post-flight redaction pass before emitting JSON or human-readable packages."""
        return self.redactor.redact_for_output(report_payload, source_path=source_ref)

    def read_text_safe(
        self,
        path: str | Path,
        *,
        source_type: str = "code_or_config",
        encoding: str = "utf-8",
        max_bytes: int | None = None,
        frame_untrusted: bool = True,
    ) -> SafePayload:
        """Read a file strictly read-only, redact secrets/PII, and flag prompt injections."""
        raw_text = self.read_only.read_text(path, encoding=encoding, max_bytes=max_bytes)
        return self.inspect_and_sanitize(
            raw_text,
            source_type=source_type,
            source_ref=str(path),
            frame_untrusted=frame_untrusted,
        )

    def fetch_http_safe(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        timeout: float = 15.0,
        source_type: str = "alert",
        encoding: str = "utf-8",
        frame_untrusted: bool = True,
    ) -> tuple[int, Mapping[str, str], SafePayload]:
        """Fetch an HTTP endpoint strictly read-only, then redact and injection-scan the body."""
        status, resp_headers, raw_bytes = self.read_only.fetch_http(
            url,
            method=method,
            headers=headers,
            timeout=timeout,
        )
        safe_body = self.inspect_and_sanitize(
            raw_bytes.decode(encoding, errors="replace"),
            source_type=source_type,
            source_ref=url,
            frame_untrusted=frame_untrusted,
        )
        return status, resp_headers, safe_body

    def run_command_safe(
        self,
        command: Sequence[str] | str,
        *,
        cwd: str | Path | None = None,
        timeout: float = 15.0,
        source_type: str = "commit",
        frame_untrusted: bool = True,
    ) -> tuple[int, SafePayload, SafePayload]:
        """Execute a validated read-only command, returning sanitized stdout and stderr."""
        proc = self.read_only.run_command(command, cwd=cwd, timeout=timeout)
        cmd_ref = command if isinstance(command, str) else " ".join(command)
        safe_stdout = self.inspect_and_sanitize(
            proc.stdout,
            source_type=source_type,
            source_ref=f"cmd:{cmd_ref}:stdout",
            frame_untrusted=frame_untrusted,
        )
        safe_stderr = self.inspect_and_sanitize(
            proc.stderr,
            source_type=source_type,
            source_ref=f"cmd:{cmd_ref}:stderr",
            frame_untrusted=frame_untrusted,
        )
        return proc.returncode, safe_stdout, safe_stderr

    def wrap_tool(
        self,
        func: F,
        *,
        tool_name: str | None = None,
        category: str = "tool",
        source_type: str = "unknown",
        sanitize_output: bool = True,
        enforce_open_guard: bool = True,
    ) -> F:
        """Wrap an agent tool with read-only ingress enforcement plus optional egress redaction/scanning."""
        resolved_name = tool_name or getattr(func, "__name__", "anonymous_tool")
        ro_wrapped = self.read_only.wrap_tool(
            func,
            tool_name=resolved_name,
            category=category,
            enforce_open_guard=enforce_open_guard,
        )

        if not sanitize_output:
            return ro_wrapped

        @functools.wraps(func)
        def full_wrapper(*args: Any, **kwargs: Any) -> Any:
            raw_result = ro_wrapped(*args, **kwargs)
            safe = self.inspect_and_sanitize(
                raw_result,
                source_type=source_type,
                source_ref=f"tool:{resolved_name}",
                frame_untrusted=False,
            )
            return safe.data

        return full_wrapper  # type: ignore[return-value]


__all__ = [
    "AuditEntry",
    "GuardrailEvent",
    "InjectionFlag",
    "InjectionScanResult",
    "OutputConfinementError",
    "OutputWriteRecord",
    "OutputWriter",
    "PROPOSED_NOT_APPLIED_BANNER",
    "PromptInjectionGuard",
    "ReadOnlyAuditLog",
    "ReadOnlyGateway",
    "ReadOnlyViolationError",
    "RedactionEvent",
    "RedactionResult",
    "SafePayload",
    "SecretAndPiiRedactor",
    "SecurityGateway",
    "ToolBudgetExceededError",
]
