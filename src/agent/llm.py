"""Pluggable LLM reasoning backend (Google Gemini API + deterministic offline fallback).

Security invariants:
- The Gemini API key is read ONLY from ``os.environ["GEMINI_API_KEY"]`` (sent via
  the ``x-goog-api-key`` HTTP header, never in URLs, files, logs, or exceptions).
- Every outbound model call MUST go through ``invoke_redacted_llm(...)``, which
  routes the payload through ``SecurityGateway.prepare_for_model(...)`` so secrets
  and PII are redacted and untrusted text is framed before leaving the process.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import time
from typing import Any, Mapping, Protocol
import urllib.error
import urllib.request

from src.gateway import SecurityGateway

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
_GEMINI_ENDPOINT_TEMPLATE = (
    "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
)


class LLMConfigurationError(RuntimeError):
    """Raised when live LLM mode is explicitly requested without required credentials."""


class LLMProviderError(RuntimeError):
    """Raised when an upstream LLM provider call fails."""


@dataclass(frozen=True)
class LLMResponse:
    """Structured response & exact token/latency telemetry from one LLM invocation."""

    provider: str
    model_name: str
    model_version: str
    seed: int
    temperature: float
    prompt_sha256: str
    input_tokens: int
    output_tokens: int
    cached_input_tokens: int
    total_tokens: int
    latency_ms: float
    payload_redacted: bool
    redactions_count: int
    raw_text: str
    parsed_json: dict[str, Any] | None

    def to_usage_record(self, *, call_index: int, timestamp: str, role: str, phase: str) -> dict[str, Any]:
        """Serialize into the exact llmCallRecord shape in contracts/usage_ledger.schema.json."""
        if not self.payload_redacted:
            raise ValueError(
                "Refusing to serialize unredacted LLM call into usage ledger; "
                "all outbound LLM calls must go through invoke_redacted_llm."
            )
        return {
            "call_index": call_index,
            "timestamp": timestamp,
            "role": role if role in {"planner", "executor", "auditor", "other"} else "other",
            "phase": phase,
            "model_name": self.model_name,
            "model_version": self.model_version,
            "seed": self.seed,
            "temperature": self.temperature,
            "prompt_sha256": self.prompt_sha256,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cached_input_tokens": self.cached_input_tokens,
            "total_tokens": self.total_tokens,
            "latency_ms": round(self.latency_ms, 2),
            "payload_redacted": bool(self.payload_redacted),
            "redactions_count": self.redactions_count,
        }


class LLMClient(Protocol):
    """Pluggable LLM client interface."""

    provider: str
    model_name: str
    is_live: bool

    def generate_json(
        self,
        *,
        role: str,
        system_instruction: str,
        user_prompt: str,
        seed: int,
        temperature: float,
        max_output_tokens: int = 1024,
    ) -> LLMResponse: ...


def _extract_json_object(raw_text: str) -> dict[str, Any] | None:
    """Parse a JSON object from model text, tolerating optional markdown code fences."""
    cleaned = raw_text.strip()
    if not cleaned:
        return None
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    try:
        parsed = json.loads(cleaned)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", cleaned, flags=re.DOTALL)
        if not match:
            return None
        try:
            parsed = json.loads(match.group(0))
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            return None


class OfflineDeterministicLLMClient:
    """Zero-key deterministic fallback client (makes no external calls and uses 0 tokens)."""

    provider: str = "local_deterministic_engine"
    is_live: bool = False

    def __init__(self, *, model_name: str = "deterministic-local-v1") -> None:
        self.model_name = model_name

    def generate_json(
        self,
        *,
        role: str,
        system_instruction: str,
        user_prompt: str,
        seed: int,
        temperature: float,
        max_output_tokens: int = 1024,
    ) -> LLMResponse:
        prompt_hash = hashlib.sha256(
            f"{system_instruction}\n---\n{user_prompt}".encode("utf-8")
        ).hexdigest()
        return LLMResponse(
            provider=self.provider,
            model_name=self.model_name,
            model_version="1.0.0-offline",
            seed=seed,
            temperature=temperature,
            prompt_sha256=prompt_hash,
            input_tokens=0,
            output_tokens=0,
            cached_input_tokens=0,
            total_tokens=0,
            latency_ms=0.0,
            payload_redacted=False,
            redactions_count=0,
            raw_text="",
            parsed_json=None,
        )


class GeminiLLMClient:
    """Google Gemini API REST client reading GEMINI_API_KEY strictly from environment."""

    provider: str = "google_gemini"
    is_live: bool = True

    def __init__(
        self,
        *,
        model_name: str = DEFAULT_GEMINI_MODEL,
        api_key_env: str = "GEMINI_API_KEY",
        timeout_seconds: float = 45.0,
        max_retries: int = 3,
    ) -> None:
        self.model_name = model_name
        self.api_key_env = api_key_env
        self.timeout_seconds = timeout_seconds
        self.max_retries = max(0, int(max_retries))

    def _read_api_key(self) -> str:
        key = os.environ.get(self.api_key_env, "").strip()
        if not key:
            raise LLMConfigurationError(
                f"Environment variable '{self.api_key_env}' is not set for Google Gemini API."
            )
        return key

    def generate_json(
        self,
        *,
        role: str,
        system_instruction: str,
        user_prompt: str,
        seed: int,
        temperature: float,
        max_output_tokens: int = 1024,
    ) -> LLMResponse:
        api_key = self._read_api_key()
        url = _GEMINI_ENDPOINT_TEMPLATE.format(model=self.model_name)
        prompt_hash = hashlib.sha256(
            f"{system_instruction}\n---\n{user_prompt}".encode("utf-8")
        ).hexdigest()

        body = {
            "system_instruction": {"parts": [{"text": system_instruction}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": float(temperature),
                "seed": int(seed),
                "maxOutputTokens": int(max_output_tokens),
                "responseMimeType": "application/json",
            },
        }
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={
                "Content-Type": "application/json",
                "x-goog-api-key": api_key,
            },
            method="POST",
        )

        t0 = time.perf_counter()
        raw_resp = ""
        retryable_codes = {429, 500, 502, 503, 504}
        for attempt in range(self.max_retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
                    raw_resp = resp.read().decode("utf-8", errors="replace")
                break
            except urllib.error.HTTPError as exc:
                err_body = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")[:400]
                except Exception:
                    pass
                safe_err = err_body.replace(api_key, "[REDACTED_API_KEY]")
                if exc.code in retryable_codes and attempt < self.max_retries:
                    retry_after = None
                    try:
                        hdr = exc.headers.get("Retry-After") if exc.headers else None
                        if hdr is not None:
                            retry_after = float(hdr)
                    except (TypeError, ValueError):
                        retry_after = None
                    delay = min(15.0, retry_after if retry_after is not None else (1.0 * (2**attempt)))
                    time.sleep(max(0.1, delay))
                    continue
                raise LLMProviderError(f"Gemini API HTTP {exc.code}: {safe_err}") from None
            except urllib.error.URLError as exc:
                safe_reason = str(exc.reason).replace(api_key, "[REDACTED_API_KEY]")
                raise LLMProviderError(f"Gemini API network error: {safe_reason}") from None
        latency_ms = (time.perf_counter() - t0) * 1000.0

        try:
            payload = json.loads(raw_resp)
        except json.JSONDecodeError as exc:
            raise LLMProviderError(f"Gemini API returned non-JSON payload: {exc}") from None

        candidates = payload.get("candidates") or []
        raw_text = ""
        if candidates:
            parts = ((candidates[0].get("content") or {}).get("parts")) or []
            raw_text = "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))

        usage = payload.get("usageMetadata") or {}
        in_tok = int(usage.get("promptTokenCount") or 0)
        out_tok = int(usage.get("candidatesTokenCount") or 0)
        cached_tok = int(usage.get("cachedContentTokenCount") or 0)
        total_tok = int(usage.get("totalTokenCount") or (in_tok + out_tok))
        model_version = str(payload.get("modelVersion") or self.model_name)

        return LLMResponse(
            provider=self.provider,
            model_name=self.model_name,
            model_version=model_version,
            seed=seed,
            temperature=temperature,
            prompt_sha256=prompt_hash,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cached_input_tokens=cached_tok,
            total_tokens=total_tok,
            latency_ms=round(latency_ms, 2),
            payload_redacted=False,
            redactions_count=0,
            raw_text=raw_text,
            parsed_json=_extract_json_object(raw_text),
        )


def create_llm_client(
    *,
    execution_mode: str = "auto",
    model_name: str = DEFAULT_GEMINI_MODEL,
    api_key_env: str = "GEMINI_API_KEY",
) -> LLMClient:
    """Instantiate the configured LLM client with automatic offline fallback."""
    mode = execution_mode.strip().lower()
    if mode == "offline":
        return OfflineDeterministicLLMClient(model_name=model_name)
    if mode == "llm":
        client = GeminiLLMClient(model_name=model_name, api_key_env=api_key_env)
        client._read_api_key()
        return client
    if mode == "auto":
        if os.environ.get(api_key_env, "").strip():
            return GeminiLLMClient(model_name=model_name, api_key_env=api_key_env)
        return OfflineDeterministicLLMClient(model_name=model_name)
    raise ValueError(f"Unsupported execution_mode: {execution_mode!r} (expected 'auto', 'llm', or 'offline').")


def invoke_redacted_llm(
    *,
    client: LLMClient,
    gateway: SecurityGateway,
    role: str,
    phase: str,
    system_instruction: str,
    payload: Mapping[str, Any] | str,
    seed: int,
    temperature: float,
    source_ref: str = "$.llm_request",
    max_output_tokens: int = 1024,
) -> LLMResponse:
    """Enforce mandatory secret/PII redaction + untrusted framing before ANY outbound LLM call."""
    # Always redact BOTH system_instruction and payload through SecurityGateway so zero raw secrets can leave the process.
    sys_redacted_res = gateway.redactor.redact_text(
        system_instruction,
        source_path=f"{source_ref}.system_instruction",
    )
    redacted_system_instruction = str(sys_redacted_res.value)

    prepared = gateway.prepare_for_model(
        payload,
        source_type="other",
        source_ref=source_ref,
        frame_untrusted=True,
    )
    redacted_user_prompt = (
        prepared.framed_text
        if isinstance(prepared.framed_text, str) and prepared.framed_text
        else (
            prepared.data
            if isinstance(prepared.data, str)
            else json.dumps(prepared.data, indent=2, ensure_ascii=False)
        )
    )
    redactions_count = int(getattr(prepared.redaction, "redaction_count", 0)) + int(
        getattr(sys_redacted_res, "redaction_count", 0)
    )

    resp = client.generate_json(
        role=role,
        system_instruction=redacted_system_instruction,
        user_prompt=redacted_user_prompt,
        seed=seed,
        temperature=temperature,
        max_output_tokens=max_output_tokens,
    )
    # Return response with exact redactions_count and payload_redacted=True guaranteed.
    return LLMResponse(
        provider=resp.provider,
        model_name=resp.model_name,
        model_version=resp.model_version,
        seed=resp.seed,
        temperature=resp.temperature,
        prompt_sha256=resp.prompt_sha256,
        input_tokens=resp.input_tokens,
        output_tokens=resp.output_tokens,
        cached_input_tokens=resp.cached_input_tokens,
        total_tokens=resp.total_tokens,
        latency_ms=resp.latency_ms,
        payload_redacted=True,
        redactions_count=redactions_count,
        raw_text=resp.raw_text,
        parsed_json=resp.parsed_json,
    )
