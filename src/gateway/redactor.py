"""Secret, credential, token, and PII redaction gateway.

Enforces SHAASTRA 2027 Rule 7 (Sensitive data protection):
- Secrets, tokens, credentials, and personal data found in logs, configs,
  commits, tickets, or source data are masked before any outbound model call
  and before emitting any approval package or trace artifact.
- Deterministic HMAC digest tags (``[REDACTED:<CATEGORY>:<8-hex>]``) preserve
  equality correlation across components during root-cause analysis without
  exposing or allowing dictionary reversal of sensitive values.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import hmac
import math
import os
import re
import threading
from typing import Any, Callable, Mapping

_ALREADY_REDACTED_RE = re.compile(r"^\[REDACTED:[A-Z0-9_]+(?::[a-f0-9]{8})?\]$")
_INLINE_REDACTED_SPAN_RE = re.compile(r"\[REDACTED:[A-Z0-9_]+(?::[a-f0-9]{8})?\]")

# Dictionary / config / query parameter names whose values must always be masked.
_SENSITIVE_KEY_CATEGORIES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?:^|[_.\-])(?:private[_.\-]?key|signing[_.\-]?key|ssh[_.\-]?key|pem)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "PRIVATE_KEY",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:password|passwd|pwd|passphrase|db[_.\-]?pass)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "PASSWORD",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:api[_.\-]?key|apikey|x[_.\-]?api[_.\-]?key|client[_.\-]?secret|"
            r"app[_.\-]?secret|webhook[_.\-]?secret|hmac[_.\-]?secret|secret[_.\-]?key|"
            r"access[_.\-]?key[_.\-]?secret|secret[_.\-]?access[_.\-]?key)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "API_SECRET",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:access[_.\-]?token|refresh[_.\-]?token|id[_.\-]?token|"
            r"auth[_.\-]?token|bearer[_.\-]?token|session[_.\-]?token|sas[_.\-]?token|"
            r"oauth[_.\-]?token|jwt|cookie|set[_.\-]?cookie)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "AUTH_TOKEN",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:connection[_.\-]?string|conn[_.\-]?str|dsn|jdbc[_.\-]?url)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "CONNECTION_STRING",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:ssn|social[_.\-]?security|national[_.\-]?id|tax[_.\-]?id|"
            r"passport[_.\-]?number|aadhaar|pan[_.\-]?number)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "NATIONAL_ID",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:credit[_.\-]?card|card[_.\-]?number|cvv|cvc)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "PAYMENT_CARD",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:date[_.\-]?of[_.\-]?birth|birth[_.\-]?date|birthdate|dob)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "PII_DOB",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:patient[_.\-]?id|member[_.\-]?id|mrn|medical[_.\-]?record(?:[_.\-]?(?:number|id))?|"
            r"subscriber[_.\-]?id|beneficiary[_.\-]?id|health[_.\-]?plan[_.\-]?id|"
            r"patient[_.\-]?(?:number|ref)|member[_.\-]?(?:number|ref))(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "PHI_IDENTIFIER",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:phone|phone[_.\-]?number|mobile[_.\-]?number)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "PHONE",
    ),
    (
        re.compile(
            r"(?:^|[_.\-])(?:email|email[_.\-]?address|user[_.\-]?email)(?:$|[_.\-])",
            re.IGNORECASE,
        ),
        "EMAIL",
    ),
)

_NON_SENSITIVE_VALUE_LITERALS: frozenset[str] = frozenset(
    {"", "null", "none", "nil", "true", "false", "n/a", "na", "undefined", "***", "<redacted>"}
)


def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = Counter(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _passes_luhn(digits: str) -> bool:
    """Validate 13-19 digit payment card candidates via Luhn checksum to avoid masking numeric run IDs."""
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


@dataclass(frozen=True)
class RedactionEvent:
    """Metadata describing a single masking replacement (never stores the raw secret)."""

    category: str
    placeholder: str
    source_path: str

    def to_dict(self) -> dict[str, str]:
        return {
            "category": self.category,
            "placeholder": self.placeholder,
            "source_path": self.source_path,
        }

    def to_guardrail_event(self) -> dict[str, str]:
        """Convert this redaction into the reasoning_trace guardrail_event contract."""
        return {
            "guard_type": "redactor",
            "action_taken": "redacted",
            "source_ref": self.source_path,
            "detail": f"Redacted {self.category} into {self.placeholder}",
        }


@dataclass(frozen=True)
class RedactionResult:
    """Output wrapper returned by text and structured-payload redaction operations."""

    value: Any
    redaction_count: int
    category_counts: Mapping[str, int] = field(default_factory=dict)
    events: tuple[RedactionEvent, ...] = ()


@dataclass(frozen=True)
class _PatternRule:
    category: str
    pattern: re.Pattern[str]
    custom_replacer: Callable[[re.Match[str], Callable[[str, str], str]], str] | None = None
    validator: Callable[[re.Match[str]], bool] | None = None


class SecretAndPiiRedactor:
    """Stateless-safe, thread-safe redactor for free-form text and nested JSON-like structures."""

    def __init__(
        self,
        *,
        include_digest: bool = True,
        hmac_salt: bytes | str | None = None,
        redact_public_ips: bool = False,
        on_event: Callable[[RedactionEvent], None] | None = None,
    ) -> None:
        self.include_digest = include_digest
        if hmac_salt is None:
            self._salt = os.urandom(32)
        elif isinstance(hmac_salt, str):
            self._salt = hmac_salt.encode("utf-8")
        else:
            self._salt = bytes(hmac_salt)
        self.redact_public_ips = redact_public_ips

        self._stats_lock = threading.Lock()
        self._cumulative_counts: Counter[str] = Counter()
        self._listeners: list[Callable[[RedactionEvent], None]] = []
        if on_event is not None:
            self._listeners.append(on_event)
        self._rules: tuple[_PatternRule, ...] = self._build_rules()

    def add_listener(self, listener: Callable[[RedactionEvent], None]) -> None:
        with self._stats_lock:
            self._listeners.append(listener)

    @property
    def total_redactions(self) -> int:
        with self._stats_lock:
            return sum(self._cumulative_counts.values())

    @property
    def category_totals(self) -> dict[str, int]:
        with self._stats_lock:
            return dict(self._cumulative_counts)

    def to_security_summary(self) -> dict[str, Any]:
        """Return redaction counts aligned with contracts/rca_report.schema.json."""
        with self._stats_lock:
            return {
                "redactions_applied": sum(self._cumulative_counts.values()),
                "redaction_categories": dict(self._cumulative_counts),
            }

    def reset(self) -> None:
        """Reset cumulative redaction counters between independent incident runs."""
        with self._stats_lock:
            self._cumulative_counts.clear()

    def make_placeholder(self, category: str, raw_secret: str) -> str:
        normalized = raw_secret.strip()
        if _ALREADY_REDACTED_RE.match(normalized):
            return normalized
        if not self.include_digest:
            return f"[REDACTED:{category}]"
        digest = hmac.new(self._salt, normalized.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        return f"[REDACTED:{category}:{digest}]"

    def _build_rules(self) -> tuple[_PatternRule, ...]:
        rules: list[_PatternRule] = [
            # 1. Multi-line PEM private keys & certificates with embedded private material
            _PatternRule(
                category="PRIVATE_KEY",
                pattern=re.compile(
                    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
                ),
            ),
            # 2. Database / broker / object-store connection URIs with user:password@
            _PatternRule(
                category="URI_CREDENTIAL",
                pattern=re.compile(
                    r"\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"
                    r"amqp|amqps|kafka|snowflake|bigquery|mssql|oracle|ftp|sftp|http|https)"
                    r"://[^:/\s@]+:)([^@\s/]+)(@)"
                ),
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('URI_CREDENTIAL', m.group(2))}{m.group(3)}",
            ),
            # 3. HTTP Authorization / Proxy-Authorization headers and standalone Bearer tokens
            _PatternRule(
                category="AUTH_HEADER",
                pattern=re.compile(
                    r"(?i)\b((?:Proxy-)?Authorization\s*[:=]\s*(?:Bearer|Basic|Token|ApiKey|Digest|AWS4-HMAC-SHA256)\s+)([A-Za-z0-9._~+/=-]{8,})"
                ),
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('AUTH_HEADER', m.group(2))}",
            ),
            _PatternRule(
                category="AUTH_HEADER",
                pattern=re.compile(
                    r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{16,})"
                ),
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('AUTH_HEADER', m.group(2))}",
            ),
            # 4. JSON Web Tokens (header.payload.signature)
            _PatternRule(
                category="JWT",
                pattern=re.compile(
                    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
                ),
            ),
            # 5. Cloud & SaaS provider tokens
            _PatternRule(
                category="AWS_ACCESS_KEY",
                pattern=re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AROA)[0-9A-Z]{16,24}\b"),
            ),
            _PatternRule(
                category="GCP_API_KEY",
                pattern=re.compile(r"\bAIza[0-9A-Za-z\-_]{30,}\b"),
            ),
            _PatternRule(
                category="GCP_OAUTH_TOKEN",
                pattern=re.compile(r"\bya29\.[0-9A-Za-z\-_]{20,}\b"),
            ),
            _PatternRule(
                category="GITHUB_TOKEN",
                pattern=re.compile(
                    r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b"
                ),
            ),
            _PatternRule(
                category="SLACK_TOKEN",
                pattern=re.compile(
                    r"(?:\bxox[baprs]-[0-9A-Za-z-]{10,}\b|https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{16,})"
                ),
            ),
            _PatternRule(
                category="API_SECRET",
                pattern=re.compile(
                    r"\b(?:"
                    r"sk[-_](?:proj[-_]|ant[-_]|live[-_]|test[-_])?[A-Za-z0-9_\-]{20,}|"
                    r"[pr]k_(?:live|test)_[A-Za-z0-9]{20,}|"
                    r"whsec_[A-Za-z0-9]{20,}|"
                    r"glpat-[A-Za-z0-9_\-]{20,}|"
                    r"hf_[A-Za-z0-9]{20,}|"
                    r"SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}|"
                    r"SK[0-9a-fA-F]{32}|"
                    r"npm_[A-Za-z0-9]{30,}|"
                    r"pypi-[A-Za-z0-9_\-]{30,}|"
                    r"dapi[0-9a-f]{32}|"
                    r"hvs\.[A-Za-z0-9_\-]{20,}"
                    r")\b"
                ),
            ),
            _PatternRule(
                category="SAS_SIGNATURE",
                pattern=re.compile(r"([?&]sig=)([A-Za-z0-9%+/=]{20,})"),
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('SAS_SIGNATURE', m.group(2))}",
            ),
            # 6. Inline key=value / key: value / --flag=value assignments in logs, CLI args, YAML, .env
            _PatternRule(
                category="CONFIG_SECRET",
                pattern=re.compile(
                    r"""(?ix)
                    (
                        (?:--)?
                        \b(?:
                            password|passwd|pwd|passphrase|
                            client_secret|api_key|apikey|x-api-key|
                            secret_key|secret_access_key|aws_secret_access_key|
                            access_token|refresh_token|auth_token|bearer_token|
                            session_token|private_key|private_key_id|sas_token|
                            webhook_secret|signing_secret
                        )\b
                        ["']?\s*(?:[:=])\s*["']?
                    )
                    (?!\[REDACTED:)
                    ([^\s"',;}\]\r\n]{4,})
                    """
                ),
                validator=lambda m: m.group(2).strip().lower() not in _NON_SENSITIVE_VALUE_LITERALS,
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('CONFIG_SECRET', m.group(2))}",
            ),
            # 7. High-entropy generic secret/token assignment fallback
            _PatternRule(
                category="HIGH_ENTROPY_SECRET",
                pattern=re.compile(
                    r"""(?ix)
                    (
                        \b[A-Za-z0-9_.\-]*?(?:secret|token|credential|cred)[A-Za-z0-9_.\-]*
                        ["']?\s*[:=]\s*["']?
                    )
                    (?!\[REDACTED:)
                    ([A-Za-z0-9+/=_\-]{20,})
                    """
                ),
                validator=lambda m: _shannon_entropy(m.group(2)) >= 3.6,
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('HIGH_ENTROPY_SECRET', m.group(2))}",
            ),
            # 8. PII: Email addresses
            _PatternRule(
                category="EMAIL",
                pattern=re.compile(
                    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b"
                ),
            ),
            # 9. PII: US SSN format (excludes invalid 000/666/9xx prefixes)
            _PatternRule(
                category="NATIONAL_ID",
                pattern=re.compile(
                    r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"
                ),
            ),
            # 10. PII: Payment card numbers (13-19 digits with optional single space/hyphen separators, Luhn verified)
            _PatternRule(
                category="PAYMENT_CARD",
                pattern=re.compile(
                    r"\b(?:\d[ -]?){13,18}\d\b"
                ),
                validator=lambda m: _passes_luhn(re.sub(r"[ -]", "", m.group(0))),
            ),
            # 11. PII: Phone numbers (requires explicit +country code or parenthesized area code to avoid version/timestamp false positives)
            _PatternRule(
                category="PHONE",
                pattern=re.compile(
                    r"(?:(?<!\w)\+\d{1,3}[\s.\-]?\(?\d{2,4}\)?[\s.\-]?\d{3,4}[\s.\-]?\d{3,4}\b|\(\d{3}\)[\s.\-]?\d{3}[\s.\-]\d{4}\b)"
                ),
            ),
            # 12. PHI: Labeled dates of birth (preserves normal timestamps and non-DOB run/event dates)
            _PatternRule(
                category="PII_DOB",
                pattern=re.compile(
                    r"""(?ix)
                    (\b(?:dob|date[_\s-]?of[_\s-]?birth|birth[_\s-]?date|birthdate|born(?:\s+on)?)\s*(?:[:=]\s*|\s+)["']?)
                    (\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/]\d{2}[-/]\d{4})
                    (["']?)
                    """
                ),
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('PII_DOB', m.group(2))}{m.group(3)}",
            ),
            # 13. PHI: Labeled patient/member/medical-record identifiers
            _PatternRule(
                category="PHI_IDENTIFIER",
                pattern=re.compile(
                    r"""(?ix)
                    (\b(?:patient[_\s-]?id|member[_\s-]?id|mrn|medical[_\s-]?record(?:[_\s-]?(?:number|id))?|
                          subscriber[_\s-]?id|beneficiary[_\s-]?id|health[_\s-]?plan[_\s-]?id)\s*[:=]\s*["']?)
                    ([A-Za-z0-9][A-Za-z0-9\-_]{3,31})
                    (["']?)
                    """
                ),
                custom_replacer=lambda m, ph: f"{m.group(1)}{ph('PHI_IDENTIFIER', m.group(2))}{m.group(3)}",
            ),
            # 14. PHI: Standalone prefixed patient/member/MRN identifiers (must contain at least one digit)
            _PatternRule(
                category="PHI_IDENTIFIER",
                pattern=re.compile(r"\b(?:PAT|MBR|MRN|MED|SUB|BEN|PT|MEM)-[A-Za-z0-9]{4,16}\b"),
                validator=lambda m: any(ch.isdigit() for ch in m.group(0)),
            ),
        ]

        if self.redact_public_ips:
            rules.append(
                _PatternRule(
                    category="PUBLIC_IP",
                    pattern=re.compile(
                        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
                    ),
                    validator=lambda m: not self._is_private_or_loopback_ipv4(m.group(0)),
                )
            )

        return tuple(rules)

    @staticmethod
    def _is_private_or_loopback_ipv4(ip_text: str) -> bool:
        octets = [int(part) for part in ip_text.split(".")]
        first, second = octets[0], octets[1]
        return (
            first == 10
            or first == 127
            or first == 0
            or (first == 172 and 16 <= second <= 31)
            or (first == 192 and second == 168)
            or (first == 169 and second == 254)
        )

    @staticmethod
    def _classify_sensitive_key(key_name: str) -> str | None:
        for pattern, category in _SENSITIVE_KEY_CATEGORIES:
            if pattern.search(key_name):
                return category
        return None

    def _record_stats(
        self,
        counts: Counter[str],
        events: list[RedactionEvent] | None = None,
    ) -> None:
        if not counts and not events:
            return
        with self._stats_lock:
            if counts:
                self._cumulative_counts.update(counts)
            listeners = list(self._listeners)
        if events and listeners:
            for event in events:
                for listener in listeners:
                    listener(event)

    def _redact_string_internal(
        self,
        text: str,
        *,
        source_path: str,
        events: list[RedactionEvent],
        counts: Counter[str],
    ) -> str:
        if not text or _ALREADY_REDACTED_RE.match(text.strip()):
            return text

        current = text
        for rule in self._rules:
            protected_spans = [m.span() for m in _INLINE_REDACTED_SPAN_RE.finditer(current)]

            def _make_sub(
                active_rule: _PatternRule,
                spans: list[tuple[int, int]],
            ) -> Callable[[re.Match[str]], str]:
                def _sub(match: re.Match[str]) -> str:
                    full = match.group(0)
                    # Never match across or inside an already-redacted [REDACTED:...] placeholder.
                    m_start, m_end = match.span()
                    if any(m_start < p_end and m_end > p_start for p_start, p_end in spans):
                        return full
                    if active_rule.validator is not None and not active_rule.validator(match):
                        return full

                    if active_rule.custom_replacer is not None:
                        created: list[str] = []

                        def _ph(cat: str, secret_val: str) -> str:
                            if _ALREADY_REDACTED_RE.match(secret_val.strip()):
                                return secret_val
                            token = self.make_placeholder(cat, secret_val)
                            counts[cat] += 1
                            events.append(
                                RedactionEvent(
                                    category=cat,
                                    placeholder=token,
                                    source_path=source_path,
                                )
                            )
                            created.append(token)
                            return token

                        return active_rule.custom_replacer(match, _ph)

                    placeholder = self.make_placeholder(active_rule.category, full)
                    counts[active_rule.category] += 1
                    events.append(
                        RedactionEvent(
                            category=active_rule.category,
                            placeholder=placeholder,
                            source_path=source_path,
                        )
                    )
                    return placeholder

                return _sub

            current = rule.pattern.sub(_make_sub(rule, protected_spans), current)

        return current

    def redact_text(self, text: str, *, source_path: str = "$") -> RedactionResult:
        """Mask secrets, credentials, tokens, and PII in a free-form string."""
        events: list[RedactionEvent] = []
        counts: Counter[str] = Counter()
        masked = self._redact_string_internal(
            text,
            source_path=source_path,
            events=events,
            counts=counts,
        )
        self._record_stats(counts, events)
        return RedactionResult(
            value=masked,
            redaction_count=sum(counts.values()),
            category_counts=dict(counts),
            events=tuple(events),
        )

    def redact_data(self, payload: Any, *, source_path: str = "$") -> RedactionResult:
        """Recursively mask sensitive dictionary keys and inline secrets/PII across nested structures."""
        events: list[RedactionEvent] = []
        counts: Counter[str] = Counter()

        def _walk(node: Any, path: str) -> Any:
            if isinstance(node, str):
                return self._redact_string_internal(
                    node,
                    source_path=path,
                    events=events,
                    counts=counts,
                )
            if isinstance(node, Mapping):
                out: dict[Any, Any] = {}
                for raw_k, raw_v in node.items():
                    key_str = str(raw_k)
                    child_path = f"{path}.{key_str}"
                    key_category = self._classify_sensitive_key(key_str)
                    if key_category is not None and raw_v is not None and not isinstance(raw_v, bool):
                        should_mask_numeric = (
                            isinstance(raw_v, (int, float))
                            and len(re.sub(r"[^0-9]", "", str(raw_v))) >= 6
                        )
                        if isinstance(raw_v, str) or should_mask_numeric:
                            str_val = str(raw_v).strip()
                            if str_val.lower() in _NON_SENSITIVE_VALUE_LITERALS:
                                out[raw_k] = raw_v
                                continue
                            if _ALREADY_REDACTED_RE.match(str_val):
                                out[raw_k] = raw_v
                                continue
                            placeholder = self.make_placeholder(key_category, str_val)
                            counts[key_category] += 1
                            events.append(
                                RedactionEvent(
                                    category=key_category,
                                    placeholder=placeholder,
                                    source_path=child_path,
                                )
                            )
                            out[raw_k] = placeholder
                            continue
                    out[raw_k] = _walk(raw_v, child_path)
                return out
            if isinstance(node, list):
                return [_walk(item, f"{path}[{idx}]") for idx, item in enumerate(node)]
            if isinstance(node, tuple):
                return tuple(_walk(item, f"{path}[{idx}]") for idx, item in enumerate(node))
            return node

        sanitized = _walk(payload, source_path)
        self._record_stats(counts, events)
        return RedactionResult(
            value=sanitized,
            redaction_count=sum(counts.values()),
            category_counts=dict(counts),
            events=tuple(events),
        )

    def redact_for_model(self, payload: Any, *, source_path: str = "$.model_input") -> RedactionResult:
        """Mandatory pre-flight sanitizer applied before any outbound LLM call."""
        return self.redact_data(payload, source_path=source_path)

    def redact_for_output(self, payload: Any, *, source_path: str = "$.output_package") -> RedactionResult:
        """Mandatory post-processing sanitizer applied before emitting JSON or human-readable reports."""
        return self.redact_data(payload, source_path=source_path)
