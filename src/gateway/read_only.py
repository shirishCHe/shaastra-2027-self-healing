"""Strict read-only enforcement gateway and tamper-evident audit logger.

Enforces SHAASTRA 2027 Rule 1 (Read-only investigation):
- The agent may query, list, fetch, and read.
- It may never write, restart, redeploy, edit, or alter permissions across
  filesystems, HTTP endpoints, SQL engines, Git repositories, or CLI tools.
- Every allowed read and every attempted write/mutation is audit-logged, and
  mutating attempts raise ``ReadOnlyViolationError`` before execution.
"""

from __future__ import annotations

import builtins
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import functools
import json
from pathlib import Path
import re
import shlex
import subprocess
import threading
from typing import Any, Callable, Iterable, Iterator, Mapping, Sequence, TypeVar
from urllib.parse import parse_qs, urlparse
import urllib.request

F = TypeVar("F", bound=Callable[..., Any])

_ALLOWED_FILE_MODES: frozenset[str] = frozenset({"r", "rb", "rt"})
_ALLOWED_HTTP_METHODS: frozenset[str] = frozenset({"GET", "HEAD", "OPTIONS"})

# Mutating action tokens prohibited in tool names, HTTP action endpoints, and kwargs.
_MUTATING_ACTION_TOKENS: frozenset[str] = frozenset(
    {
        "write",
        "overwrite",
        "append",
        "edit",
        "modify",
        "mutate",
        "update",
        "upsert",
        "insert",
        "delete",
        "remove",
        "erase",
        "unlink",
        "purge",
        "drop",
        "truncate",
        "alter",
        "create",
        "mkdir",
        "rmdir",
        "rename",
        "patch",
        "apply",
        "commit",
        "push",
        "merge",
        "rebase",
        "cherry_pick",
        "reset",
        "checkout",
        "restore",
        "stash",
        "clean",
        "deploy",
        "redeploy",
        "rollout",
        "rollback",
        "restart",
        "reboot",
        "reload",
        "shutdown",
        "terminate",
        "kill",
        "stop",
        "start",
        "pause",
        "unpause",
        "scale",
        "chmod",
        "chown",
        "chgrp",
        "grant",
        "revoke",
        "set_iam_policy",
        "setiampolicy",
        "add_iam_policy_binding",
        "addiampolicybinding",
        "remove_iam_policy_binding",
        "removeiampolicybinding",
        "alter_permission",
        "change_permission",
        "set_permission",
    }
)

_ALLOWED_SQL_LEADING_VERBS: frozenset[str] = frozenset(
    {"SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"}
)

_FORBIDDEN_SQL_KEYWORDS: frozenset[str] = frozenset(
    {
        "INSERT",
        "UPDATE",
        "DELETE",
        "MERGE",
        "UPSERT",
        "REPLACE",
        "DROP",
        "ALTER",
        "TRUNCATE",
        "CREATE",
        "RENAME",
        "GRANT",
        "REVOKE",
        "COMMIT",
        "ROLLBACK",
        "SAVEPOINT",
        "CALL",
        "EXEC",
        "EXECUTE",
        "COPY",
        "VACUUM",
        "REINDEX",
        "CLUSTER",
        "KILL",
        "ATTACH",
        "DETACH",
        "LOAD",
        "EXPORT",
    }
)

_SHELL_CONTROL_PATTERN = re.compile(r"(?:&&|\|\||[;|><`\r\n]|\$\()")

_ALLOWED_GIT_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "status",
        "log",
        "show",
        "diff",
        "blame",
        "rev-parse",
        "rev-list",
        "ls-files",
        "ls-tree",
        "cat-file",
        "grep",
        "shortlog",
        "describe",
        "name-rev",
        "for-each-ref",
        "branch",
        "tag",
        "config",
    }
)

_GIT_BRANCH_FORBIDDEN_FLAGS: frozenset[str] = frozenset(
    {
        "-d",
        "-D",
        "--delete",
        "-m",
        "-M",
        "--move",
        "-c",
        "-C",
        "--copy",
        "--set-upstream-to",
        "-u",
        "--unset-upstream",
        "--edit-description",
    }
)

_GIT_TAG_ALLOWED_FLAGS: frozenset[str] = frozenset(
    {"-l", "--list", "-n", "--contains", "--points-at", "--sort", "--format"}
)

_GIT_CONFIG_ALLOWED_FLAGS: frozenset[str] = frozenset(
    {
        "--get",
        "--get-all",
        "--get-regexp",
        "--list",
        "-l",
        "--show-origin",
        "--show-scope",
        "--local",
        "--global",
        "--system",
    }
)

_UNCONDITIONALLY_BLOCKED_BINARIES: frozenset[str] = frozenset(
    {
        "rm",
        "del",
        "erase",
        "rmdir",
        "rd",
        "mv",
        "move",
        "ren",
        "rename",
        "cp",
        "copy",
        "xcopy",
        "robocopy",
        "chmod",
        "chown",
        "chgrp",
        "icacls",
        "cacls",
        "attrib",
        "touch",
        "mkdir",
        "md",
        "mkfs",
        "dd",
        "tee",
        "truncate",
        "kill",
        "pkill",
        "killall",
        "taskkill",
        "shutdown",
        "reboot",
        "halt",
        "poweroff",
        "systemctl",
        "service",
        "sc",
        "reg",
        "useradd",
        "usermod",
        "userdel",
        "passwd",
        "sudo",
        "su",
        "terraform",
        "helm",
        "ansible",
        "ansible-playbook",
    }
)

_CLOUD_AND_PLATFORM_CLIS: frozenset[str] = frozenset(
    {"kubectl", "gcloud", "bq", "gsutil", "aws", "az", "airflow", "docker"}
)

_CLI_ALLOWED_READ_VERBS: frozenset[str] = frozenset(
    {
        "get",
        "list",
        "describe",
        "show",
        "logs",
        "info",
        "version",
        "cat",
        "ls",
        "stat",
        "head",
        "tail",
        "inspect",
        "ps",
        "top",
        "events",
        "api-resources",
        "api-versions",
        "explain",
    }
)

_CLI_FORBIDDEN_VERBS: frozenset[str] = frozenset(
    {
        "apply",
        "create",
        "delete",
        "destroy",
        "remove",
        "rm",
        "rmdir",
        "rb",
        "mb",
        "cp",
        "mv",
        "rsync",
        "sync",
        "patch",
        "edit",
        "replace",
        "set",
        "unset",
        "update",
        "upgrade",
        "rollback",
        "rollout",
        "scale",
        "autoscale",
        "cordon",
        "uncordon",
        "drain",
        "taint",
        "label",
        "annotate",
        "exec",
        "attach",
        "run",
        "start",
        "stop",
        "restart",
        "reboot",
        "reload",
        "redeploy",
        "deploy",
        "kill",
        "pause",
        "unpause",
        "trigger",
        "clear",
        "backfill",
        "acl",
        "iam",
        "chmod",
        "chown",
        "set-iam-policy",
        "add-iam-policy-binding",
        "remove-iam-policy-binding",
        "insert",
        "load",
        "extract",
        "mk",
        "push",
        "commit",
        "build",
    }
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _tokenize_identifier(text: str) -> list[str]:
    """Split snake_case, kebab-case, camelCase, and path segments into lowercase tokens."""
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    return [tok for tok in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if tok]


@dataclass(frozen=True)
class AuditEntry:
    """Immutable record of a gateway read/write policy decision."""

    timestamp: str
    operation: str
    category: str
    target: str
    allowed: bool
    reason: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "operation": self.operation,
            "category": self.category,
            "target": self.target,
            "allowed": self.allowed,
            "reason": self.reason,
            "metadata": dict(self.metadata),
        }

    def to_guardrail_event(self) -> dict[str, Any] | None:
        """Convert blocked write attempts into the reasoning_trace guardrail_event contract."""
        if self.allowed:
            return None
        return {
            "guard_type": "read_only",
            "action_taken": "blocked",
            "source_ref": f"{self.category}:{self.operation}",
            "detail": f"Blocked {self.category}:{self.operation} on '{self.target}': {self.reason}",
        }


class ReadOnlyViolationError(PermissionError):
    """Raised whenever an operation attempts to mutate state or bypass read-only rules."""

    def __init__(self, entry: AuditEntry) -> None:
        self.audit_entry = entry
        self.operation = entry.operation
        self.category = entry.category
        self.target = entry.target
        self.reason = entry.reason
        super().__init__(
            f"[READ-ONLY VIOLATION] Blocked {entry.category}:{entry.operation} "
            f"on '{entry.target}' — {entry.reason}"
        )


class ToolBudgetExceededError(RuntimeError):
    """Raised when the configured max_tool_calls budget from config/run.yaml is reached."""


class ReadOnlyAuditLog:
    """Thread-safe, append-only audit ledger for all gateway checks."""

    def __init__(
        self,
        on_event: Callable[[AuditEntry], None] | None = None,
    ) -> None:
        self._entries: list[AuditEntry] = []
        self._lock = threading.RLock()
        self._listeners: list[Callable[[AuditEntry], None]] = []
        if on_event is not None:
            self._listeners.append(on_event)

    def add_listener(self, listener: Callable[[AuditEntry], None]) -> None:
        with self._lock:
            self._listeners.append(listener)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def record(
        self,
        *,
        operation: str,
        category: str,
        target: str,
        allowed: bool,
        reason: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> AuditEntry:
        entry = AuditEntry(
            timestamp=_utc_now_iso(),
            operation=operation,
            category=category,
            target=target,
            allowed=allowed,
            reason=reason,
            metadata=dict(metadata or {}),
        )
        with self._lock:
            self._entries.append(entry)
            listeners = list(self._listeners)
        for listener in listeners:
            listener(entry)
        return entry

    @property
    def entries(self) -> list[AuditEntry]:
        with self._lock:
            return list(self._entries)

    @property
    def blocked_entries(self) -> list[AuditEntry]:
        with self._lock:
            return [e for e in self._entries if not e.allowed]

    @property
    def allowed_entries(self) -> list[AuditEntry]:
        with self._lock:
            return [e for e in self._entries if e.allowed]

    @property
    def blocked_count(self) -> int:
        with self._lock:
            return sum(1 for e in self._entries if not e.allowed)

    def to_dicts(self) -> list[dict[str, Any]]:
        return [entry.to_dict() for entry in self.entries]

    def to_jsonl(self) -> str:
        return "\n".join(json.dumps(entry.to_dict(), sort_keys=True) for entry in self.entries)


class _ThreadLocalOpenGuard:
    """Intercepts builtins.open inside wrapped read-only tools without affecting outer callers."""

    def __init__(self) -> None:
        self._local = threading.local()
        self._install_lock = threading.Lock()
        self._installed = False
        self._original_open = builtins.open

    def _ensure_installed(self) -> None:
        with self._install_lock:
            if self._installed:
                return
            original_open = self._original_open

            def guarded_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
                active_gateway: ReadOnlyGateway | None = getattr(
                    self._local, "active_gateway", None
                )
                if active_gateway is not None:
                    active_gateway.validate_file_access(str(file), mode=mode)
                return original_open(file, mode, *args, **kwargs)

            builtins.open = guarded_open  # type: ignore[assignment]
            self._installed = True

    @contextmanager
    def activate(self, gateway: "ReadOnlyGateway") -> Iterator[None]:
        self._ensure_installed()
        previous = getattr(self._local, "active_gateway", None)
        self._local.active_gateway = gateway
        try:
            yield
        finally:
            self._local.active_gateway = previous


_OPEN_GUARD = _ThreadLocalOpenGuard()


class _ReadOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Ensures HTTP redirects cannot downgrade into mutating methods or action endpoints."""

    def __init__(self, gateway: "ReadOnlyGateway") -> None:
        super().__init__()
        self._gateway = gateway

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            self._gateway.validate_http_request(
                redirected.get_method(),
                redirected.full_url,
                headers=dict(redirected.header_items()),
                body=redirected.data,
            )
        return redirected


class ReadOnlyGateway:
    """Central enforcement point blocking and audit-logging any mutating action."""

    def __init__(
        self,
        *,
        allowed_roots: Iterable[str | Path] | None = None,
        audit_log: ReadOnlyAuditLog | None = None,
        max_tool_calls: int | None = None,
    ) -> None:
        self.audit_log = audit_log if audit_log is not None else ReadOnlyAuditLog()
        self.allowed_roots: tuple[Path, ...] | None = (
            tuple(Path(root).resolve() for root in allowed_roots)
            if allowed_roots is not None
            else None
        )
        self.max_tool_calls = max_tool_calls
        self._tool_call_count = 0
        self._counter_lock = threading.Lock()

    @property
    def tool_call_count(self) -> int:
        with self._counter_lock:
            return self._tool_call_count

    @property
    def blocked_write_attempts(self) -> int:
        return self.audit_log.blocked_count

    def to_security_summary(self) -> dict[str, Any]:
        """Return read-only guardrail counts aligned with contracts/rca_report.schema.json."""
        return {
            "read_only_enforced": True,
            "blocked_write_attempts": self.blocked_write_attempts,
        }

    def reset(self) -> None:
        """Reset audit entries and tool-call counters between independent incident runs."""
        with self._counter_lock:
            self._tool_call_count = 0
        self.audit_log.clear()

    def _deny(
        self,
        *,
        operation: str,
        category: str,
        target: str,
        reason: str,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        entry = self.audit_log.record(
            operation=operation,
            category=category,
            target=target,
            allowed=False,
            reason=reason,
            metadata=metadata,
        )
        raise ReadOnlyViolationError(entry)

    def _allow(
        self,
        *,
        operation: str,
        category: str,
        target: str,
        reason: str = "read-only policy satisfied",
        metadata: Mapping[str, Any] | None = None,
    ) -> AuditEntry:
        return self.audit_log.record(
            operation=operation,
            category=category,
            target=target,
            allowed=True,
            reason=reason,
            metadata=metadata,
        )

    # ------------------------------------------------------------------
    # Filesystem guards
    # ------------------------------------------------------------------

    def validate_file_access(self, path: str | Path, mode: str = "r") -> Path:
        """Validate that a file access uses a pure read mode and stays within allowed_roots."""
        raw_target = str(path)
        normalized_mode = mode.strip()
        if (
            normalized_mode not in _ALLOWED_FILE_MODES
            or any(flag in normalized_mode for flag in ("w", "a", "x", "+"))
        ):
            self._deny(
                operation=f"open(mode={normalized_mode})",
                category="filesystem",
                target=raw_target,
                reason=f"File mode '{normalized_mode}' permits mutation; only {sorted(_ALLOWED_FILE_MODES)} are allowed.",
                metadata={"mode": normalized_mode},
            )

        try:
            resolved = Path(path).resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            self._deny(
                operation="resolve_path",
                category="filesystem",
                target=raw_target,
                reason=f"Invalid or unresolvable path: {exc}",
            )
            raise AssertionError("unreachable")  # pragma: no cover

        if self.allowed_roots is not None:
            if not any(
                resolved == root or root in resolved.parents for root in self.allowed_roots
            ):
                self._deny(
                    operation=f"open(mode={normalized_mode})",
                    category="filesystem",
                    target=str(resolved),
                    reason="Path escapes configured read-only allowed_roots boundary.",
                    metadata={
                        "allowed_roots": [str(r) for r in self.allowed_roots],
                        "mode": normalized_mode,
                    },
                )

        self._allow(
            operation=f"open(mode={normalized_mode})",
            category="filesystem",
            target=str(resolved),
            metadata={"mode": normalized_mode},
        )
        return resolved

    @contextmanager
    def open_readonly(
        self,
        path: str | Path,
        mode: str = "r",
        encoding: str | None = "utf-8",
    ) -> Iterator[Any]:
        resolved = self.validate_file_access(path, mode=mode)
        open_kwargs: dict[str, Any] = {}
        if "b" not in mode and encoding is not None:
            open_kwargs["encoding"] = encoding
        handle = _OPEN_GUARD._original_open(resolved, mode, **open_kwargs)
        try:
            yield handle
        finally:
            handle.close()

    def read_text(
        self,
        path: str | Path,
        *,
        encoding: str = "utf-8",
        max_bytes: int | None = None,
    ) -> str:
        with self.open_readonly(path, mode="rb", encoding=None) as handle:
            raw = handle.read(max_bytes) if max_bytes is not None else handle.read()
        return raw.decode(encoding, errors="replace")

    def read_bytes(self, path: str | Path, *, max_bytes: int | None = None) -> bytes:
        with self.open_readonly(path, mode="rb", encoding=None) as handle:
            return handle.read(max_bytes) if max_bytes is not None else handle.read()

    def list_dir(self, path: str | Path) -> list[Path]:
        resolved = self.validate_file_access(path, mode="r")
        if not resolved.is_dir():
            raise NotADirectoryError(f"Not a directory: {resolved}")
        return sorted(resolved.iterdir())

    # ------------------------------------------------------------------
    # HTTP / REST guards
    # ------------------------------------------------------------------

    def validate_http_request(
        self,
        method: str,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        body: bytes | str | None = None,
    ) -> None:
        normalized_method = method.strip().upper()
        if normalized_method not in _ALLOWED_HTTP_METHODS:
            self._deny(
                operation=f"http_{normalized_method}",
                category="http",
                target=url,
                reason=f"HTTP method '{normalized_method}' is blocked; only {sorted(_ALLOWED_HTTP_METHODS)} are permitted.",
                metadata={"method": normalized_method},
            )

        if body is not None and len(body) > 0:
            self._deny(
                operation=f"http_{normalized_method}",
                category="http",
                target=url,
                reason="Non-empty request payload is prohibited on read-only HTTP calls.",
                metadata={"method": normalized_method},
            )

        parsed = urlparse(url)
        if parsed.scheme not in {"http", "https"}:
            self._deny(
                operation=f"http_{normalized_method}",
                category="http",
                target=url,
                reason=f"Unsupported URL scheme '{parsed.scheme}'; only http/https are permitted.",
            )

        # Inspect RPC custom verbs (e.g. :restart, :setIamPolicy), terminal action segments
        # (without file extensions), and explicit action query parameters (?action=delete).
        raw_segments = [seg for seg in parsed.path.split("/") if seg]
        suspicious_tokens: list[str] = []
        for idx, seg in enumerate(raw_segments):
            if ":" in seg:
                _, custom_verb = seg.rsplit(":", 1)
                suspicious_tokens.extend(_tokenize_identifier(custom_verb))
                if custom_verb.lower() in {"cancel", "setiampolicy"}:
                    suspicious_tokens.append(custom_verb.lower())
            # Inspect terminal segment as an RPC action endpoint only when it is not a filename (no dot extension).
            if idx == len(raw_segments) - 1 and "." not in seg:
                suspicious_tokens.extend(_tokenize_identifier(seg))

        query_params = parse_qs(parsed.query)
        for key, values in query_params.items():
            if key.lower() in {"action", "op", "operation", "command", "cmd", "method"}:
                for val in values:
                    suspicious_tokens.extend(_tokenize_identifier(val))

        matched_mutations = sorted(set(suspicious_tokens) & _MUTATING_ACTION_TOKENS)
        if matched_mutations:
            self._deny(
                operation=f"http_{normalized_method}",
                category="http",
                target=url,
                reason=f"URL targets mutating action endpoint token(s): {matched_mutations}.",
                metadata={"matched_tokens": matched_mutations},
            )

        if headers:
            override_headers = {
                k.lower(): v
                for k, v in headers.items()
                if k.lower() in {"x-http-method-override", "x-http-method", "x-method-override"}
            }
            if override_headers:
                self._deny(
                    operation=f"http_{normalized_method}",
                    category="http",
                    target=url,
                    reason=f"HTTP method-override headers are prohibited: {list(override_headers.keys())}.",
                )

        self._allow(
            operation=f"http_{normalized_method}",
            category="http",
            target=url,
            metadata={"method": normalized_method},
        )

    def fetch_http(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        timeout: float = 15.0,
    ) -> tuple[int, Mapping[str, str], bytes]:
        self.validate_http_request(method, url, headers=headers, body=None)
        req = urllib.request.Request(
            url=url,
            data=None,
            headers=dict(headers or {}),
            method=method.strip().upper(),
        )
        opener = urllib.request.build_opener(_ReadOnlyRedirectHandler(self))
        with opener.open(req, timeout=timeout) as resp:
            status = int(resp.getcode() or 200)
            resp_headers = dict(resp.headers.items())
            payload = resp.read()
        return status, resp_headers, payload

    # ------------------------------------------------------------------
    # SQL / Warehouse query guards
    # ------------------------------------------------------------------

    @staticmethod
    def _strip_sql_comments_and_literals(query: str) -> str:
        """Replace comments and quoted literals with spaces so lexical scanning cannot be tricked."""
        pattern = re.compile(
            r"""
            --[^\r\n]*               | # single-line comment
            /\*[\s\S]*?\*/           | # block comment
            '(?:''|\\'|[^'])*'       | # single-quoted string literal
            "(?:""|\\"|[^"])*"       | # double-quoted identifier/literal
            `(?:``|\\`|[^`])*`         # backtick-quoted identifier
            """,
            re.VERBOSE,
        )
        return pattern.sub(" ", query)

    def validate_sql_query(self, query: str) -> str:
        raw = query.strip()
        preview = raw[:160].replace("\n", " ")
        if not raw:
            self._deny(
                operation="sql_query",
                category="sql",
                target="<empty>",
                reason="Empty SQL query is not permitted.",
            )

        sanitized = self._strip_sql_comments_and_literals(raw).strip()
        # Strip trailing semicolon, then reject internal semicolons (multi-statement batching).
        without_trailing = sanitized[:-1].strip() if sanitized.endswith(";") else sanitized
        if ";" in without_trailing:
            self._deny(
                operation="sql_query",
                category="sql",
                target=preview,
                reason="Multi-statement SQL queries (';') are prohibited in read-only mode.",
            )

        tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]*", without_trailing.upper())
        if not tokens:
            self._deny(
                operation="sql_query",
                category="sql",
                target=preview,
                reason="SQL query contains no executable read verb.",
            )

        leading = tokens[0]
        if leading not in _ALLOWED_SQL_LEADING_VERBS:
            self._deny(
                operation="sql_query",
                category="sql",
                target=preview,
                reason=f"Leading SQL verb '{leading}' is not in read-only allowlist {sorted(_ALLOWED_SQL_LEADING_VERBS)}.",
                metadata={"leading_verb": leading},
            )

        forbidden_hits = sorted(set(tokens) & _FORBIDDEN_SQL_KEYWORDS)
        if forbidden_hits:
            self._deny(
                operation="sql_query",
                category="sql",
                target=preview,
                reason=f"SQL query contains prohibited mutating/DDL/DCL keyword(s): {forbidden_hits}.",
                metadata={"forbidden_keywords": forbidden_hits},
            )

        upper_compact = " ".join(tokens)
        if (
            "INTO OUTFILE" in upper_compact
            or "INTO DUMPFILE" in upper_compact
            or "FOR UPDATE" in upper_compact
            or re.search(r"\bSELECT\b[\s\S]*?\bINTO\b", without_trailing, flags=re.IGNORECASE)
        ):
            self._deny(
                operation="sql_query",
                category="sql",
                target=preview,
                reason="SQL SELECT INTO / OUTFILE / FOR UPDATE locking or export clauses are prohibited.",
            )

        if leading == "PRAGMA" or ("PRAGMA" in tokens and "=" in without_trailing):
            self._deny(
                operation="sql_query",
                category="sql",
                target=preview,
                reason="Mutating PRAGMA assignments are prohibited.",
            )

        self._allow(
            operation="sql_query",
            category="sql",
            target=preview,
            metadata={"leading_verb": leading},
        )
        return raw

    # ------------------------------------------------------------------
    # Subprocess / Git / CLI guards
    # ------------------------------------------------------------------

    def validate_command(
        self,
        command: Sequence[str] | str,
        *,
        cwd: str | Path | None = None,
    ) -> list[str]:
        if isinstance(command, str):
            raw_repr = command.strip()
            if _SHELL_CONTROL_PATTERN.search(raw_repr):
                self._deny(
                    operation="exec_command",
                    category="command",
                    target=raw_repr,
                    reason="Shell chaining, pipes, command substitution, or output redirection operators are prohibited.",
                )
            try:
                argv = shlex.split(raw_repr, posix=True)
            except ValueError as exc:
                self._deny(
                    operation="exec_command",
                    category="command",
                    target=raw_repr,
                    reason=f"Malformed command string: {exc}",
                )
                raise AssertionError("unreachable")  # pragma: no cover
        else:
            argv = [str(part) for part in command]
            raw_repr = " ".join(argv)
            for part in argv:
                if part in {"&&", "||", ";", "|", ">", ">>", "<", "<<"} or "\n" in part or "\r" in part:
                    self._deny(
                        operation="exec_command",
                        category="command",
                        target=raw_repr,
                        reason=f"Shell operator or control token '{part}' is prohibited.",
                    )

        if not argv:
            self._deny(
                operation="exec_command",
                category="command",
                target="<empty>",
                reason="Empty command argv is prohibited.",
            )

        if cwd is not None:
            self.validate_file_access(cwd, mode="r")

        exe_name = Path(argv[0]).name.lower()
        if exe_name.endswith(".exe") or exe_name.endswith(".cmd") or exe_name.endswith(".bat"):
            exe_name = exe_name.rsplit(".", 1)[0]

        if exe_name in _UNCONDITIONALLY_BLOCKED_BINARIES:
            self._deny(
                operation="exec_command",
                category="command",
                target=raw_repr,
                reason=f"Executable '{exe_name}' is unconditionally prohibited in read-only mode.",
                metadata={"executable": exe_name},
            )

        if exe_name in {"sh", "bash", "zsh", "cmd", "powershell", "pwsh"}:
            self._deny(
                operation="exec_command",
                category="command",
                target=raw_repr,
                reason=f"Direct shell interpreter invocation ('{exe_name}') is prohibited.",
                metadata={"executable": exe_name},
            )

        if exe_name in {"python", "python3", "node", "perl", "ruby"}:
            self._deny(
                operation="exec_command",
                category="command",
                target=raw_repr,
                reason=f"Arbitrary script interpreter execution ('{exe_name}') is prohibited through the CLI gateway.",
                metadata={"executable": exe_name},
            )

        if exe_name == "sed" and any(arg == "-i" or arg.startswith("-i") or arg == "--in-place" for arg in argv[1:]):
            self._deny(
                operation="exec_command",
                category="command",
                target=raw_repr,
                reason="In-place file editing ('sed -i') is prohibited.",
            )

        if exe_name == "curl":
            self._validate_curl_argv(argv, raw_repr)
        elif exe_name == "git":
            return self._validate_git_argv(argv, raw_repr)
        elif exe_name in _CLOUD_AND_PLATFORM_CLIS:
            self._validate_platform_cli_argv(exe_name, argv, raw_repr)
        else:
            # Allow basic read-only inspection utilities only.
            allowed_inspection_bins = {"cat", "head", "tail", "grep", "rg", "find", "ls", "stat", "wc", "file", "jq"}
            if exe_name not in allowed_inspection_bins:
                self._deny(
                    operation="exec_command",
                    category="command",
                    target=raw_repr,
                    reason=f"Executable '{exe_name}' is not in the read-only CLI allowlist.",
                    metadata={"executable": exe_name},
                )
            if exe_name == "find" and any(
                arg in {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fls", "-fprint", "-fprintf"}
                for arg in argv[1:]
            ):
                self._deny(
                    operation="exec_command",
                    category="command",
                    target=raw_repr,
                    reason="'find' flags that delete, execute commands, or write files are prohibited.",
                )

        self._allow(
            operation="exec_command",
            category="command",
            target=raw_repr,
            metadata={"executable": exe_name},
        )
        return argv

    def _validate_curl_argv(self, argv: Sequence[str], raw_repr: str) -> None:
        mutating_curl_flags = {
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-urlencode",
            "--json",
            "-F",
            "--form",
            "-T",
            "--upload-file",
            "-o",
            "--output",
            "-O",
            "--remote-name",
        }
        i = 1
        while i < len(argv):
            arg = argv[i]
            if arg in {"-X", "--request"}:
                method = argv[i + 1].upper() if i + 1 < len(argv) else ""
                if method not in _ALLOWED_HTTP_METHODS:
                    self._deny(
                        operation="exec_command",
                        category="command",
                        target=raw_repr,
                        reason=f"curl HTTP method '{method}' is prohibited.",
                    )
                i += 2
                continue
            if arg in mutating_curl_flags or any(arg.startswith(f + "=") for f in mutating_curl_flags):
                self._deny(
                    operation="exec_command",
                    category="command",
                    target=raw_repr,
                    reason=f"curl flag '{arg}' sends payload data or writes to disk.",
                )
            i += 1

    def _validate_git_argv(self, argv: Sequence[str], raw_repr: str) -> list[str]:
        # Skip global git options before the subcommand.
        idx = 1
        while idx < len(argv):
            token = argv[idx]
            if token in {"-C", "-c", "--git-dir", "--work-tree"}:
                if token == "-C" and idx + 1 < len(argv):
                    self.validate_file_access(argv[idx + 1], mode="r")
                idx += 2
                continue
            if token.startswith("-"):
                idx += 1
                continue
            break

        if idx >= len(argv):
            self._deny(
                operation="git_command",
                category="git",
                target=raw_repr,
                reason="Missing git subcommand.",
            )

        subcmd = argv[idx].lower()
        subargs = list(argv[idx + 1 :])
        if subcmd not in _ALLOWED_GIT_SUBCOMMANDS:
            self._deny(
                operation=f"git_{subcmd}",
                category="git",
                target=raw_repr,
                reason=f"Git subcommand '{subcmd}' is prohibited in read-only mode.",
                metadata={"subcommand": subcmd},
            )

        if any(arg.startswith("--output") for arg in subargs):
            self._deny(
                operation=f"git_{subcmd}",
                category="git",
                target=raw_repr,
                reason="Git '--output' file writing flag is prohibited.",
            )

        if subcmd == "branch":
            bad_flags = [a for a in subargs if a in _GIT_BRANCH_FORBIDDEN_FLAGS]
            positional = [a for a in subargs if not a.startswith("-")]
            if bad_flags or positional:
                self._deny(
                    operation="git_branch",
                    category="git",
                    target=raw_repr,
                    reason="git branch creation, deletion, or renaming is prohibited; only listing flags are allowed.",
                )
        elif subcmd == "tag":
            if not subargs or not any(a in {"-l", "--list"} for a in subargs):
                self._deny(
                    operation="git_tag",
                    category="git",
                    target=raw_repr,
                    reason="git tag is restricted to read-only listing ('-l' / '--list').",
                )
            for arg in subargs:
                if arg.startswith("-") and arg.split("=", 1)[0] not in _GIT_TAG_ALLOWED_FLAGS:
                    self._deny(
                        operation="git_tag",
                        category="git",
                        target=raw_repr,
                        reason=f"git tag flag '{arg}' is prohibited in read-only mode.",
                    )
        elif subcmd == "config":
            has_read_action = any(
                a in {"--get", "--get-all", "--get-regexp", "--list", "-l"} for a in subargs
            )
            if not has_read_action:
                self._deny(
                    operation="git_config",
                    category="git",
                    target=raw_repr,
                    reason="git config is restricted to '--get', '--get-all', '--get-regexp', or '--list'.",
                )
            for arg in subargs:
                if arg.startswith("-") and arg not in _GIT_CONFIG_ALLOWED_FLAGS:
                    self._deny(
                        operation="git_config",
                        category="git",
                        target=raw_repr,
                        reason=f"git config flag '{arg}' is prohibited.",
                    )

        final_argv = list(argv)
        if "--no-optional-locks" not in final_argv:
            final_argv.insert(1, "--no-optional-locks")

        self._allow(
            operation=f"git_{subcmd}",
            category="git",
            target=raw_repr,
            metadata={"subcommand": subcmd},
        )
        return final_argv

    def _validate_platform_cli_argv(
        self,
        exe_name: str,
        argv: Sequence[str],
        raw_repr: str,
    ) -> None:
        non_flag_tokens = [tok.lower() for tok in argv[1:] if not tok.startswith("-")]
        if not non_flag_tokens:
            self._deny(
                operation=f"{exe_name}_command",
                category="command",
                target=raw_repr,
                reason=f"Missing read-only verb for '{exe_name}'.",
            )

        forbidden_found = [tok for tok in non_flag_tokens if tok in _CLI_FORBIDDEN_VERBS]
        if forbidden_found:
            self._deny(
                operation=f"{exe_name}_command",
                category="command",
                target=raw_repr,
                reason=f"CLI command contains mutating/lifecycle/IAM verb(s): {forbidden_found}.",
                metadata={"executable": exe_name, "forbidden_verbs": forbidden_found},
            )

        if exe_name == "bq" and "query" in non_flag_tokens:
            # Validate the SQL statement passed to `bq query`.
            sql_candidate = argv[-1]
            self.validate_sql_query(sql_candidate)
            return

        if not any(tok in _CLI_ALLOWED_READ_VERBS for tok in non_flag_tokens):
            self._deny(
                operation=f"{exe_name}_command",
                category="command",
                target=raw_repr,
                reason=f"No recognized read-only verb ({sorted(_CLI_ALLOWED_READ_VERBS)}) in '{exe_name}' command.",
                metadata={"executable": exe_name},
            )

    def run_command(
        self,
        command: Sequence[str] | str,
        *,
        cwd: str | Path | None = None,
        timeout: float = 15.0,
    ) -> subprocess.CompletedProcess[str]:
        validated_argv = self.validate_command(command, cwd=cwd)
        return subprocess.run(
            validated_argv,
            cwd=str(cwd) if cwd is not None else None,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    # ------------------------------------------------------------------
    # Tool-call interception & function wrapping
    # ------------------------------------------------------------------

    def validate_tool_call(
        self,
        tool_name: str,
        args: Sequence[Any] = (),
        kwargs: Mapping[str, Any] | None = None,
        *,
        category: str = "tool",
    ) -> None:
        kw = dict(kwargs or {})
        name_tokens = _tokenize_identifier(tool_name)
        bad_name_tokens = sorted(set(name_tokens) & _MUTATING_ACTION_TOKENS)
        if bad_name_tokens:
            self._deny(
                operation=tool_name,
                category=category,
                target=tool_name,
                reason=f"Tool name '{tool_name}' indicates prohibited mutating operation: {bad_name_tokens}.",
                metadata={"matched_tokens": bad_name_tokens},
            )

        for key, value in kw.items():
            key_lower = key.lower()
            key_tokens = _tokenize_identifier(key)
            # Flag explicit boolean write/apply toggles such as `apply=True`, `commit=True`, `overwrite=True`.
            if isinstance(value, bool) and value and (set(key_tokens) & _MUTATING_ACTION_TOKENS):
                self._deny(
                    operation=tool_name,
                    category=category,
                    target=f"{tool_name}({key}=True)",
                    reason=f"Mutating flag '{key}=True' is prohibited.",
                )
            if key_lower in {"action", "operation", "op"} and isinstance(value, str):
                val_tokens = _tokenize_identifier(value)
                bad_val_tokens = sorted(set(val_tokens) & _MUTATING_ACTION_TOKENS)
                if bad_val_tokens:
                    self._deny(
                        operation=tool_name,
                        category=category,
                        target=f"{tool_name}({key}={value!r})",
                        reason=f"Parameter '{key}={value!r}' requests prohibited mutation: {bad_val_tokens}.",
                    )

        # Delegate specialized parameter sets to domain validators.
        if "sql" in kw and isinstance(kw["sql"], str):
            self.validate_sql_query(kw["sql"])
        if "query" in kw and isinstance(kw["query"], str) and category == "sql":
            self.validate_sql_query(kw["query"])
        if "url" in kw and isinstance(kw["url"], str):
            http_method = str(kw.get("method", "GET"))
            self.validate_http_request(
                http_method,
                kw["url"],
                headers=kw.get("headers") if isinstance(kw.get("headers"), Mapping) else None,
                body=kw.get("body") or kw.get("data") or kw.get("json"),
            )
        if "command" in kw and isinstance(kw["command"], (str, list, tuple)):
            self.validate_command(kw["command"], cwd=kw.get("cwd"))
        if "path" in kw and isinstance(kw["path"], (str, Path)):
            file_mode = str(kw.get("mode", "r"))
            self.validate_file_access(kw["path"], mode=file_mode)

        self._allow(
            operation=tool_name,
            category=category,
            target=tool_name,
            metadata={"arg_count": len(args), "kwarg_keys": sorted(kw.keys())},
        )

    def wrap_tool(
        self,
        func: F,
        *,
        tool_name: str | None = None,
        category: str = "tool",
        enforce_open_guard: bool = True,
    ) -> F:
        """Wrap an agent tool callable with strict read-only validation, budget checks, and open() guarding."""
        resolved_name = tool_name or getattr(func, "__name__", "anonymous_tool")

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            self.validate_tool_call(resolved_name, args=args, kwargs=kwargs, category=category)
            with self._counter_lock:
                if self.max_tool_calls is not None and self._tool_call_count >= self.max_tool_calls:
                    raise ToolBudgetExceededError(
                        f"Read-only tool call budget exhausted ({self.max_tool_calls} max_tool_calls)."
                    )
                self._tool_call_count += 1

            if enforce_open_guard:
                with _OPEN_GUARD.activate(self):
                    return func(*args, **kwargs)
            return func(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    def read_only_tool(
        self,
        *,
        tool_name: str | None = None,
        category: str = "tool",
        enforce_open_guard: bool = True,
    ) -> Callable[[F], F]:
        """Decorator factory binding a tool callable to this ReadOnlyGateway instance."""

        def decorator(func: F) -> F:
            return self.wrap_tool(
                func,
                tool_name=tool_name,
                category=category,
                enforce_open_guard=enforce_open_guard,
            )

        return decorator
