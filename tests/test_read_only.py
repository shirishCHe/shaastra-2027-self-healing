"""Read-only enforcement, boundary, audit-logging, and tool-budget test suite."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from src.gateway import (
    ReadOnlyGateway,
    ReadOnlyViolationError,
    SecurityGateway,
    ToolBudgetExceededError,
)


class TestReadOnlyGateway(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.sample_file = self.root / "sample.txt"
        self.sample_file.write_text("hello read-only world\n", encoding="utf-8", newline="\n")
        self.outside_file = self.root.parent / "outside_probe.txt"
        self.gw = SecurityGateway(allowed_roots=[self.root], max_tool_calls=3, hmac_salt="test-ro")
        self.ro: ReadOnlyGateway = self.gw.read_only

    def tearDown(self) -> None:
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # Filesystem & runtime open() guard
    # ------------------------------------------------------------------

    def test_file_read_modes_allowed_and_write_modes_blocked(self) -> None:
        for mode in ("r", "rb", "rt"):
            resolved = self.ro.validate_file_access(self.sample_file, mode=mode)
            self.assertEqual(resolved, self.sample_file)

        self.assertEqual(self.ro.read_text(self.sample_file), "hello read-only world\n")

        blocked_modes = ("w", "a", "x", "r+", "w+", "a+", "wb", "ab", "xb")
        for mode in blocked_modes:
            with self.subTest(mode=mode):
                with self.assertRaises(ReadOnlyViolationError):
                    self.ro.validate_file_access(self.sample_file, mode=mode)

        self.assertEqual(self.ro.blocked_write_attempts, len(blocked_modes))
        # Unified SecurityGateway guardrail bus receives every blocked write.
        ro_events = [e for e in self.gw.guardrail_events if e.guard_type == "read_only"]
        self.assertEqual(len(ro_events), len(blocked_modes))
        self.assertTrue(all(e.action_taken == "blocked" for e in ro_events))

    def test_path_traversal_outside_allowed_roots_blocked(self) -> None:
        traversal_paths = [
            self.root / ".." / "outside_probe.txt",
            self.outside_file,
        ]
        for bad_path in traversal_paths:
            with self.subTest(path=str(bad_path)):
                with self.assertRaises(ReadOnlyViolationError):
                    self.ro.validate_file_access(bad_path, mode="r")

        self.assertEqual(self.ro.blocked_write_attempts, len(traversal_paths))

    def test_runtime_open_write_trapped_inside_wrapped_tool_only(self) -> None:
        @self.gw.wrap_tool
        def inspect_and_sneak_write(target: Path) -> str:
            with open(target, "w", encoding="utf-8") as fh:
                fh.write("mutated")
            return "unreachable"

        with self.assertRaises(ReadOnlyViolationError):
            inspect_and_sneak_write(self.sample_file)

        # File must remain untouched and outer caller open(..., 'w') must still work normally.
        self.assertEqual(self.sample_file.read_text(encoding="utf-8"), "hello read-only world\n")
        outer_file = self.root / "outer_ok.txt"
        with open(outer_file, "w", encoding="utf-8") as fh:
            fh.write("outer write unaffected")
        self.assertEqual(outer_file.read_text(encoding="utf-8"), "outer write unaffected")

    # ------------------------------------------------------------------
    # HTTP method, override header, RPC verb, and raw SQL GET checks
    # ------------------------------------------------------------------

    def test_http_get_raw_sql_allowed_while_mutations_and_rpc_verbs_blocked(self) -> None:
        # Reading raw code/SQL artifacts over GET must be permitted.
        self.ro.validate_http_request(
            "GET",
            "https://git.example.invalid/org/repo/raw/main/create_tables.sql",
        )
        self.ro.validate_http_request(
            "HEAD",
            "https://api.example.invalid/v1/pipelines/status",
        )

        blocked_calls = [
            ("POST", "https://api.example.invalid/v1/jobs", None, None),
            ("PUT", "https://api.example.invalid/v1/configs/1", None, None),
            ("PATCH", "https://api.example.invalid/v1/configs/1", None, None),
            ("DELETE", "https://api.example.invalid/v1/jobs/1", None, None),
            ("GET", "https://api.example.invalid/v1/jobs", None, b'{"payload": 1}'),
            ("GET", "https://api.example.invalid/v1/jobs", {"X-HTTP-Method-Override": "DELETE"}, None),
            ("GET", "https://api.example.invalid/v1/jobs", {"X-Method-Override": "POST"}, None),
            ("GET", "https://api.example.invalid/v1/jobs/123:restart", None, None),
            ("GET", "https://api.example.invalid/v1/projects/p1:setIamPolicy", None, None),
            ("GET", "https://api.example.invalid/v1/services/s1/redeploy", None, None),
            ("GET", "https://api.example.invalid/v1/jobs/123?action=delete", None, None),
        ]
        for method, url, headers, body in blocked_calls:
            with self.subTest(method=method, url=url, headers=headers):
                with self.assertRaises(ReadOnlyViolationError):
                    self.ro.validate_http_request(method, url, headers=headers, body=body)

        self.assertEqual(self.ro.blocked_write_attempts, len(blocked_calls))

    # ------------------------------------------------------------------
    # SQL read-only allowlist vs multi-statement / comment-obfuscated writes
    # ------------------------------------------------------------------

    def test_sql_readonly_queries_allowed_and_mutations_blocked(self) -> None:
        allowed_queries = [
            "SELECT col_a, col_b FROM schema_x.tbl_y WHERE status = 'delete'",
            "WITH recent AS (SELECT id FROM logs) SELECT COUNT(*) FROM recent;",
            "EXPLAIN SELECT * FROM metrics_view LIMIT 10",
            "SHOW TABLES",
            "DESCRIBE analytics_view",
        ]
        for sql in allowed_queries:
            with self.subTest(allowed_sql=sql):
                self.assertEqual(self.ro.validate_sql_query(sql), sql.strip())

        blocked_queries = [
            "SELECT 1; DROP TABLE metrics_view",
            "/* harmless select */ DELETE FROM metrics_view WHERE 1=1",
            "-- SELECT 1\nUPDATE configs SET enabled = false",
            "INSERT INTO audit_log VALUES (1)",
            "TRUNCATE TABLE staging_events",
            "ALTER TABLE staging_events ADD COLUMN x INT",
            "GRANT SELECT ON staging_events TO user_a",
            "SELECT * INTO backup_tbl FROM source_tbl",
            "SELECT * FROM source_tbl FOR UPDATE",
            "SELECT * FROM source_tbl INTO OUTFILE '/tmp/dump.csv'",
            "EXPLAIN ANALYZE DELETE FROM staging_events",
        ]
        for sql in blocked_queries:
            with self.subTest(blocked_sql=sql):
                with self.assertRaises(ReadOnlyViolationError):
                    self.ro.validate_sql_query(sql)

        self.assertEqual(self.ro.blocked_write_attempts, len(blocked_queries))

    # ------------------------------------------------------------------
    # CLI / Git / Shell chaining & tool-call budget enforcement
    # ------------------------------------------------------------------

    def test_cli_readonly_commands_allowed_and_writes_or_chaining_blocked(self) -> None:
        git_argv = self.ro.validate_command(["git", "log", "-n", "5"], cwd=self.root)
        self.assertIn("--no-optional-locks", git_argv)

        self.ro.validate_command(["git", "status"], cwd=self.root)
        self.ro.validate_command(["git", "branch", "--list"], cwd=self.root)
        self.ro.validate_command(["git", "tag", "--list"], cwd=self.root)
        self.ro.validate_command(["kubectl", "get", "pods"])

        blocked_cmds = [
            ["git", "commit", "-m", "should fail"],
            ["git", "push", "origin", "main"],
            ["git", "reset", "--hard", "HEAD~1"],
            ["git", "branch", "-D", "feature"],
            ["git", "tag", "v1.0.0"],
            ["git", "config", "user.name", "attacker"],
            ["kubectl", "apply", "-f", "deploy.yaml"],
            ["gcloud", "projects", "add-iam-policy-binding", "p1"],
            ["rm", "-rf", str(self.sample_file)],
            ["bash", "-c", "echo pwn > out.txt"],
            ["python", "-c", "open('x', 'w')"],
            ["sed", "-i", "s/a/b/", str(self.sample_file)],
            ["curl", "-X", "POST", "https://api.example.invalid/v1/restart"],
            ["curl", "-d", "x=1", "https://api.example.invalid/v1/jobs"],
            "ls && rm -rf /",
            "cat sample.txt | tee out.txt",
            "git status; git push",
            "cat sample.txt > escaped.txt",
            "echo $(whoami)",
        ]
        for cmd in blocked_cmds:
            with self.subTest(cmd=cmd):
                with self.assertRaises(ReadOnlyViolationError):
                    self.ro.validate_command(cmd)

        self.assertEqual(self.ro.blocked_write_attempts, len(blocked_cmds))

    def test_mutating_tool_names_kwargs_and_max_tool_calls_budget(self) -> None:
        @self.gw.wrap_tool
        def restart_service() -> str:
            return "never"

        with self.assertRaises(ReadOnlyViolationError):
            restart_service()

        @self.gw.wrap_tool
        def inspect_config(*, apply: bool = False) -> str:
            return f"ok:{apply}"

        with self.assertRaises(ReadOnlyViolationError):
            inspect_config(apply=True)

        # Budget is max_tool_calls=3: calls 1..3 succeed, call 4 raises ToolBudgetExceededError.
        self.assertEqual(inspect_config(apply=False), "ok:False")
        self.assertEqual(inspect_config(apply=False), "ok:False")
        self.assertEqual(inspect_config(apply=False), "ok:False")
        self.assertEqual(self.ro.tool_call_count, 3)

        with self.assertRaises(ToolBudgetExceededError):
            inspect_config(apply=False)


if __name__ == "__main__":
    unittest.main()
