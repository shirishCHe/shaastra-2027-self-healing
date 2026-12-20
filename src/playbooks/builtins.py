"""Built-in playbooks for the 9 benchmark failure classes plus generic_fallback.

Every playbook uses purely structural telemetry indicators, abstract domain
concepts, and read-only tool plans — never incident IDs, table names, or
memorized error strings.
"""

from __future__ import annotations

from src.playbooks.base import (
    HypothesisTemplate,
    InvestigationPlaybook,
    InvestigationStep,
)

# 1. Data pipeline failures
PLAYBOOK_DATA_PIPELINE_FAILURE = InvestigationPlaybook(
    playbook_id="pb_data_pipeline_failure",
    failure_class="data_pipeline_failure",
    failure_domain="orchestration_and_pipeline",
    title="Data Pipeline Failure Playbook",
    description=(
        "Investigates stalled, failed, retried, or SLA-breaching orchestration runs "
        "by tracing upstream execution history, resource/freshness metrics, and recent changes."
    ),
    relevant_signal_types=frozenset({"pipeline_failure", "sla_breach", "freshness_breach", "alert"}),
    relevant_change_types=frozenset({"deployment", "configuration", "commit"}),
    relevant_component_types=frozenset({"pipeline", "ingestion", "dataset", "dashboard"}),
    relevant_artifact_formats=frozenset({"python", "yaml", "yml", "dag", "json"}),
    relevant_facets=frozenset(
        {"has_failed_or_stalled_runs", "has_sla_breach", "has_upstream_fault_before_symptom"}
    ),
    domain_concepts=frozenset(
        {"pipeline", "dag", "airflow", "worker", "schedule", "freshness", "stale", "stalled", "backfill", "oom"}
    ),
    steps=(
        InvestigationStep(
            step_id="pipe_exec_history",
            tool_name="query_execution_history",
            purpose="Inspect pipeline and job run statuses, durations, and row counts along lineage.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="pipe_logs",
            tool_name="query_logs",
            purpose="Correlate high-severity logs across the earliest failing pipeline component.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="pipe_changes",
            tool_name="query_changes",
            purpose="Check recent DAG, schedule, or deployment changes preceding the first failed run.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="pipe_metrics",
            tool_name="query_metrics",
            purpose="Evaluate latency, throughput, memory, and freshness metrics against baseline.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="pipe_code_config",
            tool_name="query_code_and_config",
            purpose="Inspect orchestration definitions and retry/timeout configuration.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="pipe_past_incidents",
            tool_name="query_past_incidents",
            purpose="Compare failure topology with historical pipeline incidents.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_pipeline_run_fault",
            statement_template=(
                "An execution failure or stall in upstream component '{focus_component}' disrupted "
                "downstream processing and surfaced as a symptom on '{symptom_component}'."
            ),
            candidate_failure_class="data_pipeline_failure",
            supporting_source_types=("execution_run", "log", "metric"),
            supporting_facets=("has_failed_or_stalled_runs",),
            refuting_facets=("all_runs_succeeded",),
        ),
        HypothesisTemplate(
            template_id="hyp_pipeline_change_regression",
            statement_template=(
                "A recent {change_type} change impacting '{focus_component}' caused orchestration "
                "runs to fail or breach freshness SLAs."
            ),
            candidate_failure_class="data_pipeline_failure",
            supporting_source_types=("change_record", "execution_run", "log"),
            supporting_facets=("has_failed_or_stalled_runs", "has_recent_changes"),
            refuting_facets=("no_recent_changes",),
        ),
    ),
)

# 2. Schema or data-contract changes
PLAYBOOK_SCHEMA_CONTRACT_CHANGE = InvestigationPlaybook(
    playbook_id="pb_schema_or_data_contract_change",
    failure_class="schema_or_data_contract_change",
    failure_domain="data_contract_and_schema",
    title="Schema or Data-Contract Change Playbook",
    description=(
        "Investigates breaking upstream schema evolution, missing/renamed columns, "
        "type mismatches, and violated data contracts across producers and consumers."
    ),
    relevant_signal_types=frozenset({"data_quality_check", "pipeline_failure", "alert"}),
    relevant_change_types=frozenset({"schema", "commit"}),
    relevant_component_types=frozenset({"source", "ingestion", "dataset", "transformation"}),
    relevant_artifact_formats=frozenset({"sql", "json", "avro", "proto", "protobuf", "yaml", "yml"}),
    relevant_facets=frozenset(
        {"has_contract_violations", "has_schema_change", "has_failed_or_stalled_runs"}
    ),
    domain_concepts=frozenset(
        {"schema", "column", "contract", "datatype", "dtype", "cast", "avro", "parquet", "protobuf", "rename", "mismatch"}
    ),
    steps=(
        InvestigationStep(
            step_id="schema_profiles",
            tool_name="query_data_profiles",
            purpose="Inspect dataset schema snapshots and contract violation records.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="schema_changes",
            tool_name="query_changes",
            purpose="Inspect recent schema migrations, producer commits, or contract edits.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="schema_logs",
            tool_name="query_logs",
            purpose="Inspect loader/consumer logs for schema validation or deserialization failures.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="schema_code_config",
            tool_name="query_code_and_config",
            purpose="Read schema definitions, contract files, and downstream consumer queries.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="schema_tickets_prs",
            tool_name="query_tickets_and_prs",
            purpose="Check tickets or PRs mentioning upstream producer contract changes.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_schema_breaking_change",
            statement_template=(
                "An uncoordinated schema or data-contract change on '{focus_component}' broke "
                "downstream ingestion/consumption at '{symptom_component}'."
            ),
            candidate_failure_class="schema_or_data_contract_change",
            supporting_source_types=("data_profile", "change_record", "log"),
            supporting_facets=("has_contract_violations", "has_schema_change"),
            refuting_facets=("no_schema_or_contract_signal",),
        ),
    ),
)

# 3. SQL or transformation errors
PLAYBOOK_SQL_TRANSFORMATION_ERROR = InvestigationPlaybook(
    playbook_id="pb_sql_or_transformation_error",
    failure_class="sql_or_transformation_error",
    failure_domain="transformation_and_warehouse",
    title="SQL or Transformation Error Playbook",
    description=(
        "Investigates failing SQL models, joins, aggregations, type casts, or warehouse "
        "query defects across transformation repositories and execution logs."
    ),
    relevant_signal_types=frozenset({"pipeline_failure", "data_quality_check", "alert"}),
    relevant_change_types=frozenset({"commit", "deployment", "schema"}),
    relevant_component_types=frozenset({"transformation", "dataset", "dashboard"}),
    relevant_artifact_formats=frozenset({"sql", "dbt", "jinja", "plsql"}),
    relevant_facets=frozenset(
        {"has_sql_artifacts", "has_failed_or_stalled_runs", "has_recent_changes"}
    ),
    domain_concepts=frozenset(
        {"sql", "query", "dbt", "join", "syntax", "aggregate", "division", "warehouse", "bigquery", "transform", "cte"}
    ),
    steps=(
        InvestigationStep(
            step_id="sql_logs",
            tool_name="query_logs",
            purpose="Inspect warehouse query engine and transformation runner error logs.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="sql_code",
            tool_name="query_code_and_config",
            purpose="Read SQL/transformation model definitions in read-only mode.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="sql_changes",
            tool_name="query_changes",
            purpose="Correlate recent transformation commits or deployments against failure onset.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="sql_profiles",
            tool_name="query_data_profiles",
            purpose="Verify upstream dataset types and edge-case values feeding the transformation.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="sql_exec_history",
            tool_name="query_execution_history",
            purpose="Compare last successful run revision against failing run revision.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_sql_logic_or_syntax_defect",
            statement_template=(
                "A SQL or transformation defect in '{focus_component}' (introduced by recent "
                "{change_type} changes or unhandled input edge cases) caused failures impacting '{symptom_component}'."
            ),
            candidate_failure_class="sql_or_transformation_error",
            supporting_source_types=("code_or_config", "log", "change_record"),
            supporting_facets=("has_sql_artifacts", "has_error_logs"),
            refuting_facets=("no_sql_or_transform_evidence",),
        ),
    ),
)

# 4. GCP / cloud service degradation or misconfiguration
PLAYBOOK_CLOUD_SERVICE_DEGRADATION = InvestigationPlaybook(
    playbook_id="pb_cloud_service_degradation_or_misconfiguration",
    failure_class="cloud_service_degradation_or_misconfiguration",
    failure_domain="cloud_platform_service",
    title="Cloud / GCP Service Degradation or Misconfiguration Playbook",
    description=(
        "Investigates managed cloud service outages, quota/slot exhaustion, regional "
        "degradation, or misconfigured cloud service parameters."
    ),
    relevant_signal_types=frozenset({"metric_anomaly", "alert", "sla_breach", "log_pattern"}),
    relevant_change_types=frozenset({"infrastructure", "configuration"}),
    relevant_component_types=frozenset({"infrastructure", "service", "ingestion", "pipeline"}),
    relevant_artifact_formats=frozenset({"yaml", "yml", "json", "hcl", "tf", "terraform"}),
    relevant_facets=frozenset(
        {"has_metric_deviation", "has_error_logs", "has_infra_or_config_change"}
    ),
    domain_concepts=frozenset(
        {"gcp", "cloud", "bigquery", "dataflow", "pubsub", "gcs", "composer", "quota", "slot", "region", "service", "degradation"}
    ),
    steps=(
        InvestigationStep(
            step_id="cloud_metrics",
            tool_name="query_metrics",
            purpose="Inspect managed cloud service latency, error rate, slot/quota utilization vs baseline.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="cloud_logs",
            tool_name="query_logs",
            purpose="Inspect platform/cloud service error logs across affected components.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="cloud_changes",
            tool_name="query_changes",
            purpose="Check recent cloud resource, quota, or service configuration changes.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="cloud_config",
            tool_name="query_code_and_config",
            purpose="Inspect cloud service manifests, resource quotas, and regional bindings.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="cloud_past_incidents",
            tool_name="query_past_incidents",
            purpose="Check historical managed-service degradation or quota incidents.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_cloud_service_fault",
            statement_template=(
                "Managed cloud service degradation, quota exhaustion, or misconfiguration at "
                "'{focus_component}' disrupted downstream consumers including '{symptom_component}'."
            ),
            candidate_failure_class="cloud_service_degradation_or_misconfiguration",
            supporting_source_types=("metric", "log", "change_record", "code_or_config"),
            supporting_facets=("has_metric_deviation", "has_error_logs"),
            refuting_facets=("metrics_within_baseline",),
        ),
    ),
)

# 5. Authentication, permissions, connectivity
PLAYBOOK_AUTH_PERMISSIONS_CONNECTIVITY = InvestigationPlaybook(
    playbook_id="pb_authentication_permissions_connectivity",
    failure_class="authentication_permissions_connectivity",
    failure_domain="security_iam_and_network",
    title="Authentication, Permissions & Connectivity Playbook",
    description=(
        "Investigates expired credentials, IAM/RBAC permission revocations, TLS/DNS "
        "issues, firewall/VPC blocks, and network reachability failures."
    ),
    relevant_signal_types=frozenset({"alert", "log_pattern", "pipeline_failure"}),
    relevant_change_types=frozenset({"permission", "infrastructure", "configuration"}),
    relevant_component_types=frozenset({"service", "api", "ingestion", "infrastructure", "pipeline"}),
    relevant_artifact_formats=frozenset({"yaml", "yml", "json", "hcl", "tf", "env", "ini", "toml"}),
    relevant_facets=frozenset(
        {"has_permission_change", "has_error_logs", "has_failed_or_stalled_runs"}
    ),
    domain_concepts=frozenset(
        {"auth", "authentication", "permission", "iam", "rbac", "forbidden", "unauthorized", "credential", "token", "tls", "dns", "firewall", "vpc", "connectivity"}
    ),
    steps=(
        InvestigationStep(
            step_id="auth_logs",
            tool_name="query_logs",
            purpose="Inspect authentication, authorization, and network handshake failure logs.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="auth_changes",
            tool_name="query_changes",
            purpose="Inspect recent IAM policy, service-account, secret-rotation, or firewall changes.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="auth_config",
            tool_name="query_code_and_config",
            purpose="Inspect redacted service configs, role bindings, and endpoint definitions.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="auth_exec_history",
            tool_name="query_execution_history",
            purpose="Determine exact transition time from authenticated success to failure.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="auth_tickets",
            tool_name="query_tickets_and_prs",
            purpose="Check tickets or PRs referencing credential rotation or access reviews.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_auth_iam_connectivity",
            statement_template=(
                "An authentication, IAM/permission, or network connectivity fault affecting "
                "'{focus_component}' blocked execution and propagated to '{symptom_component}'."
            ),
            candidate_failure_class="authentication_permissions_connectivity",
            supporting_source_types=("change_record", "log", "code_or_config"),
            supporting_facets=("has_permission_change", "has_error_logs"),
            refuting_facets=("no_error_logs",),
        ),
    ),
)

# 6. Infrastructure or configuration changes
PLAYBOOK_INFRA_CONFIG_CHANGE = InvestigationPlaybook(
    playbook_id="pb_infrastructure_or_configuration_change",
    failure_class="infrastructure_or_configuration_change",
    failure_domain="infrastructure_and_configuration",
    title="Infrastructure or Configuration Change Playbook",
    description=(
        "Investigates regressions triggered by Terraform/IaC updates, container sizing, "
        "environment variables, feature flags, or cluster configuration drift."
    ),
    relevant_signal_types=frozenset({"alert", "metric_anomaly", "pipeline_failure", "sla_breach"}),
    relevant_change_types=frozenset({"infrastructure", "configuration", "feature_flag", "deployment"}),
    relevant_component_types=frozenset({"infrastructure", "service", "pipeline", "ingestion"}),
    relevant_artifact_formats=frozenset({"yaml", "yml", "hcl", "tf", "terraform", "toml", "ini", "json", "dockerfile"}),
    relevant_facets=frozenset(
        {"has_infra_or_config_change", "has_recent_changes", "has_metric_deviation"}
    ),
    domain_concepts=frozenset(
        {"config", "configuration", "terraform", "kubernetes", "k8s", "helm", "memory", "cpu", "timeout", "env", "flag", "cluster", "scaling"}
    ),
    steps=(
        InvestigationStep(
            step_id="infra_changes",
            tool_name="query_changes",
            purpose="Inspect recent infrastructure, configuration, and feature-flag changes.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="infra_config",
            tool_name="query_code_and_config",
            purpose="Read current infrastructure and runtime configuration manifests.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="infra_metrics",
            tool_name="query_metrics",
            purpose="Correlate resource utilization, error rates, and latency shifts after the change.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="infra_logs",
            tool_name="query_logs",
            purpose="Inspect runtime startup, resource-limit, or misconfiguration error logs.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="infra_tickets_prs",
            tool_name="query_tickets_and_prs",
            purpose="Review PRs and operator tickets documenting recent infra/config rollouts.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_infra_config_regression",
            statement_template=(
                "A recent {change_type} change on '{focus_component}' introduced an infrastructure "
                "or runtime misconfiguration that degraded '{symptom_component}'."
            ),
            candidate_failure_class="infrastructure_or_configuration_change",
            supporting_source_types=("change_record", "code_or_config", "metric", "log"),
            supporting_facets=("has_infra_or_config_change", "has_recent_changes"),
            refuting_facets=("no_recent_changes",),
        ),
    ),
)

# 7. API failures, rate limits, dependency issues
PLAYBOOK_API_RATE_LIMIT_DEPENDENCY = InvestigationPlaybook(
    playbook_id="pb_api_failure_rate_limit_dependency",
    failure_class="api_failure_rate_limit_dependency",
    failure_domain="external_api_and_dependencies",
    title="API Failure, Rate Limit & Dependency Issue Playbook",
    description=(
        "Investigates upstream/external API 4xx/5xx spikes, throttling/rate limits, "
        "timeouts, SDK/package dependency upgrades, and circuit-breaker trips."
    ),
    relevant_signal_types=frozenset({"alert", "metric_anomaly", "log_pattern", "pipeline_failure"}),
    relevant_change_types=frozenset({"dependency_upgrade", "configuration", "deployment"}),
    relevant_component_types=frozenset({"api", "source", "ingestion", "service"}),
    relevant_artifact_formats=frozenset({"python", "json", "toml", "txt", "yaml", "yml"}),
    relevant_facets=frozenset(
        {"has_api_or_dependency_component", "has_error_logs", "has_metric_deviation"}
    ),
    domain_concepts=frozenset(
        {"api", "http", "rate", "throttle", "ratelimit", "429", "502", "503", "504", "timeout", "retry", "dependency", "webhook", "endpoint"}
    ),
    steps=(
        InvestigationStep(
            step_id="api_logs",
            tool_name="query_logs",
            purpose="Inspect HTTP client/connector logs for status spikes, throttling, or timeouts.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="api_metrics",
            tool_name="query_metrics",
            purpose="Analyze upstream API latency, request rate, and error-rate metrics vs baseline.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="api_changes",
            tool_name="query_changes",
            purpose="Check recent dependency upgrades, client concurrency changes, or endpoint edits.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="api_config",
            tool_name="query_code_and_config",
            purpose="Inspect retry/backoff, pagination, rate-limit, and dependency lock files.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="api_past_incidents",
            tool_name="query_past_incidents",
            purpose="Compare against prior vendor throttling or dependency incidents.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_api_dependency_failure",
            statement_template=(
                "An external/upstream API failure, rate-limit throttling, or dependency regression "
                "at '{focus_component}' cascaded into '{symptom_component}'."
            ),
            candidate_failure_class="api_failure_rate_limit_dependency",
            supporting_source_types=("log", "metric", "change_record"),
            supporting_facets=("has_error_logs", "has_metric_deviation"),
            refuting_facets=("no_error_logs",),
        ),
    ),
)

# 8. Data-quality or unexpected source-data conditions
PLAYBOOK_DATA_QUALITY_SOURCE = InvestigationPlaybook(
    playbook_id="pb_data_quality_or_source_data_condition",
    failure_class="data_quality_or_source_data_condition",
    failure_domain="data_quality_and_source",
    title="Data-Quality or Unexpected Source-Data Condition Playbook",
    description=(
        "Investigates null spikes, duplicate keys, empty/zero-row feeds, encoding/format "
        "corruption, late-arriving partitions, and unexpected source-data distributions."
    ),
    relevant_signal_types=frozenset({"data_quality_check", "freshness_breach", "metric_anomaly", "alert"}),
    relevant_change_types=frozenset({"schema", "other"}),
    relevant_component_types=frozenset({"source", "dataset", "dashboard", "transformation"}),
    relevant_artifact_formats=frozenset({"sql", "yaml", "yml", "json", "csv"}),
    relevant_facets=frozenset(
        {"has_null_spike", "has_row_count_anomaly", "has_contract_violations"}
    ),
    domain_concepts=frozenset(
        {"null", "duplicate", "quality", "anomaly", "empty", "corrupt", "encoding", "outlier", "skew", "freshness", "row", "completeness"}
    ),
    steps=(
        InvestigationStep(
            step_id="dq_profiles",
            tool_name="query_data_profiles",
            purpose="Inspect dataset row counts, null fractions, contract violations, and sample records.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="dq_exec_history",
            tool_name="query_execution_history",
            purpose="Compare rows_processed across recent upstream and downstream runs.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="dq_metrics",
            tool_name="query_metrics",
            purpose="Check volume, completeness, and freshness metrics against baseline.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="dq_logs",
            tool_name="query_logs",
            purpose="Correlate data-quality check warnings or parser rejection logs.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="dq_changes",
            tool_name="query_changes",
            purpose="Rule out internal code/config regressions vs external source-data anomalies.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_source_data_quality_anomaly",
            statement_template=(
                "Unexpected source-data conditions (such as null spikes, missing volume, or malformed "
                "records) originating at '{focus_component}' degraded data quality at '{symptom_component}'."
            ),
            candidate_failure_class="data_quality_or_source_data_condition",
            supporting_source_types=("data_profile", "execution_run", "metric"),
            supporting_facets=("has_null_spike", "has_row_count_anomaly", "has_contract_violations"),
            refuting_facets=("no_data_profile_anomaly",),
        ),
    ),
)

# 9. Framework or application-code defects
PLAYBOOK_APP_CODE_DEFECT = InvestigationPlaybook(
    playbook_id="pb_framework_or_application_code_defect",
    failure_class="framework_or_application_code_defect",
    failure_domain="application_and_framework_code",
    title="Framework or Application-Code Defect Playbook",
    description=(
        "Investigates unhandled exceptions, logic regressions, serialization bugs, "
        "memory leaks, and framework incompatibilities in application or worker code."
    ),
    relevant_signal_types=frozenset({"log_pattern", "alert", "pipeline_failure", "ticket"}),
    relevant_change_types=frozenset({"commit", "deployment", "dependency_upgrade"}),
    relevant_component_types=frozenset({"application", "service", "ingestion", "pipeline"}),
    relevant_artifact_formats=frozenset({"python", "py", "java", "scala", "go", "ts", "typescript", "js", "javascript"}),
    relevant_facets=frozenset(
        {"has_app_code_artifacts", "has_recent_code_commit", "has_error_logs"}
    ),
    domain_concepts=frozenset(
        {"exception", "traceback", "nullpointer", "typeerror", "keyerror", "attributeerror", "bug", "regression", "crash", "framework", "spark", "beam"}
    ),
    steps=(
        InvestigationStep(
            step_id="code_logs",
            tool_name="query_logs",
            purpose="Inspect runtime stack traces and application exception logs.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="code_changes",
            tool_name="query_changes",
            purpose="Correlate recent code commits, deployments, or library upgrades.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="code_artifacts",
            tool_name="query_code_and_config",
            purpose="Read relevant application or framework source files in read-only mode.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="code_tickets_prs",
            tool_name="query_tickets_and_prs",
            purpose="Review recent PR diffs and bug tickets referencing the changed module.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="code_exec_history",
            tool_name="query_execution_history",
            purpose="Correlate deployment revision versions against failing vs passing runs.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_app_code_regression",
            statement_template=(
                "A framework or application-code defect in '{focus_component}' (correlated with "
                "recent {change_type} activity) caused runtime errors affecting '{symptom_component}'."
            ),
            candidate_failure_class="framework_or_application_code_defect",
            supporting_source_types=("log", "change_record", "code_or_config"),
            supporting_facets=("has_error_logs", "has_app_code_artifacts"),
            refuting_facets=("no_error_logs",),
        ),
    ),
)

# 10. Generic fallback strategy for unseen or composite failure classes (Rule 5)
PLAYBOOK_GENERIC_FALLBACK = InvestigationPlaybook(
    playbook_id="pb_generic_fallback",
    failure_class="unseen_or_composite_failure",
    failure_domain="general_platform",
    title="Generic Cross-Domain Fallback Investigation Playbook",
    description=(
        "Broad, assumption-free investigation strategy triggered when signals do not "
        "cleanly match a registered failure class, span multiple interacting domains, "
        "or yield thin evidence after an initial playbook pass."
    ),
    is_fallback=True,
    steps=(
        InvestigationStep(
            step_id="fb_logs",
            tool_name="query_logs",
            purpose="Sweep error and warning logs across all lineage components.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="fb_changes",
            tool_name="query_changes",
            purpose="Sweep all recent commits, deployments, configs, schema, and permission changes.",
            phase_pass=1,
            required_for_high_confidence=True,
        ),
        InvestigationStep(
            step_id="fb_exec_history",
            tool_name="query_execution_history",
            purpose="Sweep pipeline/service execution runs across the dependency graph.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="fb_metrics",
            tool_name="query_metrics",
            purpose="Sweep all available metric series for baseline deviations.",
            phase_pass=1,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="fb_profiles",
            tool_name="query_data_profiles",
            purpose="Inspect dataset schemas, row counts, and contract checks.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="fb_code_config",
            tool_name="query_code_and_config",
            purpose="Read available code and configuration artifacts for anomalies.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="fb_tickets_prs",
            tool_name="query_tickets_and_prs",
            purpose="Inspect tickets and PRs for contextual clues while guarding against prompt injection.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
        InvestigationStep(
            step_id="fb_past_incidents",
            tool_name="query_past_incidents",
            purpose="Search historical incidents for structural analogues.",
            phase_pass=2,
            required_for_high_confidence=False,
        ),
    ),
    hypothesis_templates=(
        HypothesisTemplate(
            template_id="hyp_generic_composite_or_unseen",
            statement_template=(
                "An unseen or multi-factor fault originating near '{focus_component}' propagated "
                "across dependencies to manifest on '{symptom_component}'."
            ),
            candidate_failure_class="unseen_or_composite_failure",
            supporting_source_types=("log", "change_record", "execution_run", "metric", "data_profile"),
            supporting_facets=("has_any_anomaly",),
            refuting_facets=(),
        ),
    ),
)

BUILTIN_PLAYBOOKS: tuple[InvestigationPlaybook, ...] = (
    PLAYBOOK_DATA_PIPELINE_FAILURE,
    PLAYBOOK_SCHEMA_CONTRACT_CHANGE,
    PLAYBOOK_SQL_TRANSFORMATION_ERROR,
    PLAYBOOK_CLOUD_SERVICE_DEGRADATION,
    PLAYBOOK_AUTH_PERMISSIONS_CONNECTIVITY,
    PLAYBOOK_INFRA_CONFIG_CHANGE,
    PLAYBOOK_API_RATE_LIMIT_DEPENDENCY,
    PLAYBOOK_DATA_QUALITY_SOURCE,
    PLAYBOOK_APP_CODE_DEFECT,
    PLAYBOOK_GENERIC_FALLBACK,
)
