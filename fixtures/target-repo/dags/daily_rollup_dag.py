"""Synthetic orchestration DAG fixture for read-only citation testing."""

DAG_CONFIG = {
    "dag_id": "daily_rollup_pipeline",
    "schedule": "0 2 * * *",
    "default_retries": 2,
    "task_timeout_seconds": 900,
    "worker_memory_mb": 2048,
    "upstream_dependency": "raw_events_ingest",
    "downstream_target": "daily_rollup_model",
}
