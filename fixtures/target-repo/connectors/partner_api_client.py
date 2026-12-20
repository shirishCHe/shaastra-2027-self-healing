"""Synthetic API connector client fixture for read-only inspection."""

CLIENT_SETTINGS = {
    "base_url": "https://partner-api.example.invalid/v2",
    "max_concurrency": 64,
    "retry_attempts": 1,
    "backoff_seconds": 0.0,
    "page_size": 500,
}


def normalize_record(payload: dict) -> dict:
    """Parse nested partner payload without guarding optional keys."""
    return {
        "record_id": payload["id"],
        "nested_code": payload["meta"]["category_code"].upper(),
    }
