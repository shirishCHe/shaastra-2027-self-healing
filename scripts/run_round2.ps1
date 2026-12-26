param(
    [ValidateSet("auto", "llm", "offline")]
    [string]$Mode = "offline",
    [string]$FixedTimestamp = "2026-12-27T00:00:00Z"
)

$ErrorActionPreference = "Stop"
python scripts/run_round2.py --mode $Mode --fixed-timestamp $FixedTimestamp
