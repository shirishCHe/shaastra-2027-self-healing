-- Synthetic SQL transformation model fixture for read-only inspection
WITH base_records AS (
    SELECT
        event_date,
        region_code,
        metric_numerator,
        metric_denominator
    FROM analytics_stage.normalized_events
    WHERE event_date >= CURRENT_DATE - INTERVAL '7 days'
)
SELECT
    event_date,
    region_code,
    SUM(metric_numerator) / SUM(metric_denominator) AS conversion_ratio,
    COUNT(*) AS record_count
FROM base_records
GROUP BY 1, 2;
