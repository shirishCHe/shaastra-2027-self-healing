"""Evaluation harness for SHAASTRA 2027 Self-Healing Platform (Phase 2).

Provides isolated ground-truth scoring, deterministic bundle mutation, and
multi-split benchmarking (dev, mutated_dev, held_out) with 5-run consistency.
"""

from eval.metrics import CaseEvaluation, aggregate_split_metrics, evaluate_single_run
from eval.mutator import mutate_bundle_and_ground_truth

__all__ = [
    "CaseEvaluation",
    "aggregate_split_metrics",
    "evaluate_single_run",
    "mutate_bundle_and_ground_truth",
]
