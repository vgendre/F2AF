"""F2AF-Bench scenario catalog and scoring helpers."""

from .scenarios import (
    BENCHMARK_SCHEMA_VERSION,
    REGIONS,
    SCENARIOS,
    TECHNIQUE_TO_REGION,
    build_benchmark_record,
    dataset_card,
    expected_detector_scope,
    label_regions_for,
    scenario_design_summary,
)
from .scoring import score_predictions

__all__ = [
    "BENCHMARK_SCHEMA_VERSION",
    "REGIONS",
    "SCENARIOS",
    "TECHNIQUE_TO_REGION",
    "build_benchmark_record",
    "dataset_card",
    "expected_detector_scope",
    "label_regions_for",
    "scenario_design_summary",
    "score_predictions",
]
