"""
Adaptive Asset Behaviour Intelligence Engine.

Provides passive asset discovery & identity confidence tracking, robust per-asset
multi-window behavioural baselines with anti-poisoning quarantine & versioning,
and evidence-based deviation analysis.
"""

from backend.services.behaviour.asset_discovery import observe_asset_from_flow
from backend.services.behaviour.baseline_engine import (
    baseline_engine,
    check_baseline_admission,
    robust_stats,
)
from backend.services.behaviour.deviation_analyzer import (
    analyze_behaviour_deviations,
    persist_deviations,
)

__all__ = [
    "observe_asset_from_flow",
    "baseline_engine",
    "check_baseline_admission",
    "robust_stats",
    "analyze_behaviour_deviations",
    "persist_deviations",
]
