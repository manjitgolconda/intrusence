"""
Intelligent Report Narrative, Security Assessment & Recommendation Engine.

Local, deterministic, evidence-based reporting package built on a single
consistent report snapshot with automated cross-section validation.
"""

from backend.services.reporting.report_evidence_builder import (
    PERIOD_DAYS,
    VALID_REPORT_STYLES,
    build_report_snapshot,
)
from backend.services.reporting.report_narrative_generator import build_intelligent_report
from backend.services.reporting.report_summary_engine import (
    build_executive_summary,
    validate_report_consistency,
)

__all__ = [
    "PERIOD_DAYS",
    "VALID_REPORT_STYLES",
    "build_report_snapshot",
    "build_executive_summary",
    "validate_report_consistency",
    "build_intelligent_report",
]
