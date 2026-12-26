"""PhishTriage Module 11 — Deterministic, Explainable Risk Scoring Package."""

from app.scoring.engine import RiskScoringEngine, score_email
from app.scoring.exceptions import (
    CaseAssessmentNotFoundError,
    ScoringError,
    ScoringValidationError,
)
from app.scoring.models import (
    BAND_THRESHOLDS,
    CONFIDENCE_LEVELS,
    DEFAULT_CATEGORY_CAPS,
    ENGINE_VERSION,
    RISK_BANDS,
    SCORE_CATEGORIES,
    THREAT_CLASS_LABELS,
    THREAT_CLASSES,
    CategoryScore,
    RiskAssessment,
    ScoringConfig,
    ScoringContribution,
    classify_risk_band,
)
from app.scoring.schema import LATEST_SCORING_SCHEMA_VERSION, apply_scoring_migrations
from app.scoring.service import ScoringService

__all__ = [
    "BAND_THRESHOLDS",
    "CONFIDENCE_LEVELS",
    "CaseAssessmentNotFoundError",
    "CategoryScore",
    "DEFAULT_CATEGORY_CAPS",
    "ENGINE_VERSION",
    "LATEST_SCORING_SCHEMA_VERSION",
    "RISK_BANDS",
    "RiskAssessment",
    "RiskScoringEngine",
    "SCORE_CATEGORIES",
    "ScoringConfig",
    "ScoringContribution",
    "ScoringError",
    "ScoringService",
    "ScoringValidationError",
    "THREAT_CLASSES",
    "THREAT_CLASS_LABELS",
    "apply_scoring_migrations",
    "classify_risk_band",
    "score_email",
]
