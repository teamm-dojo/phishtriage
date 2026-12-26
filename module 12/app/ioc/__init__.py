"""PhishTriage Module 10 — IOC Extraction, Normalization, Feed Matching, and Correlation Engine."""

from app.ioc.correlator import IOCCorrelator
from app.ioc.exceptions import (
    FeedNotFoundError,
    FeedSecurityError,
    FeedValidationError,
    IOCError,
    IOCNotFoundError,
    IOCValidationError,
)
from app.ioc.extractor import IOCExtractor
from app.ioc.feed_loader import ThreatFeedLoader
from app.ioc.models import (
    CLASSIFICATIONS,
    COMMON_INFRASTRUCTURE_DOMAINS,
    DEFAULT_MAX_FEED_FILE_BYTES,
    DEFAULT_MAX_FEED_RECORDS,
    DEFAULT_MAX_JSON_DEPTH,
    DEFAULT_MAX_PAGE_SIZE,
    DEFAULT_PAGE_SIZE,
    FEED_MATCH_STATUSES,
    IOC_TYPES,
    SIGNIFICANCE_LEVELS,
    FeedImportSummary,
    FeedMatchEntry,
    FeedRecord,
    IOCExtractionReport,
    IOCObservation,
    IOCOccurrenceRecord,
    IOCRecord,
    NormalizedIndicator,
    PaginatedIOCs,
    default_feeds_dir,
    stable_ioc_id,
    stable_occurrence_id,
)
from app.ioc.normalizer import IOCNormalizer, defang_email, defang_indicator, detect_ip_type
from app.ioc.repository import IOCRepository, compute_indicator_significance
from app.ioc.schema import LATEST_IOC_SCHEMA_VERSION, apply_ioc_migrations, get_ioc_schema_version
from app.ioc.service import IOCService
from app.ioc.validator import sanitize_csv_cell

__all__ = [
    "CLASSIFICATIONS",
    "COMMON_INFRASTRUCTURE_DOMAINS",
    "DEFAULT_MAX_FEED_FILE_BYTES",
    "DEFAULT_MAX_FEED_RECORDS",
    "DEFAULT_MAX_JSON_DEPTH",
    "DEFAULT_MAX_PAGE_SIZE",
    "DEFAULT_PAGE_SIZE",
    "FEED_MATCH_STATUSES",
    "FeedImportSummary",
    "FeedMatchEntry",
    "FeedNotFoundError",
    "FeedRecord",
    "FeedSecurityError",
    "FeedValidationError",
    "IOCCorrelator",
    "IOCError",
    "IOCExtractionReport",
    "IOCExtractor",
    "IOCNormalizer",
    "IOCNotFoundError",
    "IOCObservation",
    "IOCOccurrenceRecord",
    "IOCRecord",
    "IOCRepository",
    "IOCService",
    "IOCValidationError",
    "IOC_TYPES",
    "LATEST_IOC_SCHEMA_VERSION",
    "NormalizedIndicator",
    "PaginatedIOCs",
    "SIGNIFICANCE_LEVELS",
    "ThreatFeedLoader",
    "apply_ioc_migrations",
    "compute_indicator_significance",
    "defang_email",
    "defang_indicator",
    "default_feeds_dir",
    "detect_ip_type",
    "get_ioc_schema_version",
    "sanitize_csv_cell",
    "stable_ioc_id",
    "stable_occurrence_id",
]
