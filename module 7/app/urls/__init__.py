"""PhishTriage Module 06 — URL Extraction, Defanging, Unwrapping, and Deception Analysis."""

from app.urls.analyzer import UrlAnalyzer, analyze_email_urls
from app.urls.defanger import defang_host, defang_text, defang_url, refang_scheme
from app.urls.extractor import (
    extract_urls_from_html,
    extract_urls_from_parts,
    extract_urls_from_text,
)
from app.urls.models import (
    KNOWN_SHORTENER_DOMAINS,
    LURE_KEYWORDS,
    SUSPICIOUS_SCHEMES,
    AnalyzedUrl,
    ExtractedUrlCandidate,
    UrlAnalysisResult,
    UrlFindingSignal,
)
from app.urls.unwrapper import unwrap_url_chain

__all__ = [
    "AnalyzedUrl",
    "ExtractedUrlCandidate",
    "KNOWN_SHORTENER_DOMAINS",
    "LURE_KEYWORDS",
    "SUSPICIOUS_SCHEMES",
    "UrlAnalysisResult",
    "UrlAnalyzer",
    "UrlFindingSignal",
    "analyze_email_urls",
    "defang_host",
    "defang_text",
    "defang_url",
    "extract_urls_from_html",
    "extract_urls_from_parts",
    "extract_urls_from_text",
    "refang_scheme",
    "unwrap_url_chain",
]
