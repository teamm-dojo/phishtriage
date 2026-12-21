"""PhishTriage Module 05 — Email Authentication (SPF, DKIM, DMARC)."""

from app.auth.analyzer import (
    EmailAuthAnalyzer,
    analyze_email_auth,
    domains_align,
    organizational_domain,
)
from app.auth.dns_resolver import DnsTxtResolver, NullDnsResolver, UdpDnsTxtResolver
from app.auth.header_parser import (
    extract_domain,
    normalize_auth_result,
    parse_all_authentication_results,
    parse_authentication_results_header,
    parse_dkim_signature_header,
    parse_received_spf_header,
)
from app.auth.models import (
    ALIGNMENT_STATUSES,
    ANALYSIS_MODES,
    AUTH_RESULT_VALUES,
    VERIFICATION_STATUSES,
    AuthAnalysisResult,
    AuthFindingSignal,
    AuthMethodEntry,
    DkimEvidence,
    DkimSignatureInfo,
    DmarcEvidence,
    ReceivedSpfEntry,
    SpfEvidence,
)

__all__ = [
    "ALIGNMENT_STATUSES",
    "ANALYSIS_MODES",
    "AUTH_RESULT_VALUES",
    "AuthAnalysisResult",
    "AuthFindingSignal",
    "AuthMethodEntry",
    "DkimEvidence",
    "DkimSignatureInfo",
    "DmarcEvidence",
    "DnsTxtResolver",
    "EmailAuthAnalyzer",
    "NullDnsResolver",
    "ReceivedSpfEntry",
    "SpfEvidence",
    "UdpDnsTxtResolver",
    "VERIFICATION_STATUSES",
    "analyze_email_auth",
    "domains_align",
    "extract_domain",
    "normalize_auth_result",
    "organizational_domain",
    "parse_all_authentication_results",
    "parse_authentication_results_header",
    "parse_dkim_signature_header",
    "parse_received_spf_header",
]
