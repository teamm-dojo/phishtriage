"""Module 05 Email Authentication Analyzer (SPF, DKIM, DMARC, Alignment & Findings)."""

from __future__ import annotations

from typing import Any

from app.auth.dns_resolver import DnsTxtResolver, NullDnsResolver, UdpDnsTxtResolver
from app.auth.header_parser import (
    extract_domain,
    normalize_auth_result,
    parse_all_authentication_results,
    parse_dkim_signature_header,
    parse_received_spf_header,
)
from app.auth.models import (
    AuthAnalysisResult,
    AuthFindingSignal,
    AuthMethodEntry,
    DkimEvidence,
    DkimSignatureInfo,
    DmarcEvidence,
    ReceivedSpfEntry,
    SpfEvidence,
)
from app.parser.models import ParsedEmail

# Common multi-part public suffixes for organizational-domain alignment checks
_MULTI_PART_TLDS: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "co.in",
        "org.in",
        "net.in",
        "com.br",
        "com.sg",
    }
)


def organizational_domain(domain: str | None) -> str | None:
    """Approximate the organizational domain for RFC 7489 relaxed DMARC alignment."""
    clean = extract_domain(domain)
    if not clean:
        return None
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return clean
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def domains_align(
    authenticated_domain: str | None,
    visible_from_domain: str | None,
    *,
    strict: bool = False,
) -> bool | None:
    """Check whether an authenticated domain aligns with the visible From domain."""
    auth_d = extract_domain(authenticated_domain)
    from_d = extract_domain(visible_from_domain)
    if not auth_d or not from_d:
        return None
    if auth_d == from_d:
        return True
    if strict:
        return False
    return organizational_domain(auth_d) == organizational_domain(from_d)


def _headers_dict_from_parsed(parsed_email: ParsedEmail | dict[str, Any]) -> dict[str, Any]:
    if isinstance(parsed_email, ParsedEmail):
        return parsed_email.headers.to_dict()
    if isinstance(parsed_email, dict):
        return parsed_email.get("headers") or {}
    raise TypeError("parsed_email must be a ParsedEmail or dict.")


def _get_unfolded_values(headers: dict[str, Any], header_name: str) -> list[str]:
    unfolded = headers.get("unfolded_headers") or {}
    target = header_name.lower()
    values: list[str] = []
    for name, vals in unfolded.items():
        if str(name).lower() == target and isinstance(vals, list):
            values.extend(str(v) for v in vals if v is not None)
    return values


def _first_addr_domain(addr_obj: Any) -> tuple[str | None, str | None]:
    if not isinstance(addr_obj, dict):
        return None, None
    address = addr_obj.get("address")
    domain = extract_domain(addr_obj.get("domain") or address)
    return (str(address) if address else None), domain


class EmailAuthAnalyzer:
    """Analyze SPF, DKIM, DMARC, and sender domain alignment from parsed email headers."""

    def __init__(
        self,
        *,
        enable_dns: bool = False,
        dns_resolver: DnsTxtResolver | None = None,
    ) -> None:
        self._enable_dns = enable_dns
        if dns_resolver is not None:
            self._dns_resolver: DnsTxtResolver = dns_resolver
        elif enable_dns:
            self._dns_resolver = UdpDnsTxtResolver()
        else:
            self._dns_resolver = NullDnsResolver()

    def analyze(self, parsed_email: ParsedEmail | dict[str, Any]) -> AuthAnalysisResult:
        """Evaluate SPF, DKIM, DMARC, alignment, and security findings."""
        headers = _headers_dict_from_parsed(parsed_email)

        from_address, visible_from_domain = _first_addr_domain(headers.get("sender"))
        return_path_address, return_path_domain = _first_addr_domain(
            headers.get("return_path")
        )
        env_sender_address, env_sender_domain = _first_addr_domain(
            headers.get("envelope_sender")
        )

        # Fallback to Authentication-Results stored on EmailHeaders if unfolded_headers omitted
        raw_auth_results = _get_unfolded_values(headers, "Authentication-Results")
        if not raw_auth_results:
            raw_auth_results = [
                str(v) for v in (headers.get("authentication_results") or []) if v
            ]
        raw_received_spf = _get_unfolded_values(headers, "Received-SPF")
        raw_dkim_sigs = _get_unfolded_values(headers, "DKIM-Signature")

        authserv_ids, auth_entries = parse_all_authentication_results(raw_auth_results)
        received_spf_entries: list[ReceivedSpfEntry] = [
            entry
            for raw in raw_received_spf
            if (entry := parse_received_spf_header(raw)) is not None
        ]
        dkim_signatures: list[DkimSignatureInfo] = [
            parse_dkim_signature_header(raw) for raw in raw_dkim_sigs
        ]

        header_trust_warnings = self._detect_header_trust_warnings(
            raw_auth_results=raw_auth_results,
            auth_entries=auth_entries,
        )

        spf_evidence = self._build_spf_evidence(
            auth_entries=auth_entries,
            received_spf_entries=received_spf_entries,
            return_path_address=return_path_address,
            return_path_domain=return_path_domain,
            env_sender_domain=env_sender_domain,
        )
        dkim_evidence = self._build_dkim_evidence(
            auth_entries=auth_entries,
            dkim_signatures=dkim_signatures,
        )
        dmarc_evidence = self._build_dmarc_evidence(
            auth_entries=auth_entries,
            visible_from_domain=visible_from_domain,
            spf_evidence=spf_evidence,
            dkim_evidence=dkim_evidence,
            return_path_domain=return_path_domain,
        )

        if self._enable_dns:
            self._enrich_with_dns(
                visible_from_domain=visible_from_domain,
                spf_evidence=spf_evidence,
                dkim_evidence=dkim_evidence,
                dmarc_evidence=dmarc_evidence,
            )

        analysis_mode = "dns_assisted" if self._enable_dns else "offline"
        verification_status = (
            "dns_policy_checked" if self._enable_dns else "not_verified"
        )
        independent_verification = False  # Neither offline nor DNS-record lookup cryptographically verifies headers

        findings = self._generate_findings(
            visible_from_domain=visible_from_domain,
            from_address=from_address,
            return_path_domain=return_path_domain,
            spf=spf_evidence,
            dkim=dkim_evidence,
            dmarc=dmarc_evidence,
            header_trust_warnings=header_trust_warnings,
            has_any_auth_headers=bool(
                raw_auth_results or raw_received_spf or raw_dkim_sigs
            ),
        )

        summary = self._build_summary(
            spf=spf_evidence,
            dkim=dkim_evidence,
            dmarc=dmarc_evidence,
            analysis_mode=analysis_mode,
        )

        return AuthAnalysisResult(
            analysis_mode=analysis_mode,
            independent_verification=independent_verification,
            verification_status=verification_status,
            visible_from_domain=visible_from_domain,
            envelope_from_domain=spf_evidence.authenticated_domain
            or return_path_domain
            or env_sender_domain,
            spf=spf_evidence,
            dkim=dkim_evidence,
            dmarc=dmarc_evidence,
            domain_alignment=dmarc_evidence.alignment_status,
            authentication_results_count=len(raw_auth_results),
            received_spf_count=len(received_spf_entries),
            auth_serv_ids=authserv_ids,
            header_trust_warnings=header_trust_warnings,
            findings=findings,
            summary=summary,
        )

    @staticmethod
    def _detect_header_trust_warnings(
        *,
        raw_auth_results: list[str],
        auth_entries: list[AuthMethodEntry],
    ) -> list[str]:
        warnings: list[str] = []
        if len(raw_auth_results) > 1:
            by_method: dict[str, set[str]] = {}
            for entry in auth_entries:
                by_method.setdefault(entry.method, set()).add(entry.result)
            for method, results in by_method.items():
                if len(results) > 1:
                    warnings.append(
                        f"conflicting_{method}_results_across_headers:"
                        + ",".join(sorted(results))
                    )
        return warnings

    @staticmethod
    def _build_spf_evidence(
        *,
        auth_entries: list[AuthMethodEntry],
        received_spf_entries: list[ReceivedSpfEntry],
        return_path_address: str | None,
        return_path_domain: str | None,
        env_sender_domain: str | None,
    ) -> SpfEvidence:
        spf_entries = [e for e in auth_entries if e.method == "spf"]
        if spf_entries:
            top = spf_entries[0]
            mailfrom = top.properties.get("smtp.mailfrom")
            helo = top.properties.get("smtp.helo")
            auth_domain = (
                extract_domain(mailfrom)
                or extract_domain(helo)
                or return_path_domain
                or env_sender_domain
            )
            rspf = received_spf_entries[0] if received_spf_entries else None
            return SpfEvidence(
                reported_result=top.result,
                raw_result=top.result,
                source_header="Authentication-Results",
                authenticated_domain=auth_domain,
                envelope_from=mailfrom or (rspf.envelope_from if rspf else return_path_address),
                client_ip=rspf.client_ip if rspf else None,
                helo_domain=extract_domain(helo) or (rspf.helo if rspf else None),
                mechanism=rspf.mechanism if rspf else None,
                reason=top.reason or (rspf.comment if rspf else None),
                independent_verification=False,
                verification_note=(
                    "SPF result reported in Authentication-Results header; not independently verified."
                ),
            )

        if received_spf_entries:
            top_rspf = received_spf_entries[0]
            auth_domain = (
                top_rspf.envelope_domain
                or extract_domain(top_rspf.helo)
                or return_path_domain
                or env_sender_domain
            )
            return SpfEvidence(
                reported_result=top_rspf.result,
                raw_result=top_rspf.result,
                source_header="Received-SPF",
                authenticated_domain=auth_domain,
                envelope_from=top_rspf.envelope_from or return_path_address,
                client_ip=top_rspf.client_ip,
                helo_domain=top_rspf.helo,
                mechanism=top_rspf.mechanism,
                reason=top_rspf.comment,
                independent_verification=False,
                verification_note=(
                    "SPF result reported in Received-SPF header; not independently verified."
                ),
            )

        return SpfEvidence(
            reported_result="missing",
            raw_result=None,
            source_header=None,
            authenticated_domain=return_path_domain or env_sender_domain,
            envelope_from=return_path_address,
            independent_verification=False,
            verification_note="No SPF header evidence present in email headers.",
        )

    @staticmethod
    def _build_dkim_evidence(
        *,
        auth_entries: list[AuthMethodEntry],
        dkim_signatures: list[DkimSignatureInfo],
    ) -> DkimEvidence:
        dkim_entries = [e for e in auth_entries if e.method == "dkim"]
        signing_domains: list[str] = []
        selectors: list[str] = []

        for sig in dkim_signatures:
            if sig.signing_domain and sig.signing_domain not in signing_domains:
                signing_domains.append(sig.signing_domain)
            if sig.selector and sig.selector not in selectors:
                selectors.append(sig.selector)

        for entry in dkim_entries:
            d_dom = extract_domain(
                entry.properties.get("header.d") or entry.properties.get("header.i")
            )
            if d_dom and d_dom not in signing_domains:
                signing_domains.append(d_dom)
            sel = entry.properties.get("header.s")
            if sel and sel not in selectors:
                selectors.append(sel)

        if dkim_entries:
            # Prefer a passing DKIM result if multiple signatures exist, otherwise topmost
            passing = [e for e in dkim_entries if e.result == "pass"]
            chosen = passing[0] if passing else dkim_entries[0]
            note = (
                "DKIM result reported in Authentication-Results header; "
                "structural DKIM-Signature checks are not cryptographic verification."
            )
            return DkimEvidence(
                reported_result=chosen.result,
                source_header="Authentication-Results",
                signing_domains=signing_domains,
                selectors=selectors,
                signature_count=len(dkim_signatures),
                signatures=dkim_signatures,
                independent_verification=False,
                verification_note=note,
            )

        if dkim_signatures:
            return DkimEvidence(
                reported_result="unverified" if any(s.structural_valid for s in dkim_signatures) else "fail",
                source_header="DKIM-Signature",
                signing_domains=signing_domains,
                selectors=selectors,
                signature_count=len(dkim_signatures),
                signatures=dkim_signatures,
                independent_verification=False,
                verification_note=(
                    "DKIM-Signature header present and structurally inspected; "
                    "not cryptographically verified (no Authentication-Results header)."
                ),
            )

        return DkimEvidence(
            reported_result="missing",
            source_header=None,
            signing_domains=[],
            selectors=[],
            signature_count=0,
            signatures=[],
            independent_verification=False,
            verification_note="No DKIM signature or DKIM Authentication-Results header present.",
        )

    @staticmethod
    def _build_dmarc_evidence(
        *,
        auth_entries: list[AuthMethodEntry],
        visible_from_domain: str | None,
        spf_evidence: SpfEvidence,
        dkim_evidence: DkimEvidence,
        return_path_domain: str | None,
    ) -> DmarcEvidence:
        dmarc_entries = [e for e in auth_entries if e.method == "dmarc"]
        top = dmarc_entries[0] if dmarc_entries else None

        spf_domain = spf_evidence.authenticated_domain or return_path_domain
        spf_domain_matches = domains_align(spf_domain, visible_from_domain)
        spf_aligned: bool | None = None
        if visible_from_domain and spf_domain:
            if spf_evidence.reported_result == "pass":
                spf_aligned = bool(spf_domain_matches)
            elif spf_evidence.reported_result in {"fail", "softfail", "none", "permerror"}:
                spf_aligned = False

        dkim_aligned: bool | None = None
        if visible_from_domain and dkim_evidence.signing_domains:
            any_dkim_matches = any(
                domains_align(dom, visible_from_domain) is True
                for dom in dkim_evidence.signing_domains
            )
            if dkim_evidence.reported_result == "pass":
                dkim_aligned = any_dkim_matches
            elif dkim_evidence.reported_result in {"fail", "none", "permerror"}:
                dkim_aligned = False

        # Determine overall domain alignment status
        if not visible_from_domain:
            alignment_status = "missing"
            alignment_details = "Visible From domain is missing; alignment cannot be checked."
        elif spf_aligned is True or dkim_aligned is True:
            alignment_status = "aligned"
            aligned_parts = []
            if spf_aligned is True:
                aligned_parts.append(f"SPF ({spf_domain})")
            if dkim_aligned is True:
                aligned_parts.append(f"DKIM ({', '.join(dkim_evidence.signing_domains)})")
            alignment_details = (
                f"Authenticated identity aligned with visible From domain '{visible_from_domain}' via "
                + " and ".join(aligned_parts)
                + "."
            )
        elif (
            spf_domain_matches is False
            or any(
                domains_align(dom, visible_from_domain) is False
                for dom in dkim_evidence.signing_domains
            )
        ):
            alignment_status = "mismatch"
            details: list[str] = []
            if spf_domain and spf_domain_matches is False:
                details.append(
                    f"SPF/envelope domain '{spf_domain}' does not align with From domain '{visible_from_domain}'"
                )
            for dom in dkim_evidence.signing_domains:
                if domains_align(dom, visible_from_domain) is False:
                    details.append(
                        f"DKIM signing domain '{dom}' does not align with From domain '{visible_from_domain}'"
                    )
            alignment_details = "; ".join(details) + "."
        elif spf_aligned is False or dkim_aligned is False:
            alignment_status = "mismatch"
            alignment_details = (
                f"Authentication did not pass in alignment with visible From domain '{visible_from_domain}'."
            )
        else:
            alignment_status = "unverified"
            alignment_details = (
                f"No passing SPF or DKIM evidence to confirm alignment with '{visible_from_domain}'."
            )

        if top is not None:
            reported_result = top.result
            policy = top.properties.get("policy.p") or top.properties.get("p")
            sub_policy = top.properties.get("policy.sp") or top.properties.get("sp")
            disposition = top.properties.get("policy.dis") or top.properties.get("dis")
            header_from = extract_domain(top.properties.get("header.from")) or visible_from_domain
            return DmarcEvidence(
                reported_result=reported_result,
                source_header="Authentication-Results",
                header_from_domain=header_from,
                policy=policy.lower() if policy else None,
                subdomain_policy=sub_policy.lower() if sub_policy else None,
                disposition=disposition.lower() if disposition else None,
                spf_aligned=spf_aligned,
                dkim_aligned=dkim_aligned,
                alignment_status=alignment_status,
                alignment_details=alignment_details,
                independent_verification=False,
                verification_note=(
                    "DMARC result reported in Authentication-Results header and alignment checked from parsed domains; not independently verified."
                ),
            )

        return DmarcEvidence(
            reported_result="missing",
            source_header=None,
            header_from_domain=visible_from_domain,
            spf_aligned=spf_aligned,
            dkim_aligned=dkim_aligned,
            alignment_status=alignment_status,
            alignment_details=alignment_details,
            independent_verification=False,
            verification_note=(
                "No DMARC Authentication-Results header present; alignment evaluated from available headers only."
            ),
        )

    def _enrich_with_dns(
        self,
        *,
        visible_from_domain: str | None,
        spf_evidence: SpfEvidence,
        dkim_evidence: DkimEvidence,
        dmarc_evidence: DmarcEvidence,
    ) -> None:
        spf_domain = spf_evidence.authenticated_domain or visible_from_domain
        if spf_domain:
            txt_records = self._dns_resolver.lookup_txt(spf_domain)
            spf_recs = [r for r in txt_records if r.lower().startswith("v=spf1")]
            if spf_recs:
                spf_evidence.dns_record = spf_recs[0]
                spf_evidence.dns_policy_note = f"SPF TXT record found for {spf_domain}."
            else:
                spf_evidence.dns_policy_note = f"No SPF TXT record found for {spf_domain}."

        for sig in dkim_evidence.signatures:
            if sig.selector and sig.signing_domain:
                qname = f"{sig.selector}._domainkey.{sig.signing_domain}"
                dkim_txts = self._dns_resolver.lookup_txt(qname)
                key_recs = [r for r in dkim_txts if "p=" in r]
                sig.dns_public_key_present = bool(key_recs)
                sig.dns_key_record = key_recs[0] if key_recs else None

        if visible_from_domain:
            org = organizational_domain(visible_from_domain)
            dmarc_txts = self._dns_resolver.lookup_txt(f"_dmarc.{visible_from_domain}")
            if not dmarc_txts and org and org != visible_from_domain:
                dmarc_txts = self._dns_resolver.lookup_txt(f"_dmarc.{org}")
            dmarc_recs = [r for r in dmarc_txts if r.lower().startswith("v=dmarc1")]
            if dmarc_recs:
                dmarc_evidence.dns_record = dmarc_recs[0]
                for part in dmarc_recs[0].split(";"):
                    item = part.strip()
                    if item.lower().startswith("p=") and not dmarc_evidence.policy:
                        dmarc_evidence.policy = item.split("=", 1)[1].strip().lower()
                    elif item.lower().startswith("sp=") and not dmarc_evidence.subdomain_policy:
                        dmarc_evidence.subdomain_policy = item.split("=", 1)[1].strip().lower()

    @staticmethod
    def _generate_findings(
        *,
        visible_from_domain: str | None,
        from_address: str | None,
        return_path_domain: str | None,
        spf: SpfEvidence,
        dkim: DkimEvidence,
        dmarc: DmarcEvidence,
        header_trust_warnings: list[str],
        has_any_auth_headers: bool,
    ) -> list[AuthFindingSignal]:
        findings: list[AuthFindingSignal] = []

        failed_checks: list[str] = []
        if spf.reported_result in {"fail", "softfail", "permerror"}:
            failed_checks.append(f"SPF={spf.reported_result}")
        if dkim.reported_result in {"fail", "permerror"}:
            failed_checks.append(f"DKIM={dkim.reported_result}")
        if dmarc.reported_result in {"fail", "permerror"}:
            failed_checks.append(f"DMARC={dmarc.reported_result}")

        if spf.reported_result == "fail":
            findings.append(
                AuthFindingSignal(
                    finding_type="spf_fail",
                    title="SPF authentication failed",
                    description=(
                        f"Reported SPF check failed for domain "
                        f"'{spf.authenticated_domain or 'unknown'}'."
                    ),
                    severity="HIGH",
                    evidence={
                        "reported_result": spf.reported_result,
                        "authenticated_domain": spf.authenticated_domain,
                        "client_ip": spf.client_ip,
                        "independent_verification": False,
                    },
                )
            )
        elif spf.reported_result == "softfail":
            findings.append(
                AuthFindingSignal(
                    finding_type="spf_softfail",
                    title="SPF authentication softfail",
                    description=(
                        f"Reported SPF check returned softfail for domain "
                        f"'{spf.authenticated_domain or 'unknown'}'."
                    ),
                    severity="MEDIUM",
                    evidence={
                        "reported_result": spf.reported_result,
                        "authenticated_domain": spf.authenticated_domain,
                        "independent_verification": False,
                    },
                )
            )

        if dkim.reported_result == "fail":
            findings.append(
                AuthFindingSignal(
                    finding_type="dkim_fail",
                    title="DKIM authentication failed",
                    description="Reported DKIM signature check failed; content may be altered or signature invalid.",
                    severity="HIGH",
                    evidence={
                        "reported_result": dkim.reported_result,
                        "signing_domains": dkim.signing_domains,
                        "independent_verification": False,
                    },
                )
            )

        for idx, sig in enumerate(dkim.signatures, start=1):
            if not sig.structural_valid:
                findings.append(
                    AuthFindingSignal(
                        finding_type="dkim_structural_issue",
                        title=f"DKIM-Signature #{idx} structural issue",
                        description=(
                            "Structural inspection of DKIM-Signature flagged: "
                            + ", ".join(sig.structural_issues)
                        ),
                        severity="MEDIUM",
                        evidence={
                            "signing_domain": sig.signing_domain,
                            "selector": sig.selector,
                            "issues": sig.structural_issues,
                            "cryptographic_verified": False,
                        },
                    )
                )

        if dmarc.reported_result == "fail":
            findings.append(
                AuthFindingSignal(
                    finding_type="dmarc_fail",
                    title="DMARC authentication failed",
                    description=(
                        f"Reported DMARC policy evaluation failed for visible From domain "
                        f"'{visible_from_domain or 'unknown'}'."
                    ),
                    severity="HIGH",
                    evidence={
                        "reported_result": dmarc.reported_result,
                        "header_from_domain": dmarc.header_from_domain,
                        "policy": dmarc.policy,
                        "independent_verification": False,
                    },
                )
            )

        if dmarc.alignment_status == "mismatch":
            severity = (
                "HIGH"
                if (dmarc.reported_result == "fail" or spf.reported_result == "fail" or dkim.reported_result == "fail")
                else "MEDIUM"
            )
            findings.append(
                AuthFindingSignal(
                    finding_type="sender_identity_mismatch",
                    title="Sender identity / domain alignment mismatch",
                    description=dmarc.alignment_details,
                    severity=severity,
                    evidence={
                        "visible_from_domain": visible_from_domain,
                        "from_address": from_address,
                        "spf_authenticated_domain": spf.authenticated_domain,
                        "return_path_domain": return_path_domain,
                        "dkim_signing_domains": dkim.signing_domains,
                        "spf_aligned": dmarc.spf_aligned,
                        "dkim_aligned": dmarc.dkim_aligned,
                    },
                )
            )

        if (
            dmarc.reported_result == "pass"
            and dmarc.alignment_status == "mismatch"
        ):
            findings.append(
                AuthFindingSignal(
                    finding_type="dmarc_alignment_inconsistency",
                    title="Reported DMARC pass conflicts with unaligned domains",
                    description=(
                        "Header claims dmarc=pass, yet neither SPF nor DKIM domains align with the visible From domain."
                    ),
                    severity="HIGH",
                    evidence={
                        "visible_from_domain": visible_from_domain,
                        "spf_domain": spf.authenticated_domain,
                        "dkim_domains": dkim.signing_domains,
                    },
                )
            )

        if len(failed_checks) >= 2 or (failed_checks and dmarc.alignment_status == "mismatch"):
            findings.append(
                AuthFindingSignal(
                    finding_type="potential_sender_spoofing",
                    title="Potential sender spoofing detected",
                    description=(
                        "Multiple authentication failures or identity mismatches reported: "
                        + ", ".join(failed_checks or ["alignment_mismatch"])
                        + "."
                    ),
                    severity="HIGH",
                    evidence={
                        "failed_checks": failed_checks,
                        "domain_alignment": dmarc.alignment_status,
                        "visible_from_domain": visible_from_domain,
                        "independent_verification": False,
                    },
                )
            )

        if header_trust_warnings:
            findings.append(
                AuthFindingSignal(
                    finding_type="conflicting_auth_headers",
                    title="Conflicting Authentication-Results headers",
                    description=(
                        "Multiple Authentication-Results headers report conflicting values; headers may be forged by upstream relays."
                    ),
                    severity="MEDIUM",
                    evidence={"warnings": header_trust_warnings},
                )
            )

        if not has_any_auth_headers:
            findings.append(
                AuthFindingSignal(
                    finding_type="missing_auth_evidence",
                    title="No email authentication headers present",
                    description=(
                        "Message lacks Authentication-Results, Received-SPF, and DKIM-Signature headers; "
                        "sender authenticity cannot be verified from headers alone."
                    ),
                    severity="INFO",
                    evidence={"analysis_mode": "offline", "independent_verification": False},
                )
            )

        return findings

    @staticmethod
    def _build_summary(
        *,
        spf: SpfEvidence,
        dkim: DkimEvidence,
        dmarc: DmarcEvidence,
        analysis_mode: str,
    ) -> str:
        return (
            f"SPF={spf.reported_result}, DKIM={dkim.reported_result}, "
            f"DMARC={dmarc.reported_result}, alignment={dmarc.alignment_status} "
            f"(mode={analysis_mode}, verified=not_verified)."
        )


def analyze_email_auth(
    parsed_email: ParsedEmail | dict[str, Any],
    *,
    enable_dns: bool = False,
    dns_resolver: DnsTxtResolver | None = None,
) -> AuthAnalysisResult:
    """Convenience function to run Module 05 authentication analysis on a parsed email."""
    return EmailAuthAnalyzer(
        enable_dns=enable_dns, dns_resolver=dns_resolver
    ).analyze(parsed_email)
