/*
 * PhishTriage Module 08 — Defensive YARA Rules: Email Headers
 * Original, harmless defensive rules for phishing triage.
 */

rule PT_HDR_ReplyTo_Suspicious_Pattern
{
    meta:
        description = "Detects suspicious Reply-To header domains indicating possible reply redirection"
        author = "PhishTriage Project"
        severity = "MEDIUM"
        scan_target = "headers"
        version = "1.0.0"
        explanation = "Reply-To points to a synthetic .invalid domain or credential-lure themed address. Analysts should compare Reply-To against From and Return-Path."

    strings:
        $rt_invalid = /Reply-To:[^\r\n]{0,160}\.invalid\b/i
        $rt_lure = /Reply-To:[^\r\n]{0,160}@([a-z0-9-]+\.)*(verify|secure|remit-update|external-helpdesk|account-alert|payroll-fix|auth-reset)[a-z0-9-]*\.[a-z]{2,}/i

    condition:
        $rt_invalid or $rt_lure
}

rule PT_HDR_Auth_Failure_Indicators
{
    meta:
        description = "Detects Authentication-Results header lines reporting explicit SPF, DKIM, or DMARC failures"
        author = "PhishTriage Project"
        severity = "MEDIUM"
        scan_target = "headers"
        version = "1.0.0"
        explanation = "Incoming Authentication-Results headers report failed sender authentication. Cross-check with Module 05 Email Authentication analysis."

    strings:
        $auth_hdr = /(^|\n)Authentication-Results:/i
        $spf_fail = /\bspf=(fail|softfail)\b/i
        $dkim_fail = /\bdkim=fail\b/i
        $dmarc_fail = /\bdmarc=fail\b/i

    condition:
        $auth_hdr and ($spf_fail or $dkim_fail or $dmarc_fail)
}

rule PT_HDR_Suspicious_Mailer_Agent
{
    meta:
        description = "Detects bulk or synthetic scripting mailer identifiers in email headers"
        author = "PhishTriage Project"
        severity = "LOW"
        scan_target = "headers"
        version = "1.0.0"
        explanation = "Mailer headers reference bulk/scripted sending tools sometimes abused in phishing campaigns. Evaluate alongside sender reputation and auth results."

    strings:
        $xm_bulk = /(^|\n)X-Mailer:[^\r\n]{0,80}(BulkMailer|MassMail|PhishKit|SendBlast|PT-TEST-MAILER)/i
        $xm_php = /(^|\n)X-Mailer:[^\r\n]{0,80}PHPMailer/i

    condition:
        any of them
}

rule PT_HDR_Synthetic_Spoof_Marker
{
    meta:
        description = "Harmless synthetic test marker simulating header spoofing detection"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "headers"
        version = "1.0.0"
        explanation = "Matches the benign PhishTriage synthetic header spoofing fixture marker used for automated detection testing."

    strings:
        $marker = "PHISHTRIAGE_TEST_HEADER_SPOOF" ascii nocase

    condition:
        $marker
}
