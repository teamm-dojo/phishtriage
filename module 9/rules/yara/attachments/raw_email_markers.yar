/*
 * PhishTriage Module 08 — Defensive YARA Rules: Raw RFC 5322 Email Bytes
 * Original, harmless defensive rules scanning raw email wire content.
 */

rule PT_RAW_Double_Extension_Attachment_Header
{
    meta:
        description = "Detects suspicious double-extension attachment filenames declared in raw MIME headers"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "raw_email"
        version = "1.0.0"
        explanation = "Raw MIME header declares a decoy document extension followed by an executable or script extension (e.g., .pdf.exe, .pdf.js). Verify with Module 07."

    strings:
        $dbl = /filename\s*=\s*"[^"\r\n]{1,120}\.(pdf|doc|docx|xls|xlsx|txt|jpg|png)\.(exe|scr|bat|cmd|ps1|vbs|js|hta|lnk|com|pif)"/i

    condition:
        $dbl
}

rule PT_RAW_Synthetic_Threat_Marker
{
    meta:
        description = "Harmless synthetic test marker for raw RFC 5322 email YARA scanning"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "raw_email"
        version = "1.0.0"
        explanation = "Matches the benign PhishTriage synthetic raw-email test marker used for automated validation."

    strings:
        $marker = "PHISHTRIAGE_SYNTHETIC_RAW_MARKER" ascii nocase

    condition:
        $marker
}
