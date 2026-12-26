/*
 * PhishTriage Module 08 — Defensive YARA Rules: HTML Email Body
 * Original, harmless defensive rules for suspicious HTML patterns.
 */

rule PT_HTML_Password_Form_Suspicious
{
    meta:
        description = "Detects HTML password input fields inside forms with suspicious action or lure cues"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "body_html"
        version = "1.0.0"
        explanation = "Embedded HTML credential forms are unusual in legitimate email and frequently indicate credential phishing. Do not submit credentials."

    strings:
        $form = /<form\b/i
        $pwd = /type\s*=\s*["']?password["']?/i
        $action_ext = /action\s*=\s*["']?https?:\/\//i
        $lure_1 = "verify" ascii nocase
        $lure_2 = "sign in" ascii nocase
        $lure_3 = "login" ascii nocase
        $lure_4 = "account" ascii nocase
        $lure_5 = "password" ascii nocase

    condition:
        $form and $pwd and ($action_ext or any of ($lure_*))
}

rule PT_HTML_Obfuscated_Script_Indicators
{
    meta:
        description = "Detects script tags paired with common JavaScript obfuscation or dynamic evaluation functions"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "body_html"
        version = "1.0.0"
        explanation = "Email clients rarely require scripted obfuscation. Functions like atob, unescape, fromCharCode, or eval indicate possible redirect or payload obfuscation."

    strings:
        $script = /<script\b/i
        $obf_1 = "atob(" ascii nocase
        $obf_2 = "unescape(" ascii nocase
        $obf_3 = "String.fromCharCode(" ascii nocase
        $obf_4 = "eval(" ascii nocase
        $obf_5 = "document.write(" ascii nocase

    condition:
        $script and any of ($obf_*)
}

rule PT_HTML_Suspicious_Embedded_Content
{
    meta:
        description = "Detects suspicious embedded frames, meta refreshes, data URIs, or active objects in HTML mail"
        author = "PhishTriage Project"
        severity = "MEDIUM"
        scan_target = "body_html"
        version = "1.0.0"
        explanation = "HTML email contains embedded active or redirect elements (iframe, meta refresh, data URI, object/embed) often used to hide phishing content."

    strings:
        $iframe = /<iframe\b/i
        $meta_refresh = /<meta[^>]{0,120}http-equiv\s*=\s*["']?refresh["']?/i
        $data_uri = /data:text\/html;base64,/i
        $object_tag = /<(object|embed)\b/i

    condition:
        any of them
}

rule PT_HTML_Synthetic_Lure_Marker
{
    meta:
        description = "Harmless synthetic test marker representing an HTML phishing lure"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "body_html"
        version = "1.0.0"
        explanation = "Matches the benign PhishTriage synthetic HTML marker used for automated YARA tests."

    strings:
        $marker = "PHISHTRIAGE_SYNTHETIC_HTML_LURE" ascii nocase

    condition:
        $marker
}
