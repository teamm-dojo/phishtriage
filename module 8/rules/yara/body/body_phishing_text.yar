/*
 * PhishTriage Module 08 — Defensive YARA Rules: Plain-Text Email Body
 * Original, harmless defensive rules combining multiple indicators to limit false positives.
 */

rule PT_BODY_Credential_Harvest_Request
{
    meta:
        description = "Detects credential-request language combined with verification or login prompts"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "body_text"
        version = "1.0.0"
        explanation = "Message body requests password or account credentials alongside urgent or verification phrasing. Review sender identity and embedded links."

    strings:
        $cred_1 = "password expires" ascii nocase
        $cred_2 = "verify your password" ascii nocase
        $cred_3 = "confirm your credentials" ascii nocase
        $cred_4 = "re-enter your password" ascii nocase
        $cred_5 = "reset your credentials" ascii nocase
        $cred_6 = "mailbox quota" ascii nocase
        $act_1 = "verify" ascii nocase
        $act_2 = "suspended" ascii nocase
        $act_3 = "click here" ascii nocase
        $act_4 = "http://" ascii nocase
        $act_5 = "https://" ascii nocase
        $act_6 = "immediately" ascii nocase

    condition:
        any of ($cred_*) and any of ($act_*)
}

rule PT_BODY_Urgent_Account_Verification
{
    meta:
        description = "Detects urgent account suspension or lockout warnings requesting immediate verification"
        author = "PhishTriage Project"
        severity = "MEDIUM"
        scan_target = "body_text"
        version = "1.0.0"
        explanation = "Urgent account-deactivation phrasing is commonly used to pressure victims into acting quickly without inspecting URLs or sender headers."

    strings:
        $urg_1 = "account will be suspended" ascii nocase
        $urg_2 = "account has been locked" ascii nocase
        $urg_3 = "immediate action required" ascii nocase
        $urg_4 = "action required" ascii nocase
        $urg_5 = "within 24 hours" ascii nocase
        $urg_6 = "expires in" ascii nocase
        $ver_1 = "verify your account" ascii nocase
        $ver_2 = "confirm your account" ascii nocase
        $ver_3 = "validate your account" ascii nocase
        $ver_4 = "review activity" ascii nocase
        $ver_5 = "prevent suspension" ascii nocase

    condition:
        any of ($urg_*) and any of ($ver_*)
}

rule PT_BODY_Suspicious_Payment_Request
{
    meta:
        description = "Detects payment redirection, updated bank details, or urgent wire transfer requests"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "body_text"
        version = "1.0.0"
        explanation = "Body references bank detail changes, wire transfers, or overdue remittance redirection. Verify independently out-of-band before acting."

    strings:
        $pay_1 = "updated bank" ascii nocase
        $pay_2 = "new bank account" ascii nocase
        $pay_3 = "wire transfer" ascii nocase
        $pay_4 = "routing number" ascii nocase
        $pay_5 = "remit payment" ascii nocase
        $pay_6 = "change of banking" ascii nocase
        $pay_7 = "updated remittance" ascii nocase
        $pay_8 = "swift code" ascii nocase
        $ctx_1 = "invoice" ascii nocase
        $ctx_2 = "urgent" ascii nocase
        $ctx_3 = "immediately" ascii nocase
        $ctx_4 = "today" ascii nocase
        $ctx_5 = "attached" ascii nocase
        $ctx_6 = "payment" ascii nocase
        $ctx_7 = "settlement" ascii nocase

    condition:
        any of ($pay_*) and any of ($ctx_*)
}

rule PT_BODY_BEC_Executive_Lure
{
    meta:
        description = "Detects business email compromise (BEC) executive-favor or secrecy phrasing"
        author = "PhishTriage Project"
        severity = "MEDIUM"
        scan_target = "body_text"
        version = "1.0.0"
        explanation = "Message matches common BEC social-engineering cues (quick favor, gift cards, confidential transfer, or desk availability checks). Verify sender via secondary channel."

    strings:
        $bec_1 = "are you at your desk" ascii nocase
        $bec_2 = "quick favor" ascii nocase
        $bec_3 = "handle this discreetly" ascii nocase
        $bec_4 = "do not call" ascii nocase
        $bec_5 = "gift cards" ascii nocase
        $bec_6 = "keep this confidential" ascii nocase
        $bec_7 = "process a vendor onboarding" ascii nocase
        $bec_8 = "in a meeting" ascii nocase
        $ctx_1 = "request" ascii nocase
        $ctx_2 = "today" ascii nocase
        $ctx_3 = "urgent" ascii nocase
        $ctx_4 = "purchase" ascii nocase
        $ctx_5 = "transfer" ascii nocase
        $ctx_6 = "reply" ascii nocase
        $ctx_7 = "before" ascii nocase

    condition:
        any of ($bec_*) and any of ($ctx_*)
}

rule PT_BODY_Synthetic_Phish_Marker
{
    meta:
        description = "Harmless synthetic test marker representing a phishing body pattern"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "body_text"
        version = "1.0.0"
        explanation = "Matches the benign PhishTriage synthetic body marker used in automated YARA tests."

    strings:
        $marker = "PHISHTRIAGE_SYNTHETIC_PHISH_BODY" ascii nocase

    condition:
        $marker
}
