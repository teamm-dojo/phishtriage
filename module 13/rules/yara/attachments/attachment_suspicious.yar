/*
 * PhishTriage Module 08 — Defensive YARA Rules: Decoded Attachment Bytes
 * Original, harmless defensive rules for static in-memory attachment scanning.
 */

rule PT_ATT_PE_Executable_Signature
{
    meta:
        description = "Detects Windows PE/MZ executable signature at the start of an attachment"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "Attachment begins with the DOS/PE executable header (MZ). Confirm whether executables are permitted and inspect metadata/hashes safely without executing."

    strings:
        $mz_pe_stub = "This program cannot be run in DOS mode" ascii
        $pe_sig = { 50 45 00 00 }
        $synthetic_pe = "synthetic_pe" ascii nocase

    condition:
        uint16(0) == 0x5A4D and (filesize >= 64 or $mz_pe_stub or $pe_sig or $synthetic_pe)
}

rule PT_ATT_ELF_Executable_Signature
{
    meta:
        description = "Detects Linux/UNIX ELF executable header at offset 0 of an attachment"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "Attachment begins with the ELF binary magic bytes (\\x7fELF). Treat as an executable binary and do not execute."

    condition:
        filesize >= 4 and uint32(0) == 0x464C457F
}

rule PT_ATT_Script_Suspicious_Patterns
{
    meta:
        description = "Detects suspicious Windows/script automation patterns inside attachments"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "Decoded attachment contains script execution or download automation primitives (WScript.Shell, PowerShell, CreateObject, XMLHTTP, etc.)."

    strings:
        $s1 = "WScript.Shell" ascii wide nocase
        $s2 = "CreateObject" ascii wide nocase
        $s3 = "Invoke-Expression" ascii wide nocase
        $s4 = "DownloadString" ascii wide nocase
        $s5 = "DownloadFile" ascii wide nocase
        $s6 = "Msxml2.XMLHTTP" ascii wide nocase
        $s7 = "ADODB.Stream" ascii wide nocase
        $s8 = "-EncodedCommand" ascii wide nocase
        $s9 = "-ExecutionPolicy Bypass" ascii wide nocase

    condition:
        any of them
}

rule PT_ATT_Document_Macro_Indicators
{
    meta:
        description = "Detects Office VBA macro container names, auto-exec triggers, or DDE indicators"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "Attachment contains indicators of embedded Office macros or DDE links. Pair with Module 07 macro inspection before opening."

    strings:
        $m1 = "vbaProject.bin" ascii nocase
        $m2 = "_VBA_PROJECT_CUR" ascii nocase
        $m3 = "xl/macrosheets/" ascii nocase
        $m4 = "DDEAUTO" ascii wide nocase
        $a1 = "AutoOpen" ascii wide nocase
        $a2 = "Document_Open" ascii wide nocase
        $a3 = "Workbook_Open" ascii wide nocase
        $a4 = "AutoExec" ascii wide nocase

    condition:
        any of ($m*) or 2 of ($a*)
}

rule PT_ATT_PDF_Active_Content
{
    meta:
        description = "Detects active-content or launch tokens inside a PDF attachment"
        author = "PhishTriage Project"
        severity = "MEDIUM"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "PDF contains scripting, automatic action, launch, or embedded-file tokens that can pose risk in vulnerable or permissive PDF viewers."

    strings:
        $pdf_hdr = "%PDF-"
        $t1 = "/JavaScript" ascii
        $t2 = "/JS" ascii
        $t3 = "/OpenAction" ascii
        $t4 = "/Launch" ascii
        $t5 = "/EmbeddedFile" ascii

    condition:
        $pdf_hdr at 0 and any of ($t*)
}

rule PT_ATT_Embedded_Command_Strings
{
    meta:
        description = "Detects suspicious shell command strings embedded within attachment content"
        author = "PhishTriage Project"
        severity = "MEDIUM"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "Attachment embeds command-interpreter invocations (cmd.exe, powershell, certutil, mshta, curl/wget pipe) commonly used by droppers."

    strings:
        $c1 = "cmd.exe /c" ascii wide nocase
        $c2 = "powershell -enc" ascii wide nocase
        $c3 = "powershell.exe -w hidden" ascii wide nocase
        $c4 = "certutil -urlcache" ascii wide nocase
        $c5 = "bitsadmin /transfer" ascii wide nocase
        $c6 = "mshta http" ascii wide nocase
        $c7 = "regsvr32 /s /u /i:" ascii wide nocase
        $c8 = "curl -s http" ascii wide nocase

    condition:
        any of them
}

rule PT_ATT_HTML_Credential_Form
{
    meta:
        description = "Detects HTML attachments containing password forms or obfuscated scripts"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "HTML attachments with credential forms or obfuscated JavaScript are frequently used to bypass email body filters in phishing campaigns."

    strings:
        $html = /<(!doctype\s+html|html|body|form|script)\b/i
        $pwd = /type\s*=\s*["']?password["']?/i
        $form = /<form\b/i
        $obf1 = "atob(" ascii nocase
        $obf2 = "eval(" ascii nocase
        $obf3 = "fromCharCode(" ascii nocase

    condition:
        $html and (($form and $pwd) or any of ($obf*))
}

rule PT_ATT_Synthetic_Test_Marker
{
    meta:
        description = "Harmless synthetic malware test marker for safe YARA validation"
        author = "PhishTriage Project"
        severity = "HIGH"
        scan_target = "attachment"
        version = "1.0.0"
        explanation = "Matches the completely inert PhishTriage synthetic attachment marker. Contains no executable or malicious code."

    strings:
        $marker = "PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST" ascii wide nocase

    condition:
        $marker
}
