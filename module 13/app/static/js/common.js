(function () {
    const SAMPLE_EMAIL = [
        "Return-Path: <bounce@mailer-alert.example>",
        "Authentication-Results: mx.target.example; spf=fail smtp.mailfrom=bounce@mailer-alert.example; dkim=none; dmarc=fail header.from=target-security.example",
        "Received: from relay2.target.example (relay2.target.example [10.0.0.8])",
        "\tby mx.target.example with ESMTPS id hop2-991",
        "\tfor <employee@target.example>; Tue, 15 Jan 2024 10:02:15 +0000",
        "Received: from mail.suspicious-sender.example (helo.suspicious.example [93.184.216.34])",
        "\tby relay2.target.example with ESMTP id hop1-442",
        "\tfor <employee@target.example>; Tue, 15 Jan 2024 10:00:00 +0000",
        "From: \"IT Helpdesk\" <support@target-security.example>",
        "Reply-To: verify-now@external-helpdesk.example",
        "To: Employee <employee@target.example>",
        "Subject: Action Required: Password Expiration Notice",
        "Date: Tue, 15 Jan 2024 10:00:00 +0000",
        "Message-ID: <sample-001@target-security.example>",
        "MIME-Version: 1.0",
        "Content-Type: multipart/alternative; boundary=\"sample-boundary\"",
        "",
        "--sample-boundary",
        "Content-Type: text/plain; charset=\"utf-8\"",
        "",
        "Your corporate password expires in 2 hours: https://verify-login.invalid/session",
        "",
        "--sample-boundary",
        "Content-Type: text/html; charset=\"utf-8\"",
        "",
        "<html><body><p>Your corporate password expires in <b>2 hours</b>. <a href=\"https://verify-login.invalid/session\">https://portal.target-security.example/reset</a></p></body></html>",
        "--sample-boundary--"
    ].join("\r\n");

    const ALLOWED_TRANSITIONS = {
        NEW: ["IN_PROGRESS", "UNDER_REVIEW", "ESCALATED", "CLOSED"],
        IN_PROGRESS: ["UNDER_REVIEW", "ESCALATED", "CLOSED"],
        UNDER_REVIEW: ["IN_PROGRESS", "ESCALATED", "CLOSED"],
        ESCALATED: ["IN_PROGRESS", "UNDER_REVIEW", "CLOSED"],
        CLOSED: ["IN_PROGRESS", "UNDER_REVIEW"]
    };

    const STATUS_BADGE_MAP = {
        NEW: "badge-info",
        IN_PROGRESS: "badge-warn",
        UNDER_REVIEW: "badge-info",
        ESCALATED: "badge-danger",
        CLOSED: "badge-ok"
    };

    const PRIORITY_BADGE_MAP = {
        LOW: "badge-muted",
        MEDIUM: "badge-info",
        HIGH: "badge-warn",
        CRITICAL: "badge-danger"
    };

    function escapeText(value) {
        if (value === null || value === undefined || value === "") {
            return "—";
        }
        return String(value);
    }

    function formatAddress(addr) {
        if (!addr) return "—";
        return addr.display_name ? `${addr.display_name} <${addr.address}>` : addr.address;
    }

    function formatAddressList(list) {
        if (!list || list.length === 0) return "—";
        return list.map(formatAddress).join(", ");
    }

    function formatBytes(bytes) {
        if (bytes === null || bytes === undefined) return "—";
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
        return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
    }

    function formatUtcShort(iso) {
        if (!iso) return "—";
        return String(iso).replace("T", " ").replace("+00:00", "Z").slice(0, 19) + " UTC";
    }

    function makeEl(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (text !== undefined) el.textContent = text;
        return el;
    }

    function showBanner(el, message, isError) {
        if (!el) return;
        el.textContent = message;
        el.classList.remove("hidden", "alert-error", "alert-ok");
        el.classList.add(isError ? "alert-error" : "alert-ok");
    }

    function hideBanner(el) {
        if (!el) return;
        el.textContent = "";
        el.classList.add("hidden");
    }

    function authBadgeClass(result) {
        if (!result) return "badge-muted";
        const r = String(result).toLowerCase();
        if (r === "pass" || r === "aligned") return "badge-ok";
        if (r === "fail" || r === "mismatch") return "badge-danger";
        if (r === "softfail" || r === "neutral" || r === "temperror" || r === "permerror" || r === "unverified") {
            return "badge-warn";
        }
        return "badge-muted";
    }

    function urlRiskBadgeClass(level) {
        const l = String(level || "INFO").toUpperCase();
        if (l === "HIGH" || l === "CRITICAL") return "badge-danger";
        if (l === "MEDIUM") return "badge-warn";
        if (l === "LOW") return "badge-info";
        return "badge-muted";
    }

    async function checkHealth() {
        const healthStatus = document.getElementById("health-status");
        if (!healthStatus) return;
        try {
            const res = await fetch("/health");
            if (res.ok) {
                healthStatus.textContent = "API Healthy";
                healthStatus.classList.add("healthy");
                return;
            }
        } catch (_) {
            // ignore network error
        }
        healthStatus.textContent = "API Offline";
    }

    function initPageMenu() {
        const menuMount = document.getElementById("staggered-menu-mount");
        if (menuMount && window.initStaggeredMenu) {
            window.initStaggeredMenu(menuMount, {
                position: "right",
                colors: ["#070a12", "#0f172a", "#1e3a8a", "#0284c7"],
                accentColor: "#38bdf8",
                menuButtonColor: "#ffffff",
                openMenuButtonColor: "#38bdf8",
                changeMenuColorOnOpen: true,
                displayItemNumbering: true,
                displaySocials: false,
                showLogo: false,
                items: [
                    { label: "Home", ariaLabel: "Go to landing page", link: "/" },
                    { label: "Analyst Dashboard", ariaLabel: "Module 13 Multi-Panel Dashboard & Reports", link: "/dashboard" },
                    { label: "Email Parser", ariaLabel: "Module 02 Email Parser", link: "/workbench" },
                    { label: "Ingestion & Samples", ariaLabel: "Module 04 Ingestion", link: "/ingestion" },
                    { label: "Email Auth", ariaLabel: "Module 05 Email Authentication", link: "/auth" },
                    { label: "URL Analysis", ariaLabel: "Module 06 URL Analysis", link: "/urls" },
                    { label: "Attachment Inspection", ariaLabel: "Module 07 Attachment Inspection", link: "/attachments" },
                    { label: "YARA Detection", ariaLabel: "Module 08 YARA Detection Engine", link: "/yara" },
                    { label: "Detection Rules", ariaLabel: "Module 09 Explainable Detection Rule Engine", link: "/rules" },
                    { label: "IOC Intelligence", ariaLabel: "Module 10 IOC Extraction and Correlation Engine", link: "/iocs" },
                    { label: "Risk Scoring", ariaLabel: "Module 11 Risk Scoring Engine", link: "/scoring" },
                    { label: "SOC Escalation", ariaLabel: "Module 12 SOC Escalation Advisor", link: "/escalation" },
                    { label: "Cases", ariaLabel: "Module 03 Case Management", link: "/cases" }
                ]
            });
        }
    }

    window.PhishTriageUI = {
        SAMPLE_EMAIL,
        ALLOWED_TRANSITIONS,
        STATUS_BADGE_MAP,
        PRIORITY_BADGE_MAP,
        escapeText,
        formatAddress,
        formatAddressList,
        formatBytes,
        formatUtcShort,
        makeEl,
        showBanner,
        hideBanner,
        authBadgeClass,
        urlRiskBadgeClass,
        checkHealth,
        initPageMenu
    };

    document.addEventListener("DOMContentLoaded", function () {
        checkHealth();
        initPageMenu();
    });
})();
