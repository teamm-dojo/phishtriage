(function () {
    const form = document.getElementById("parse-form");
    const fileInput = document.getElementById("email-file");
    const dropzone = document.getElementById("dropzone");
    const browseBtn = document.getElementById("browse-btn");
    const selectedFileLabel = document.getElementById("selected-file-label");
    const rawEmailTextarea = document.getElementById("raw-email");
    const submitBtn = document.getElementById("submit-btn");
    const clearBtn = document.getElementById("clear-btn");
    const loadSampleBtn = document.getElementById("load-sample-btn");
    const errorBanner = document.getElementById("error-banner");
    const resultsSection = document.getElementById("results-section");
    const healthStatus = document.getElementById("health-status");
    const toggleHeadersBtn = document.getElementById("toggle-raw-headers");
    const unfoldedHeadersWrap = document.getElementById("unfolded-headers-wrap");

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
        "Your corporate password expires in 2 hours. Review your account immediately.",
        "",
        "--sample-boundary",
        "Content-Type: text/html; charset=\"utf-8\"",
        "",
        "<html><body><p>Your corporate password expires in <b>2 hours</b>.</p></body></html>",
        "--sample-boundary--"
    ].join("\r\n");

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

    function showError(message) {
        errorBanner.textContent = message;
        errorBanner.classList.remove("hidden");
    }

    function clearError() {
        errorBanner.textContent = "";
        errorBanner.classList.add("hidden");
    }

    function makeEl(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (text !== undefined) el.textContent = text;
        return el;
    }

    function renderSummary(data) {
        const grid = document.getElementById("summary-grid");
        grid.innerHTML = "";
        const headers = data.headers || {};
        const path = data.delivery_path || {};
        const attachments = data.attachments || [];

        const cards = [
            { label: "Subject", value: escapeText(headers.subject) },
            { label: "From", value: formatAddress(headers.sender) },
            { label: "Origin IP", value: escapeText(path.origin_ip) },
            { label: "Relay Hops", value: String(path.hop_count ?? 0) },
            { label: "Attachments", value: String(attachments.length) },
            {
                label: "Sender Alignment",
                value: headers.sender_mismatch ? "Mismatch Detected" : "Aligned",
                badge: headers.sender_mismatch ? "badge-danger" : "badge-ok"
            }
        ];

        for (const item of cards) {
            const card = makeEl("div", "stat-card");
            card.appendChild(makeEl("div", "stat-label", item.label));
            const valDiv = makeEl("div", "stat-value");
            if (item.badge) {
                valDiv.appendChild(makeEl("span", `badge ${item.badge}`, item.value));
            } else {
                valDiv.textContent = item.value;
            }
            card.appendChild(valDiv);
            grid.appendChild(card);
        }
    }

    function renderSignals(data) {
        const card = document.getElementById("alerts-card");
        const list = document.getElementById("alerts-list");
        list.innerHTML = "";

        const mismatchReasons = (data.headers && data.headers.mismatch_reasons) || [];
        const pathAnomalies = (data.delivery_path && data.delivery_path.anomalies) || [];
        const allSignals = [
            ...mismatchReasons.map((r) => ({ text: r, cls: "badge-danger" })),
            ...pathAnomalies.map((a) => ({ text: a, cls: "badge-warn" }))
        ];

        if (allSignals.length === 0) {
            card.classList.add("hidden");
            return;
        }

        for (const sig of allSignals) {
            list.appendChild(makeEl("span", `badge ${sig.cls}`, sig.text));
        }
        card.classList.remove("hidden");
    }

    function renderHeaders(data) {
        const meta = document.getElementById("headers-meta");
        meta.innerHTML = "";
        const h = data.headers || {};
        const items = [
            ["From", formatAddress(h.sender)],
            ["Return-Path", formatAddress(h.return_path)],
            ["Reply-To", formatAddressList(h.reply_to)],
            ["To", formatAddressList(h.to)],
            ["Cc", formatAddressList(h.cc)],
            ["Date (UTC)", escapeText(h.date_utc || h.date_raw)],
            ["Message-ID", escapeText(h.message_id)],
            ["Content-Type", `${escapeText(data.content_type)} (${data.is_multipart ? "multipart" : "single-part"})`],
            ["Raw Size", formatBytes(data.raw_size_bytes)],
            ["X-Mailer / UA", escapeText(h.x_mailer || h.user_agent)]
        ];

        for (const [k, v] of items) {
            const box = makeEl("div", "kv-item");
            box.appendChild(makeEl("div", "kv-key", k));
            box.appendChild(makeEl("div", "kv-val", v));
            meta.appendChild(box);
        }

        const tbody = document.getElementById("unfolded-headers-body");
        tbody.innerHTML = "";
        const unfolded = h.unfolded_headers || {};
        for (const [name, values] of Object.entries(unfolded)) {
            for (const val of values) {
                const tr = document.createElement("tr");
                tr.appendChild(makeEl("td", "mono", name));
                tr.appendChild(makeEl("td", "mono", val));
                tbody.appendChild(tr);
            }
        }
    }

    function renderHops(data) {
        const path = data.delivery_path || {};
        const hops = path.hops || [];
        const summary = document.getElementById("transit-summary");
        summary.textContent = path.total_transit_seconds !== null && path.total_transit_seconds !== undefined
            ? `Total transit: ${path.total_transit_seconds}s`
            : "";

        const tbody = document.getElementById("hops-body");
        tbody.innerHTML = "";

        if (hops.length === 0) {
            const tr = document.createElement("tr");
            const td = makeEl("td", "meta-note", "No Received headers found.");
            td.colSpan = 7;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        for (const hop of hops) {
            const tr = document.createElement("tr");
            tr.appendChild(makeEl("td", "", String(hop.hop_index)));

            const fromTd = document.createElement("td");
            const hostPart = hop.from_host || "—";
            const ipPart = hop.from_ip ? ` [${hop.from_ip}]` : "";
            fromTd.appendChild(makeEl("span", "mono", `${hostPart}${ipPart}`));
            if (hop.is_private_source === true) {
                fromTd.appendChild(document.createTextNode(" "));
                fromTd.appendChild(makeEl("span", "badge badge-warn", "private"));
            } else if (hop.is_private_source === false) {
                fromTd.appendChild(document.createTextNode(" "));
                fromTd.appendChild(makeEl("span", "badge badge-ok", "public"));
            }
            tr.appendChild(fromTd);

            tr.appendChild(makeEl("td", "mono", escapeText(hop.helo)));
            tr.appendChild(makeEl("td", "mono", escapeText(hop.by_host)));
            tr.appendChild(makeEl("td", "", escapeText(hop.protocol)));
            tr.appendChild(makeEl("td", "mono", escapeText(hop.timestamp_utc || hop.timestamp_raw)));
            tr.appendChild(
                makeEl(
                    "td",
                    "",
                    hop.delay_seconds !== null && hop.delay_seconds !== undefined ? `${hop.delay_seconds}s` : "—"
                )
            );
            tbody.appendChild(tr);
        }
    }

    function renderBody(data) {
        const body = data.body || {};
        document.getElementById("body-plain").textContent =
            body.plain_text || "(No text/plain body part present)";
        document.getElementById("body-html-source").textContent =
            body.html || "(No text/html body part present)";
        document.getElementById("body-html-frame").srcdoc =
            body.html || "<p style='font-family:sans-serif;color:#64748b'>No HTML body part present.</p>";
    }

    function renderAttachments(data) {
        const tbody = document.getElementById("attachments-body");
        tbody.innerHTML = "";
        const attachments = data.attachments || [];

        if (attachments.length === 0) {
            const tr = document.createElement("tr");
            const td = makeEl("td", "meta-note", "No attachments or inline files found.");
            td.colSpan = 6;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        for (const att of attachments) {
            const tr = document.createElement("tr");
            tr.appendChild(makeEl("td", "", escapeText(att.filename || "(unnamed)")));
            tr.appendChild(makeEl("td", "mono", escapeText(att.content_type)));
            const dispText = att.is_nested_message ? `${att.content_disposition} (nested .eml)` : att.content_disposition;
            tr.appendChild(makeEl("td", "", escapeText(dispText)));
            tr.appendChild(makeEl("td", "", formatBytes(att.size)));
            tr.appendChild(makeEl("td", "mono", escapeText(att.sha256)));
            tr.appendChild(makeEl("td", "mono", escapeText(att.md5)));
            tbody.appendChild(tr);
        }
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

    function renderAuthAnalysis(data) {
        const card = document.getElementById("auth-analysis-card");
        if (!card) return;
        const auth = data && data.email_auth;
        if (!auth) {
            card.classList.add("hidden");
            return;
        }

        const modeBadge = document.getElementById("auth-mode-badge");
        const summaryGrid = document.getElementById("auth-summary-grid");
        const detailsGrid = document.getElementById("auth-details-grid");
        const findingsWrap = document.getElementById("auth-findings-wrap");
        const findingsList = document.getElementById("auth-findings-list");
        const dkimWrap = document.getElementById("dkim-signatures-wrap");
        const dkimBody = document.getElementById("dkim-signatures-body");

        const spf = auth.spf || {};
        const dkim = auth.dkim || {};
        const dmarc = auth.dmarc || {};

        modeBadge.textContent = `Mode: ${auth.analysis_mode || "offline"} · Verification: ${auth.verification_status || "not_verified"}`;

        summaryGrid.replaceChildren();
        const cards = [
            { label: "SPF (Reported)", value: String(spf.reported_result || "missing").toUpperCase(), cls: authBadgeClass(spf.reported_result) },
            { label: "DKIM (Reported)", value: String(dkim.reported_result || "missing").toUpperCase(), cls: authBadgeClass(dkim.reported_result) },
            { label: "DMARC (Reported)", value: String(dmarc.reported_result || "missing").toUpperCase(), cls: authBadgeClass(dmarc.reported_result) },
            { label: "Domain Alignment", value: String(auth.domain_alignment || "missing").toUpperCase(), cls: authBadgeClass(auth.domain_alignment) },
            {
                label: "Independent Verification",
                value: auth.independent_verification ? "Verified" : "Not Verified",
                cls: auth.independent_verification ? "badge-ok" : "badge-warn"
            },
            { label: "Analysis Mode", value: String(auth.analysis_mode || "offline").toUpperCase(), cls: "badge-info" }
        ];
        for (const c of cards) {
            const box = makeEl("div", "stat-card");
            box.appendChild(makeEl("div", "stat-label", c.label));
            const valDiv = makeEl("div", "stat-value");
            valDiv.appendChild(makeEl("span", `badge ${c.cls}`, c.value));
            box.appendChild(valDiv);
            summaryGrid.appendChild(box);
        }

        detailsGrid.replaceChildren();
        const detailItems = [
            ["Visible From Domain", escapeText(auth.visible_from_domain)],
            ["SPF Authenticated Domain", escapeText(spf.authenticated_domain)],
            ["SPF Source Header", escapeText(spf.source_header)],
            ["DKIM Signing Domain(s)", (dkim.signing_domains && dkim.signing_domains.length) ? dkim.signing_domains.join(", ") : "—"],
            ["DKIM Selector(s)", (dkim.selectors && dkim.selectors.length) ? dkim.selectors.join(", ") : "—"],
            ["DMARC Alignment Detail", escapeText(dmarc.alignment_details)],
            ["DMARC Policy", escapeText(dmarc.policy)],
            ["AuthServ-ID(s)", (auth.auth_serv_ids && auth.auth_serv_ids.length) ? auth.auth_serv_ids.join(", ") : "—"]
        ];
        for (const [k, v] of detailItems) {
            const box = makeEl("div", "kv-item");
            box.appendChild(makeEl("div", "kv-key", k));
            box.appendChild(makeEl("div", "kv-val mono", v));
            detailsGrid.appendChild(box);
        }

        findingsList.replaceChildren();
        const authFindings = auth.findings || [];
        if (authFindings.length === 0) {
            findingsWrap.classList.add("hidden");
        } else {
            for (const f of authFindings) {
                const cls = (f.severity === "HIGH" || f.severity === "CRITICAL")
                    ? "badge-danger"
                    : (f.severity === "MEDIUM" ? "badge-warn" : "badge-info");
                findingsList.appendChild(makeEl("span", `badge ${cls}`, `[${f.severity}] ${f.title}`));
            }
            findingsWrap.classList.remove("hidden");
        }

        dkimBody.replaceChildren();
        const sigs = dkim.signatures || [];
        if (sigs.length === 0) {
            dkimWrap.classList.add("hidden");
        } else {
            for (const s of sigs) {
                const tr = document.createElement("tr");
                tr.appendChild(makeEl("td", "mono", escapeText(s.signing_domain)));
                tr.appendChild(makeEl("td", "mono", escapeText(s.selector)));
                tr.appendChild(makeEl("td", "mono", escapeText(s.algorithm)));
                tr.appendChild(makeEl("td", "mono", (s.signed_headers && s.signed_headers.length) ? s.signed_headers.join(", ") : "—"));
                const checkTd = document.createElement("td");
                if (s.structural_valid) {
                    checkTd.appendChild(makeEl("span", "badge badge-ok", "Structurally valid (not crypto verified)"));
                } else {
                    checkTd.appendChild(makeEl("span", "badge badge-danger", (s.structural_issues || []).join(", ")));
                }
                tr.appendChild(checkTd);
                dkimBody.appendChild(tr);
            }
            dkimWrap.classList.remove("hidden");
        }

        card.classList.remove("hidden");
    }

    function renderResult(data) {
        renderSummary(data);
        renderSignals(data);
        renderAuthAnalysis(data);
        renderHeaders(data);
        renderHops(data);
        renderBody(data);
        renderAttachments(data);
        resultsSection.classList.remove("hidden");
    }

    async function checkHealth() {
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

    browseBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput.click();
    });

    dropzone.addEventListener("click", () => fileInput.click());

    fileInput.addEventListener("change", () => {
        const file = fileInput.files && fileInput.files[0];
        selectedFileLabel.textContent = file
            ? `Selected file: ${file.name} (${formatBytes(file.size)})`
            : "No file selected (supports RFC 5322 .eml / raw text up to 16 MB)";
    });

    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
    });

    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));

    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            fileInput.files = e.dataTransfer.files;
            fileInput.dispatchEvent(new Event("change"));
        }
    });

    loadSampleBtn.addEventListener("click", () => {
        fileInput.value = "";
        fileInput.dispatchEvent(new Event("change"));
        rawEmailTextarea.value = SAMPLE_EMAIL;
        clearError();
    });

    clearBtn.addEventListener("click", () => {
        fileInput.value = "";
        fileInput.dispatchEvent(new Event("change"));
        rawEmailTextarea.value = "";
        lastParsedEmail = null;
        lastSourceFile = null;
        lastSourceText = "";
        hideBanner(saveCaseFeedback);
        clearError();
        resultsSection.classList.add("hidden");
    });

    toggleHeadersBtn.addEventListener("click", () => {
        const isHidden = unfoldedHeadersWrap.classList.toggle("hidden");
        toggleHeadersBtn.textContent = isHidden
            ? "Show All Unfolded Headers"
            : "Hide Unfolded Headers";
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
            btn.classList.add("active");
            const tab = btn.getAttribute("data-tab");
            document.getElementById("body-plain-panel").classList.toggle("hidden", tab !== "plain");
            document.getElementById("body-html-source-panel").classList.toggle("hidden", tab !== "html-source");
            document.getElementById("body-html-preview-panel").classList.toggle("hidden", tab !== "html-preview");
        });
    });

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearError();

        const hasFile = fileInput.files && fileInput.files.length > 0;
        const rawText = rawEmailTextarea.value;
        if (!hasFile && !rawText.trim()) {
            showError("Please upload an .eml file or paste raw email content.");
            return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = "Parsing...";

        try {
            let response;
            if (hasFile) {
                const formData = new FormData();
                formData.append("file", fileInput.files[0]);
                response = await fetch("/parse", { method: "POST", body: formData });
            } else {
                response = await fetch("/parse", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: rawText })
                });
            }

            const payload = await response.json();
            if (!response.ok) {
                showError(payload.error || "Failed to parse email.");
                return;
            }
            lastParsedEmail = payload;
            lastSourceFile = hasFile ? fileInput.files[0] : null;
            lastSourceText = hasFile ? "" : rawText;
            hideBanner(saveCaseFeedback);
            renderResult(payload);
        } catch (err) {
            showError(`Request failed: ${err.message}`);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Parse Email";
        }
    });

    const initialDataEl = document.getElementById("initial-result-data");
    let lastParsedEmail = null;
    let lastSourceFile = null;
    let lastSourceText = "";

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

    let currentCasesPage = 1;
    let currentCasesTotalPages = 0;
    let activeCaseRecord = null;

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

    function formatUtcShort(iso) {
        if (!iso) return "—";
        return String(iso).replace("T", " ").replace("+00:00", "Z").slice(0, 19) + " UTC";
    }

    const saveCaseBtn = document.getElementById("save-case-btn");
    const saveCaseTitle = document.getElementById("save-case-title");
    const saveCasePriority = document.getElementById("save-case-priority");
    const saveCaseActor = document.getElementById("save-case-actor");
    const saveCaseFeedback = document.getElementById("save-case-feedback");

    const caseSearchInput = document.getElementById("case-search-input");
    const caseStatusFilter = document.getElementById("case-status-filter");
    const caseArchivedFilter = document.getElementById("case-archived-filter");
    const caseSearchBtn = document.getElementById("case-search-btn");
    const refreshCasesBtn = document.getElementById("refresh-cases-btn");
    const casesErrorBanner = document.getElementById("cases-error-banner");
    const casesTableBody = document.getElementById("cases-table-body");
    const casesPaginationInfo = document.getElementById("cases-pagination-info");
    const casesPrevBtn = document.getElementById("cases-prev-btn");
    const casesNextBtn = document.getElementById("cases-next-btn");

    const caseDetailSection = document.getElementById("case-detail-section");
    const caseDetailTitle = document.getElementById("case-detail-title");
    const caseDetailRef = document.getElementById("case-detail-ref");
    const caseDetailFeedback = document.getElementById("case-detail-feedback");
    const caseDetailMeta = document.getElementById("case-detail-meta");
    const caseLoadParsedBtn = document.getElementById("case-load-parsed-btn");
    const caseArchiveBtn = document.getElementById("case-archive-btn");
    const caseRestoreBtn = document.getElementById("case-restore-btn");
    const caseDetailCloseBtn = document.getElementById("case-detail-close-btn");
    const caseStatusSelect = document.getElementById("case-status-select");
    const caseStatusUpdateBtn = document.getElementById("case-status-update-btn");
    const casePrioritySelect = document.getElementById("case-priority-select");
    const casePriorityUpdateBtn = document.getElementById("case-priority-update-btn");
    const caseActionActor = document.getElementById("case-action-actor");
    const caseFindingsList = document.getElementById("case-findings-list");
    const caseAuthSummary = document.getElementById("case-auth-summary");
    const caseIocsList = document.getElementById("case-iocs-list");
    const caseNotesList = document.getElementById("case-notes-list");
    const caseNoteForm = document.getElementById("case-note-form");
    const noteAuthorInput = document.getElementById("note-author-input");
    const noteBodyInput = document.getElementById("note-body-input");
    const caseActivityBody = document.getElementById("case-activity-body");

    async function loadCases(page = 1) {
        if (!casesTableBody) return;
        hideBanner(casesErrorBanner);
        currentCasesPage = page;

        const params = new URLSearchParams();
        params.set("page", String(page));
        const q = caseSearchInput ? caseSearchInput.value.trim() : "";
        if (q) params.set("q", q);
        const status = caseStatusFilter ? caseStatusFilter.value : "";
        if (status) params.set("status", status);
        const archived = caseArchivedFilter ? caseArchivedFilter.value : "false";
        params.set("archived", archived);

        try {
            const res = await fetch(`/api/cases?${params.toString()}`);
            const data = await res.json();
            if (!res.ok) {
                showBanner(casesErrorBanner, data.error || "Failed to load cases.", true);
                return;
            }
            renderCasesTable(data);
        } catch (err) {
            showBanner(casesErrorBanner, `Failed to load cases: ${err.message}`, true);
        }
    }

    function renderCasesTable(data) {
        casesTableBody.replaceChildren();
        const items = data.items || [];
        currentCasesTotalPages = data.total_pages || 0;

        if (items.length === 0) {
            const tr = document.createElement("tr");
            const td = makeEl("td", "meta-note", "No matching cases found.");
            td.colSpan = 7;
            tr.appendChild(td);
            casesTableBody.appendChild(tr);
        } else {
            for (const item of items) {
                const tr = document.createElement("tr");
                tr.appendChild(makeEl("td", "mono", item.case_reference));
                tr.appendChild(makeEl("td", "", escapeText(item.subject || item.title)));
                tr.appendChild(makeEl("td", "mono", escapeText(item.sender)));

                const pTd = document.createElement("td");
                pTd.appendChild(
                    makeEl("span", `badge ${PRIORITY_BADGE_MAP[item.priority] || "badge-muted"}`, item.priority)
                );
                tr.appendChild(pTd);

                tr.appendChild(makeEl("td", "mono", formatUtcShort(item.created_at)));

                const sTd = document.createElement("td");
                sTd.appendChild(
                    makeEl("span", `badge ${STATUS_BADGE_MAP[item.status] || "badge-muted"}`, item.status)
                );
                if (item.is_archived) {
                    sTd.appendChild(document.createTextNode(" "));
                    sTd.appendChild(makeEl("span", "badge badge-muted", "ARCHIVED"));
                }
                tr.appendChild(sTd);

                const actTd = document.createElement("td");
                const openBtn = makeEl("button", "btn btn-secondary btn-sm", "Open");
                openBtn.type = "button";
                openBtn.addEventListener("click", () => openCaseDetail(item.id));
                actTd.appendChild(openBtn);
                tr.appendChild(actTd);

                casesTableBody.appendChild(tr);
            }
        }

        const total = data.total || 0;
        const page = data.page || 1;
        casesPaginationInfo.textContent = total === 0
            ? "0 cases"
            : `Page ${page} of ${Math.max(currentCasesTotalPages, 1)} (${total} total)`;
        casesPrevBtn.disabled = page <= 1;
        casesNextBtn.disabled = page >= currentCasesTotalPages;
    }

    function renderCaseDetail(record) {
        activeCaseRecord = record;
        caseDetailTitle.textContent = record.title || "Case Detail";
        caseDetailRef.textContent = record.is_archived
            ? `${record.case_reference} (ARCHIVED)`
            : record.case_reference;

        caseDetailMeta.replaceChildren();
        const items = [
            ["Status", record.status],
            ["Priority", record.priority],
            ["Subject", escapeText(record.subject)],
            ["Sender", escapeText(record.sender)],
            ["Recipient", escapeText(record.recipient)],
            ["Message-ID", escapeText(record.message_id)],
            ["Raw SHA-256", escapeText(record.raw_sha256)],
            ["Risk Score", record.risk_score !== null && record.risk_score !== undefined ? String(record.risk_score) : "Pending (Module 11)"],
            ["Threat Class", record.threat_class || "Pending (Module 11)"],
            ["Created (UTC)", formatUtcShort(record.created_at)],
            ["Updated (UTC)", formatUtcShort(record.updated_at)],
            ["Archived (UTC)", record.archived_at ? formatUtcShort(record.archived_at) : "Active"]
        ];
        for (const [k, v] of items) {
            const box = makeEl("div", "kv-item");
            box.appendChild(makeEl("div", "kv-key", k));
            box.appendChild(makeEl("div", "kv-val mono", v));
            caseDetailMeta.appendChild(box);
        }

        caseStatusSelect.replaceChildren();
        const nextStatuses = ALLOWED_TRANSITIONS[record.status] || [];
        for (const st of nextStatuses) {
            const opt = document.createElement("option");
            opt.value = st;
            opt.textContent = st;
            caseStatusSelect.appendChild(opt);
        }
        caseStatusUpdateBtn.disabled = nextStatuses.length === 0;
        casePrioritySelect.value = record.priority;

        caseArchiveBtn.classList.toggle("hidden", record.is_archived);
        caseRestoreBtn.classList.toggle("hidden", !record.is_archived);
        caseDetailSection.classList.remove("hidden");
    }

    async function loadCaseSubresources(caseId) {
        try {
            const [findingsRes, iocsRes, notesRes, activityRes, authRes] = await Promise.all([
                fetch(`/api/cases/${caseId}/findings`),
                fetch(`/api/cases/${caseId}/iocs`),
                fetch(`/api/cases/${caseId}/notes`),
                fetch(`/api/cases/${caseId}/activity`),
                fetch(`/api/cases/${caseId}/auth`)
            ]);
            const [findings, iocs, notes, activity, authPayload] = await Promise.all([
                findingsRes.json(),
                iocsRes.json(),
                notesRes.json(),
                activityRes.json(),
                authRes.json()
            ]);

            if (caseAuthSummary) {
                caseAuthSummary.replaceChildren();
                const auth = authPayload && authPayload.authentication;
                if (auth) {
                    if (activeCaseRecord && activeCaseRecord.parsed_email) {
                        activeCaseRecord.parsed_email.email_auth = auth;
                    }
                    const items = [
                        [`SPF: ${String((auth.spf && auth.spf.reported_result) || "missing").toUpperCase()}`, authBadgeClass(auth.spf && auth.spf.reported_result)],
                        [`DKIM: ${String((auth.dkim && auth.dkim.reported_result) || "missing").toUpperCase()}`, authBadgeClass(auth.dkim && auth.dkim.reported_result)],
                        [`DMARC: ${String((auth.dmarc && auth.dmarc.reported_result) || "missing").toUpperCase()}`, authBadgeClass(auth.dmarc && auth.dmarc.reported_result)],
                        [`Alignment: ${String(auth.domain_alignment || "missing").toUpperCase()}`, authBadgeClass(auth.domain_alignment)],
                        [`Mode: ${auth.analysis_mode || "offline"} (${auth.independent_verification ? "verified" : "not verified"})`, "badge-info"]
                    ];
                    for (const [label, cls] of items) {
                        caseAuthSummary.appendChild(makeEl("span", `badge ${cls}`, label));
                    }
                } else {
                    caseAuthSummary.appendChild(makeEl("span", "meta-note", "Authentication analysis unavailable."));
                }
            }

            caseFindingsList.replaceChildren();
            const fItems = findings.items || [];
            if (fItems.length === 0) {
                caseFindingsList.appendChild(makeEl("span", "meta-note", "No findings recorded for this case."));
            } else {
                for (const f of fItems) {
                    const cls = f.severity === "HIGH" || f.severity === "CRITICAL"
                        ? "badge-danger"
                        : (f.severity === "MEDIUM" ? "badge-warn" : "badge-info");
                    caseFindingsList.appendChild(
                        makeEl("span", `badge ${cls}`, `[${f.source_module}/${f.severity}] ${f.title}`)
                    );
                }
            }

            caseIocsList.replaceChildren();
            const iItems = iocs.items || [];
            if (iItems.length === 0) {
                caseIocsList.appendChild(makeEl("p", "meta-note", "No IOCs associated yet (IOC extraction arrives in later modules)."));
            } else {
                const table = makeEl("table", "data-table");
                const thead = document.createElement("thead");
                const hr = document.createElement("tr");
                for (const h of ["Type", "Value", "Source", "Last Seen"]) {
                    hr.appendChild(makeEl("th", "", h));
                }
                thead.appendChild(hr);
                table.appendChild(thead);
                const tbody = document.createElement("tbody");
                for (const ioc of iItems) {
                    const tr = document.createElement("tr");
                    tr.appendChild(makeEl("td", "", ioc.indicator_type));
                    tr.appendChild(makeEl("td", "mono", ioc.indicator_value));
                    tr.appendChild(makeEl("td", "", ioc.source));
                    tr.appendChild(makeEl("td", "mono", formatUtcShort(ioc.last_seen_at)));
                    tbody.appendChild(tr);
                }
                table.appendChild(tbody);
                caseIocsList.appendChild(table);
            }

            caseNotesList.replaceChildren();
            const nItems = notes.items || [];
            if (nItems.length === 0) {
                caseNotesList.appendChild(makeEl("p", "meta-note", "No analyst notes yet."));
            } else {
                for (const n of nItems) {
                    const card = makeEl("div", "note-item");
                    const meta = makeEl("div", "note-meta");
                    meta.appendChild(makeEl("span", "", n.author));
                    meta.appendChild(makeEl("span", "mono", formatUtcShort(n.created_at)));
                    card.appendChild(meta);
                    card.appendChild(makeEl("div", "note-text", n.note));
                    caseNotesList.appendChild(card);
                }
            }

            caseActivityBody.replaceChildren();
            const aItems = activity.items || [];
            for (const act of aItems) {
                const tr = document.createElement("tr");
                tr.appendChild(makeEl("td", "mono", formatUtcShort(act.created_at)));
                tr.appendChild(makeEl("td", "mono", act.action));
                tr.appendChild(makeEl("td", "mono", escapeText(act.previous_value)));
                tr.appendChild(makeEl("td", "mono", escapeText(act.new_value)));
                tr.appendChild(makeEl("td", "", escapeText(act.actor)));
                caseActivityBody.appendChild(tr);
            }
        } catch (err) {
            showBanner(caseDetailFeedback, `Failed to load case details: ${err.message}`, true);
        }
    }

    async function openCaseDetail(caseId) {
        hideBanner(caseDetailFeedback);
        try {
            const res = await fetch(`/api/cases/${caseId}`);
            const data = await res.json();
            if (!res.ok) {
                showBanner(casesErrorBanner, data.error || "Unable to load case.", true);
                return;
            }
            renderCaseDetail(data);
            await loadCaseSubresources(caseId);
            caseDetailSection.scrollIntoView({ behavior: "smooth" });
        } catch (err) {
            showBanner(casesErrorBanner, `Failed to open case: ${err.message}`, true);
        }
    }

    if (saveCaseBtn) {
        saveCaseBtn.addEventListener("click", async () => {
            hideBanner(saveCaseFeedback);
            const title = saveCaseTitle ? saveCaseTitle.value.trim() : "";
            const priority = saveCasePriority ? saveCasePriority.value : "MEDIUM";
            const actor = saveCaseActor ? saveCaseActor.value.trim() : "";

            saveCaseBtn.disabled = true;
            saveCaseBtn.textContent = "Saving...";
            try {
                let res;
                if (lastSourceFile) {
                    const formData = new FormData();
                    formData.append("file", lastSourceFile);
                    if (title) formData.append("title", title);
                    if (priority) formData.append("priority", priority);
                    if (actor) formData.append("actor", actor);
                    res = await fetch("/api/cases", { method: "POST", body: formData });
                } else if (lastSourceText && lastSourceText.trim()) {
                    res = await fetch("/api/cases", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            raw_email: lastSourceText,
                            title: title || null,
                            priority,
                            actor: actor || null
                        })
                    });
                } else {
                    showBanner(
                        saveCaseFeedback,
                        "Re-upload the .eml file or paste the raw email source before saving as a case.",
                        true
                    );
                    return;
                }

                const payload = await res.json();
                if (!res.ok) {
                    showBanner(saveCaseFeedback, payload.error || "Failed to save case.", true);
                    return;
                }
                showBanner(saveCaseFeedback, `Saved as case ${payload.case_reference}.`, false);
                if (saveCaseTitle) saveCaseTitle.value = "";
                await loadCases(1);
                renderCaseDetail(payload);
                await loadCaseSubresources(payload.id);
            } catch (err) {
                showBanner(saveCaseFeedback, `Save failed: ${err.message}`, true);
            } finally {
                saveCaseBtn.disabled = false;
                saveCaseBtn.textContent = "Save as Case";
            }
        });
    }

    if (caseSearchBtn) caseSearchBtn.addEventListener("click", () => loadCases(1));
    if (refreshCasesBtn) refreshCasesBtn.addEventListener("click", () => loadCases(currentCasesPage));
    if (caseStatusFilter) caseStatusFilter.addEventListener("change", () => loadCases(1));
    if (caseArchivedFilter) caseArchivedFilter.addEventListener("change", () => loadCases(1));
    if (caseSearchInput) {
        caseSearchInput.addEventListener("keydown", (e) => {
            if (e.key === "Enter") {
                e.preventDefault();
                loadCases(1);
            }
        });
    }
    if (casesPrevBtn) {
        casesPrevBtn.addEventListener("click", () => {
            if (currentCasesPage > 1) loadCases(currentCasesPage - 1);
        });
    }
    if (casesNextBtn) {
        casesNextBtn.addEventListener("click", () => {
            if (currentCasesPage < currentCasesTotalPages) loadCases(currentCasesPage + 1);
        });
    }
    if (caseDetailCloseBtn) {
        caseDetailCloseBtn.addEventListener("click", () => {
            caseDetailSection.classList.add("hidden");
            activeCaseRecord = null;
        });
    }
    if (caseLoadParsedBtn) {
        caseLoadParsedBtn.addEventListener("click", () => {
            if (activeCaseRecord && activeCaseRecord.parsed_email) {
                renderResult(activeCaseRecord.parsed_email);
                resultsSection.scrollIntoView({ behavior: "smooth" });
            }
        });
    }
    if (caseStatusUpdateBtn) {
        caseStatusUpdateBtn.addEventListener("click", async () => {
            if (!activeCaseRecord) return;
            hideBanner(caseDetailFeedback);
            const res = await fetch(`/api/cases/${activeCaseRecord.id}/status`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    status: caseStatusSelect.value,
                    actor: caseActionActor.value.trim() || null
                })
            });
            const data = await res.json();
            if (!res.ok) {
                showBanner(caseDetailFeedback, data.error || "Failed to update status.", true);
                return;
            }
            renderCaseDetail(data);
            await loadCaseSubresources(data.id);
            await loadCases(currentCasesPage);
            showBanner(caseDetailFeedback, `Status updated to ${data.status}.`, false);
        });
    }
    if (casePriorityUpdateBtn) {
        casePriorityUpdateBtn.addEventListener("click", async () => {
            if (!activeCaseRecord) return;
            hideBanner(caseDetailFeedback);
            const res = await fetch(`/api/cases/${activeCaseRecord.id}`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    priority: casePrioritySelect.value,
                    actor: caseActionActor.value.trim() || null
                })
            });
            const data = await res.json();
            if (!res.ok) {
                showBanner(caseDetailFeedback, data.error || "Failed to update priority.", true);
                return;
            }
            renderCaseDetail(data);
            await loadCaseSubresources(data.id);
            await loadCases(currentCasesPage);
            showBanner(caseDetailFeedback, `Priority updated to ${data.priority}.`, false);
        });
    }
    if (caseArchiveBtn) {
        caseArchiveBtn.addEventListener("click", async () => {
            if (!activeCaseRecord) return;
            hideBanner(caseDetailFeedback);
            const res = await fetch(`/api/cases/${activeCaseRecord.id}/archive`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ actor: caseActionActor.value.trim() || null })
            });
            const data = await res.json();
            if (!res.ok) {
                showBanner(caseDetailFeedback, data.error || "Failed to archive case.", true);
                return;
            }
            renderCaseDetail(data);
            await loadCaseSubresources(data.id);
            await loadCases(currentCasesPage);
            showBanner(caseDetailFeedback, `Case ${data.case_reference} archived.`, false);
        });
    }
    if (caseRestoreBtn) {
        caseRestoreBtn.addEventListener("click", async () => {
            if (!activeCaseRecord) return;
            hideBanner(caseDetailFeedback);
            const res = await fetch(`/api/cases/${activeCaseRecord.id}/restore`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ actor: caseActionActor.value.trim() || null })
            });
            const data = await res.json();
            if (!res.ok) {
                showBanner(caseDetailFeedback, data.error || "Failed to restore case.", true);
                return;
            }
            renderCaseDetail(data);
            await loadCaseSubresources(data.id);
            await loadCases(currentCasesPage);
            showBanner(caseDetailFeedback, `Case ${data.case_reference} restored.`, false);
        });
    }
    if (caseNoteForm) {
        caseNoteForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            if (!activeCaseRecord) return;
            hideBanner(caseDetailFeedback);
            const noteText = noteBodyInput.value.trim();
            if (!noteText) {
                showBanner(caseDetailFeedback, "Note text cannot be empty.", true);
                return;
            }
            const res = await fetch(`/api/cases/${activeCaseRecord.id}/notes`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    note: noteText,
                    author: noteAuthorInput.value.trim() || null
                })
            });
            const data = await res.json();
            if (!res.ok) {
                showBanner(caseDetailFeedback, data.error || "Failed to add note.", true);
                return;
            }
            noteBodyInput.value = "";
            await loadCaseSubresources(activeCaseRecord.id);
            showBanner(caseDetailFeedback, "Analyst note added.", false);
        });
    }

    if (initialDataEl) {
        try {
            lastParsedEmail = JSON.parse(initialDataEl.textContent);
            lastSourceText = rawEmailTextarea ? rawEmailTextarea.value : "";
            renderResult(lastParsedEmail);
        } catch (_) {
            // ignore malformed bootstrap JSON
        }
    }

    checkHealth();
    loadCases(1);

    // ------------------------------------------------------------------
    // Module 04: MBOX Batch Import & Synthetic Sample Library
    // ------------------------------------------------------------------
    const mboxForm = document.getElementById("mbox-import-form");
    const mboxFileInput = document.getElementById("mbox-file-input");
    const mboxMaxMessages = document.getElementById("mbox-max-messages");
    const mboxPriority = document.getElementById("mbox-priority");
    const mboxActor = document.getElementById("mbox-actor");
    const mboxSaveCases = document.getElementById("mbox-save-cases");
    const mboxSkipDuplicates = document.getElementById("mbox-skip-duplicates");
    const mboxImportBtn = document.getElementById("mbox-import-btn");

    const sampleCategoryFilter = document.getElementById("sample-category-filter");
    const sampleSelect = document.getElementById("sample-select");
    const sampleDescription = document.getElementById("sample-description");
    const sampleObservations = document.getElementById("sample-observations");
    const sampleSaveCases = document.getElementById("sample-save-cases");
    const sampleImportBtn = document.getElementById("sample-import-btn");

    const ingestionErrorBanner = document.getElementById("ingestion-error-banner");
    const ingestionStatusBanner = document.getElementById("ingestion-status-banner");
    const batchResultsPanel = document.getElementById("batch-results-panel");
    const batchResultsHeading = document.getElementById("batch-results-heading");
    const batchResultsMeta = document.getElementById("batch-results-meta");
    const batchSummaryGrid = document.getElementById("batch-summary-grid");
    const batchWarningsList = document.getElementById("batch-warnings-list");
    const batchItemsBody = document.getElementById("batch-items-body");

    let loadedSamples = [];

    function renderSampleDetails() {
        if (!sampleSelect || !sampleDescription || !sampleObservations) return;
        const selectedId = sampleSelect.value;
        const sample = loadedSamples.find((s) => s.id === selectedId);
        sampleObservations.replaceChildren();
        if (!sample) {
            sampleDescription.textContent = "Select a synthetic fixture to view its description.";
            return;
        }
        sampleDescription.textContent = `[${sample.category} · ${sample.source_type} · ${sample.level}] ${sample.description}`;
        for (const obs of sample.expected_observations || []) {
            sampleObservations.appendChild(makeEl("span", "badge badge-info", obs));
        }
    }

    async function loadSamples(category = "") {
        if (!sampleSelect) return;
        const params = new URLSearchParams();
        if (category) params.set("category", category);
        const query = params.toString() ? `?${params.toString()}` : "";
        try {
            const res = await fetch(`/api/samples${query}`);
            const data = await res.json();
            if (!res.ok) {
                showBanner(ingestionErrorBanner, data.error || "Failed to load samples.", true);
                return;
            }
            loadedSamples = data.items || [];
            sampleSelect.replaceChildren();
            if (loadedSamples.length === 0) {
                const opt = document.createElement("option");
                opt.value = "";
                opt.textContent = "No samples available";
                sampleSelect.appendChild(opt);
            } else {
                for (const s of loadedSamples) {
                    const opt = document.createElement("option");
                    opt.value = s.id;
                    opt.textContent = `${s.name} (${s.category})`;
                    sampleSelect.appendChild(opt);
                }
            }
            renderSampleDetails();
        } catch (err) {
            showBanner(ingestionErrorBanner, `Failed to load samples: ${err.message}`, true);
        }
    }

    function renderBatchResult(batch) {
        if (!batchResultsPanel) return;
        batchResultsHeading.textContent = `Batch ${batch.batch_id} — ${batch.source_name}`;
        batchResultsMeta.textContent =
            `${batch.source_type} · ${batch.duration_ms} ms` +
            (batch.truncated ? " · TRUNCATED" : "");

        batchSummaryGrid.replaceChildren();
        const stats = [
            ["Discovered", batch.total_discovered ?? "—"],
            ["Processed", batch.processed_count],
            ["Parsed", batch.parsed_count],
            ["Persisted", batch.persisted_count],
            ["Failed", batch.failed_count],
            ["Skipped", batch.skipped_count],
            ["Duplicates", batch.duplicate_count]
        ];
        for (const [label, value] of stats) {
            const card = makeEl("div", "stat-card");
            card.appendChild(makeEl("div", "stat-label", label));
            card.appendChild(makeEl("div", "stat-value", String(value)));
            batchSummaryGrid.appendChild(card);
        }

        batchWarningsList.replaceChildren();
        for (const w of batch.warnings || []) {
            batchWarningsList.appendChild(makeEl("span", "badge badge-warn", w));
        }

        batchItemsBody.replaceChildren();
        for (const item of batch.items || []) {
            const tr = document.createElement("tr");
            tr.appendChild(makeEl("td", "", String(item.index)));
            tr.appendChild(makeEl("td", "", escapeText(item.subject)));
            tr.appendChild(makeEl("td", "mono", escapeText(item.sender)));
            tr.appendChild(
                makeEl("td", "mono", item.raw_sha256 ? item.raw_sha256.slice(0, 12) + "…" : "—")
            );

            const statusTd = document.createElement("td");
            const sCls = item.status === "PARSED"
                ? "badge-ok"
                : (item.status === "SKIPPED" ? "badge-warn" : "badge-danger");
            statusTd.appendChild(makeEl("span", `badge ${sCls}`, item.status));
            if (item.duplicate && item.duplicate.is_duplicate) {
                statusTd.appendChild(document.createTextNode(" "));
                statusTd.appendChild(makeEl("span", "badge badge-warn", "DUP"));
            }
            tr.appendChild(statusTd);

            const caseTd = document.createElement("td");
            if (item.persisted && item.case_id && item.case_reference) {
                const btn = makeEl("button", "link-btn mono", item.case_reference);
                btn.type = "button";
                btn.addEventListener("click", () => openCaseDetail(item.case_id));
                caseTd.appendChild(btn);
            } else {
                caseTd.textContent = "—";
            }
            tr.appendChild(caseTd);

            const notesTd = document.createElement("td");
            const details = [];
            if (item.error) details.push(item.error);
            for (const w of item.warnings || []) details.push(w);
            notesTd.textContent = details.length ? details.join(" | ") : "OK";
            tr.appendChild(notesTd);

            batchItemsBody.appendChild(tr);
        }

        batchResultsPanel.classList.remove("hidden");

        // If single item contains full parsed_email, display it in the inspector
        if (batch.items && batch.items.length === 1 && batch.items[0].parsed_email) {
            lastParsedEmail = batch.items[0].parsed_email;
            renderResult(batch.items[0].parsed_email);
        }
    }

    if (mboxForm) {
        mboxForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            hideBanner(ingestionErrorBanner);
            hideBanner(ingestionStatusBanner);

            const file = mboxFileInput && mboxFileInput.files && mboxFileInput.files[0];
            if (!file) {
                showBanner(ingestionErrorBanner, "Please select an .mbox or .mbx file.", true);
                return;
            }

            const formData = new FormData();
            formData.append("file", file);
            formData.append("save_as_case", mboxSaveCases.checked ? "true" : "false");
            formData.append("skip_duplicates", mboxSkipDuplicates.checked ? "true" : "false");
            formData.append("priority", mboxPriority.value || "MEDIUM");
            if (mboxActor.value.trim()) formData.append("actor", mboxActor.value.trim());
            if (mboxMaxMessages.value.trim()) formData.append("max_messages", mboxMaxMessages.value.trim());

            mboxImportBtn.disabled = true;
            mboxImportBtn.textContent = "Importing...";
            try {
                const res = await fetch("/api/ingestion/mbox", { method: "POST", body: formData });
                const data = await res.json();
                if (!res.ok) {
                    showBanner(ingestionErrorBanner, data.error || "MBOX import failed.", true);
                    return;
                }
                renderBatchResult(data);
                showBanner(
                    ingestionStatusBanner,
                    `MBOX imported: ${data.parsed_count} parsed, ${data.persisted_count} saved, ${data.failed_count} failed, ${data.skipped_count} skipped.`,
                    false
                );
                if (data.persisted_count > 0) await loadCases(1);
            } catch (err) {
                showBanner(ingestionErrorBanner, `MBOX import failed: ${err.message}`, true);
            } finally {
                mboxImportBtn.disabled = false;
                mboxImportBtn.textContent = "Import MBOX";
            }
        });
    }

    if (sampleCategoryFilter) {
        sampleCategoryFilter.addEventListener("change", () => loadSamples(sampleCategoryFilter.value));
    }
    if (sampleSelect) {
        sampleSelect.addEventListener("change", renderSampleDetails);
    }
    if (sampleImportBtn) {
        sampleImportBtn.addEventListener("click", async () => {
            hideBanner(ingestionErrorBanner);
            hideBanner(ingestionStatusBanner);
            const sampleId = sampleSelect ? sampleSelect.value : "";
            if (!sampleId) {
                showBanner(ingestionErrorBanner, "Please select a synthetic sample.", true);
                return;
            }
            sampleImportBtn.disabled = true;
            sampleImportBtn.textContent = "Importing...";
            try {
                const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}/ingest`, {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        save_as_case: sampleSaveCases ? sampleSaveCases.checked : false
                    })
                });
                const data = await res.json();
                if (!res.ok) {
                    showBanner(ingestionErrorBanner, data.error || "Sample import failed.", true);
                    return;
                }
                renderBatchResult(data);
                showBanner(
                    ingestionStatusBanner,
                    `Sample '${sampleId}' imported (${data.parsed_count} parsed, ${data.persisted_count} saved).`,
                    false
                );
                if (data.persisted_count > 0) await loadCases(1);
            } catch (err) {
                showBanner(ingestionErrorBanner, `Sample import failed: ${err.message}`, true);
            } finally {
                sampleImportBtn.disabled = false;
                sampleImportBtn.textContent = "Import Sample";
            }
        });
    }

    loadSamples("");
})();
