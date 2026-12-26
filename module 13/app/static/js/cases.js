(function () {
    const UI = window.PhishTriageUI;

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
    const caseOpenParserLink = document.getElementById("case-open-parser-link");
    const caseOpenAuthLink = document.getElementById("case-open-auth-link");
    const caseOpenUrlsLink = document.getElementById("case-open-urls-link");
    const caseOpenAttachmentsLink = document.getElementById("case-open-attachments-link");
    const caseOpenYaraLink = document.getElementById("case-open-yara-link");
    const caseOpenRulesLink = document.getElementById("case-open-rules-link");
    const caseOpenScoringLink = document.getElementById("case-open-scoring-link");
    const caseOpenEscalationLink = document.getElementById("case-open-escalation-link");
    const caseOpenDashboardLink = document.getElementById("case-open-dashboard-link");
    const caseExportMdLink = document.getElementById("case-export-md-link");
    const caseExportJsonLink = document.getElementById("case-export-json-link");
    const caseExportHtmlLink = document.getElementById("case-export-html-link");
    const caseRescoreBtn = document.getElementById("case-rescore-btn");
    const caseScoreSummary = document.getElementById("case-score-summary");
    const caseEscalateBtn = document.getElementById("case-escalate-btn");
    const caseEscalationSummary = document.getElementById("case-escalation-summary");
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
    const caseUrlSummary = document.getElementById("case-url-summary");
    const caseAttachmentsSummary = document.getElementById("case-attachments-summary");
    const caseYaraSummary = document.getElementById("case-yara-summary");
    const caseRulesSummary = document.getElementById("case-rules-summary");
    const caseIocsSummary = document.getElementById("case-iocs-summary");
    const caseIocsList = document.getElementById("case-iocs-list");
    const caseCorrelationsSummary = document.getElementById("case-correlations-summary");
    const caseCorrelationsList = document.getElementById("case-correlations-list");
    const caseNotesList = document.getElementById("case-notes-list");
    const caseNoteForm = document.getElementById("case-note-form");
    const noteAuthorInput = document.getElementById("note-author-input");
    const noteBodyInput = document.getElementById("note-body-input");
    const caseActivityBody = document.getElementById("case-activity-body");

    let currentCasesPage = 1;
    let currentCasesTotalPages = 0;
    let activeCaseRecord = null;

    async function loadCases(page = 1) {
        UI.hideBanner(casesErrorBanner);
        currentCasesPage = page;

        const params = new URLSearchParams();
        params.set("page", String(page));
        const q = caseSearchInput.value.trim();
        if (q) params.set("q", q);
        if (caseStatusFilter.value) params.set("status", caseStatusFilter.value);
        params.set("archived", caseArchivedFilter.value || "false");

        try {
            const res = await fetch(`/api/cases?${params.toString()}`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(casesErrorBanner, data.error || "Failed to load cases.", true);
                return;
            }
            renderCasesTable(data);
        } catch (err) {
            UI.showBanner(casesErrorBanner, `Failed to load cases: ${err.message}`, true);
        }
    }

    function renderCasesTable(data) {
        casesTableBody.replaceChildren();
        const items = data.items || [];
        currentCasesTotalPages = data.total_pages || 0;

        if (items.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No matching cases found.");
            td.colSpan = 7;
            tr.appendChild(td);
            casesTableBody.appendChild(tr);
        } else {
            for (const item of items) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "mono", item.case_reference));
                tr.appendChild(UI.makeEl("td", "", UI.escapeText(item.subject || item.title)));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(item.sender)));

                const pTd = document.createElement("td");
                pTd.appendChild(
                    UI.makeEl("span", `badge ${UI.PRIORITY_BADGE_MAP[item.priority] || "badge-muted"}`, item.priority)
                );
                tr.appendChild(pTd);

                tr.appendChild(UI.makeEl("td", "mono", UI.formatUtcShort(item.created_at)));

                const sTd = document.createElement("td");
                sTd.appendChild(
                    UI.makeEl("span", `badge ${UI.STATUS_BADGE_MAP[item.status] || "badge-muted"}`, item.status)
                );
                if (item.is_archived) {
                    sTd.appendChild(document.createTextNode(" "));
                    sTd.appendChild(UI.makeEl("span", "badge badge-muted", "ARCHIVED"));
                }
                tr.appendChild(sTd);

                const actTd = document.createElement("td");
                const openBtn = UI.makeEl("button", "btn btn-secondary btn-sm", "Open");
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

        if (caseOpenParserLink) caseOpenParserLink.href = `/workbench?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenAuthLink) caseOpenAuthLink.href = `/auth?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenUrlsLink) caseOpenUrlsLink.href = `/urls?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenAttachmentsLink) caseOpenAttachmentsLink.href = `/attachments?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenYaraLink) caseOpenYaraLink.href = `/yara?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenRulesLink) caseOpenRulesLink.href = `/rules?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenScoringLink) caseOpenScoringLink.href = `/scoring?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenEscalationLink) caseOpenEscalationLink.href = `/escalation?case_id=${encodeURIComponent(record.id)}`;
        if (caseOpenDashboardLink) caseOpenDashboardLink.href = `/dashboard?case_id=${encodeURIComponent(record.id)}`;
        if (caseExportMdLink) caseExportMdLink.href = `/api/cases/${encodeURIComponent(record.id)}/report/markdown?download=1`;
        if (caseExportJsonLink) caseExportJsonLink.href = `/api/cases/${encodeURIComponent(record.id)}/report/json?download=1`;
        if (caseExportHtmlLink) caseExportHtmlLink.href = `/api/cases/${encodeURIComponent(record.id)}/report/html`;

        caseDetailMeta.replaceChildren();
        const items = [
            ["Status", record.status],
            ["Priority", record.priority],
            ["Subject", UI.escapeText(record.subject)],
            ["Sender", UI.escapeText(record.sender)],
            ["Recipient", UI.escapeText(record.recipient)],
            ["Message-ID", UI.escapeText(record.message_id)],
            ["Raw SHA-256", UI.escapeText(record.raw_sha256)],
            ["Risk Score", record.risk_score !== null && record.risk_score !== undefined ? String(record.risk_score) : "Pending (Module 11)"],
            ["Threat Class", record.threat_class || "Pending (Module 11)"],
            ["Created (UTC)", UI.formatUtcShort(record.created_at)],
            ["Updated (UTC)", UI.formatUtcShort(record.updated_at)],
            ["Archived (UTC)", record.archived_at ? UI.formatUtcShort(record.archived_at) : "Active"]
        ];
        for (const [k, v] of items) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val mono", v));
            caseDetailMeta.appendChild(box);
        }

        caseStatusSelect.replaceChildren();
        const nextStatuses = UI.ALLOWED_TRANSITIONS[record.status] || [];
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
            const [findingsRes, iocsRes, corrRes, notesRes, activityRes, authRes, urlsRes, attRes, yaraRes, rulesRes, scoreRes, escRes] = await Promise.all([
                fetch(`/api/cases/${caseId}/findings`),
                fetch(`/api/cases/${caseId}/iocs`),
                fetch(`/api/cases/${caseId}/correlations`),
                fetch(`/api/cases/${caseId}/notes`),
                fetch(`/api/cases/${caseId}/activity`),
                fetch(`/api/cases/${caseId}/auth`),
                fetch(`/api/cases/${caseId}/urls`),
                fetch(`/api/cases/${caseId}/attachments`),
                fetch(`/api/cases/${caseId}/yara`),
                fetch(`/api/cases/${caseId}/rules`),
                fetch(`/api/cases/${caseId}/score`),
                fetch(`/api/cases/${caseId}/escalation`)
            ]);
            const [findings, iocs, correlations, notes, activity, authPayload, urlsPayload, attPayload, yaraPayload, rulesPayload, scorePayload, escPayload] = await Promise.all([
                findingsRes.json(),
                iocsRes.json(),
                corrRes.json(),
                notesRes.json(),
                activityRes.json(),
                authRes.json(),
                urlsRes.json(),
                attRes.json(),
                yaraRes.json(),
                rulesRes.json(),
                scoreRes.json(),
                escRes.json()
            ]);

            caseAuthSummary.replaceChildren();
            const auth = authPayload && authPayload.authentication;
            if (auth) {
                const items = [
                    [`SPF: ${String((auth.spf && auth.spf.reported_result) || "missing").toUpperCase()}`, UI.authBadgeClass(auth.spf && auth.spf.reported_result)],
                    [`DKIM: ${String((auth.dkim && auth.dkim.reported_result) || "missing").toUpperCase()}`, UI.authBadgeClass(auth.dkim && auth.dkim.reported_result)],
                    [`DMARC: ${String((auth.dmarc && auth.dmarc.reported_result) || "missing").toUpperCase()}`, UI.authBadgeClass(auth.dmarc && auth.dmarc.reported_result)],
                    [`Alignment: ${String(auth.domain_alignment || "missing").toUpperCase()}`, UI.authBadgeClass(auth.domain_alignment)],
                    [`Mode: ${auth.analysis_mode || "offline"} (${auth.independent_verification ? "verified" : "not verified"})`, "badge-info"]
                ];
                for (const [label, cls] of items) {
                    caseAuthSummary.appendChild(UI.makeEl("span", `badge ${cls}`, label));
                }
            }

            caseUrlSummary.replaceChildren();
            const urlReport = urlsPayload && urlsPayload.url_analysis;
            if (urlReport) {
                const items = [
                    [`URLs: ${urlReport.unique_url_count ?? 0}`, "badge-info"],
                    [`Suspicious: ${urlReport.suspicious_url_count ?? 0}`, (urlReport.suspicious_url_count || 0) > 0 ? "badge-danger" : "badge-ok"],
                    [`Anchor Mismatches: ${urlReport.anchor_mismatch_count ?? 0}`, (urlReport.anchor_mismatch_count || 0) > 0 ? "badge-danger" : "badge-muted"],
                    [`Unwrapped: ${urlReport.unwrapped_count ?? 0}`, (urlReport.unwrapped_count || 0) > 0 ? "badge-warn" : "badge-muted"],
                    [`Mode: ${urlReport.analysis_mode || "offline"} (0 network calls)`, "badge-info"]
                ];
                for (const [label, cls] of items) {
                    caseUrlSummary.appendChild(UI.makeEl("span", `badge ${cls}`, label));
                }
            }

            if (caseAttachmentsSummary) {
                caseAttachmentsSummary.replaceChildren();
                const attReport = attPayload && attPayload.attachment_inspection;
                if (attReport) {
                    const items = [
                        [`Attachments: ${attReport.attachment_count ?? 0}`, "badge-info"],
                        [`Suspicious: ${attReport.suspicious_count ?? 0}`, (attReport.suspicious_count || 0) > 0 ? "badge-danger" : "badge-ok"],
                        [`Mismatches: ${attReport.mismatch_count ?? 0}`, (attReport.mismatch_count || 0) > 0 ? "badge-warn" : "badge-muted"],
                        [`Double Ext: ${attReport.double_extension_count ?? 0}`, (attReport.double_extension_count || 0) > 0 ? "badge-danger" : "badge-muted"],
                        [`Executed: False · Disk Writes: False`, "badge-info"]
                    ];
                    for (const [label, cls] of items) {
                        caseAttachmentsSummary.appendChild(UI.makeEl("span", `badge ${cls}`, label));
                    }
                }
            }

            if (caseYaraSummary) {
                caseYaraSummary.replaceChildren();
                const yaraReport = yaraPayload && yaraPayload.yara_scan;
                if (yaraReport) {
                    const yaraStatus = String(yaraReport.status || "UNKNOWN").toUpperCase();
                    const yaraStatusCls = yaraStatus === "MATCHED"
                        ? "badge-danger"
                        : (yaraStatus === "NO_MATCH" ? "badge-ok" : "badge-warn");
                    const items = [
                        [`Status: ${yaraStatus}`, yaraStatusCls],
                        [`Backend: ${yaraReport.backend || "unavailable"} ${yaraReport.yara_version || ""}`.trim(), yaraReport.yara_available ? "badge-info" : "badge-danger"],
                        [`Matched Rules: ${yaraReport.matched_rule_count ?? 0}`, (yaraReport.matched_rule_count || 0) > 0 ? "badge-danger" : "badge-ok"],
                        [`Skipped: ${yaraReport.targets_skipped ?? 0}`, (yaraReport.targets_skipped || 0) > 0 ? "badge-muted" : "badge-info"],
                        [`Timeouts: ${yaraReport.targets_timed_out ?? 0}`, (yaraReport.targets_timed_out || 0) > 0 ? "badge-warn" : "badge-muted"]
                    ];
                    for (const [label, cls] of items) {
                        caseYaraSummary.appendChild(UI.makeEl("span", `badge ${cls}`, label));
                    }
                    const persistedYara = (yaraPayload && yaraPayload.persisted_findings) || [];
                    for (const pf of persistedYara) {
                        caseYaraSummary.appendChild(
                            UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(pf.severity)}`, `[${pf.severity}] ${pf.title}`)
                        );
                    }
                }
            }

            if (caseRulesSummary) {
                caseRulesSummary.replaceChildren();
                const ruleEval = rulesPayload && rulesPayload.rule_evaluation;
                if (ruleEval) {
                    const items = [
                        [`Matched: ${ruleEval.rules_matched ?? 0}`, (ruleEval.rules_matched || 0) > 0 ? "badge-danger" : "badge-ok"],
                        [`Evaluated: ${ruleEval.rules_evaluated ?? 0}/${ruleEval.total_rules ?? 0}`, "badge-info"],
                        [`Skipped: ${ruleEval.rules_skipped ?? 0}`, (ruleEval.rules_skipped || 0) > 0 ? "badge-muted" : "badge-info"],
                        [`Indeterminate: ${ruleEval.rules_indeterminate ?? 0}`, (ruleEval.rules_indeterminate || 0) > 0 ? "badge-warn" : "badge-muted"],
                        [`Provenance: ${ruleEval.provenance || "live_evaluation"}`, "badge-muted"]
                    ];
                    for (const [label, cls] of items) {
                        caseRulesSummary.appendChild(UI.makeEl("span", `badge ${cls}`, label));
                    }
                    const persistedRules = (rulesPayload && rulesPayload.persisted_findings) || [];
                    for (const pf of persistedRules) {
                        caseRulesSummary.appendChild(
                            UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(pf.severity)}`, `[${pf.severity}] ${pf.title}`)
                        );
                    }
                }
            }

            if (caseScoreSummary) {
                caseScoreSummary.replaceChildren();
                if (scorePayload && typeof scorePayload.risk_score === "number") {
                    const band = String(scorePayload.risk_band || "Benign");
                    const bandCls = band === "High"
                        ? "badge-danger"
                        : (band === "Suspicious" ? "badge-warn" : (band === "Low" ? "badge-info" : "badge-ok"));
                    caseScoreSummary.appendChild(
                        UI.makeEl("span", `badge ${bandCls}`, `Score: ${scorePayload.risk_score}/100 (${band})`)
                    );
                    caseScoreSummary.appendChild(
                        UI.makeEl("span", "badge badge-info", `Class: ${scorePayload.threat_class_label || scorePayload.threat_class}`)
                    );
                    caseScoreSummary.appendChild(
                        UI.makeEl("span", "badge badge-muted", `Confidence: ${scorePayload.confidence_level} (${scorePayload.confidence_score}%)`)
                    );
                    caseScoreSummary.appendChild(
                        UI.makeEl("span", "badge badge-muted", `Corroboration: ${scorePayload.corroboration_count ?? 0} domain(s)`)
                    );
                }
            }

            if (caseEscalationSummary) {
                caseEscalationSummary.replaceChildren();
                if (escPayload && escPayload.soc_tier) {
                    const tier = String(escPayload.soc_tier);
                    const tierCls = tier === "TIER_3_CSIRT"
                        ? "badge-danger"
                        : (tier === "TIER_2_IR" ? "badge-warn" : (tier === "TIER_1_MONITOR" ? "badge-info" : "badge-ok"));
                    const bp = escPayload.actions_by_priority || {};
                    caseEscalationSummary.appendChild(
                        UI.makeEl("span", `badge ${tierCls}`, escPayload.soc_tier_label || tier)
                    );
                    caseEscalationSummary.appendChild(
                        UI.makeEl("span", "badge badge-info", `Rec: ${escPayload.recommended_case_status} (${escPayload.recommended_case_priority})`)
                    );
                    caseEscalationSummary.appendChild(
                        UI.makeEl("span", (bp.P1 || 0) > 0 ? "badge badge-danger" : "badge badge-muted", `P1: ${bp.P1 ?? 0} · P2: ${bp.P2 ?? 0} · P3: ${bp.P3 ?? 0}`)
                    );
                    caseEscalationSummary.appendChild(
                        UI.makeEl("span", "badge badge-muted", `Targets: ${(escPayload.containment_targets || []).length} (defanged)`)
                    );
                }
            }

            caseFindingsList.replaceChildren();
            const fItems = findings.items || [];
            if (fItems.length === 0) {
                caseFindingsList.appendChild(UI.makeEl("span", "meta-note", "No findings recorded for this case."));
            } else {
                for (const f of fItems) {
                    const cls = f.severity === "HIGH" || f.severity === "CRITICAL"
                        ? "badge-danger"
                        : (f.severity === "MEDIUM" ? "badge-warn" : "badge-info");
                    caseFindingsList.appendChild(
                        UI.makeEl("span", `badge ${cls}`, `[${f.source_module}/${f.severity}] ${f.title}`)
                    );
                }
            }

            if (caseIocsSummary) {
                caseIocsSummary.replaceChildren();
                const sm = iocs.summary || {};
                caseIocsSummary.appendChild(UI.makeEl("span", "badge badge-info", `Unique IOCs: ${sm.total_unique ?? 0}`));
                caseIocsSummary.appendChild(UI.makeEl("span", (sm.shared_across_cases || 0) > 0 ? "badge badge-warn" : "badge badge-muted", `Shared: ${sm.shared_across_cases ?? 0}`));
                caseIocsSummary.appendChild(UI.makeEl("span", (sm.feed_matched || 0) > 0 ? "badge badge-danger" : "badge badge-muted", `Feed Matched: ${sm.feed_matched ?? 0}`));
            }

            caseIocsList.replaceChildren();
            const extractedItems = iocs.extracted_iocs || [];
            const iItems = iocs.items || [];
            if (extractedItems.length === 0 && iItems.length === 0) {
                caseIocsList.appendChild(UI.makeEl("p", "meta-note", "No IOCs indexed for this case yet."));
            } else {
                const table = UI.makeEl("table", "data-table");
                const thead = document.createElement("thead");
                const hr = document.createElement("tr");
                for (const h of ["Type", "Defanged Value", "Classification", "Cases", "Feed", "Sources"]) {
                    hr.appendChild(UI.makeEl("th", "", h));
                }
                thead.appendChild(hr);
                table.appendChild(thead);
                const tbody = document.createElement("tbody");
                for (const ioc of extractedItems) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", ioc.indicator_type));
                    const vTd = UI.makeEl("td", "mono", ioc.display_value);
                    vTd.style.wordBreak = "break-all";
                    tr.appendChild(vTd);
                    tr.appendChild(UI.makeEl("td", "", ioc.classification));
                    tr.appendChild(UI.makeEl("td", "mono", String(ioc.distinct_case_count ?? 1)));
                    tr.appendChild(UI.makeEl("td", "mono", ioc.feed_match_status || "no_match"));
                    tr.appendChild(UI.makeEl("td", "mono", (ioc.source_modules || []).join(", ")));
                    tbody.appendChild(tr);
                }
                for (const legacy of iItems) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", legacy.indicator_type));
                    tr.appendChild(UI.makeEl("td", "mono", legacy.indicator_value));
                    tr.appendChild(UI.makeEl("td", "", "legacy_associated"));
                    tr.appendChild(UI.makeEl("td", "mono", "—"));
                    tr.appendChild(UI.makeEl("td", "mono", "—"));
                    tr.appendChild(UI.makeEl("td", "", legacy.source));
                    tbody.appendChild(tr);
                }
                table.appendChild(tbody);
                caseIocsList.appendChild(table);
            }

            if (caseCorrelationsSummary && caseCorrelationsList) {
                caseCorrelationsSummary.replaceChildren();
                caseCorrelationsList.replaceChildren();
                if (correlations && typeof correlations === "object") {
                    caseCorrelationsSummary.appendChild(
                        UI.makeEl("span", (correlations.related_case_count || 0) > 0 ? "badge badge-warn" : "badge badge-muted", `Related Cases: ${correlations.related_case_count ?? 0}`)
                    );
                    caseCorrelationsSummary.appendChild(
                        UI.makeEl("span", "badge badge-info", `Shared Indicators: ${correlations.shared_indicator_count ?? 0}`)
                    );
                    caseCorrelationsSummary.appendChild(
                        UI.makeEl("span", "badge badge-muted", `Excluded Internal: ${correlations.excluded_internal_count ?? 0}`)
                    );
                    const relCases = correlations.related_cases || [];
                    if (relCases.length === 0) {
                        caseCorrelationsList.appendChild(
                            UI.makeEl("p", "meta-note", "No related cases sharing high-value indicators.")
                        );
                    } else {
                        const table = UI.makeEl("table", "data-table");
                        const thead = document.createElement("thead");
                        const hr = document.createElement("tr");
                        for (const h of ["Case Ref", "Title", "Significance", "Shared", "Explanation"]) {
                            hr.appendChild(UI.makeEl("th", "", h));
                        }
                        thead.appendChild(hr);
                        table.appendChild(thead);
                        const tbody = document.createElement("tbody");
                        for (const rc of relCases) {
                            const tr = document.createElement("tr");
                            const refTd = document.createElement("td", "mono");
                            const refLink = UI.makeEl("a", "mono", rc.case_reference + (rc.is_archived ? " [ARCHIVED]" : ""));
                            refLink.href = `/cases?case_id=${encodeURIComponent(rc.case_id)}`;
                            refTd.appendChild(refLink);
                            tr.appendChild(refTd);
                            tr.appendChild(UI.makeEl("td", "", UI.escapeText(rc.title)));
                            tr.appendChild(UI.makeEl("td", "", rc.max_significance));
                            tr.appendChild(UI.makeEl("td", "mono", String(rc.shared_indicator_count ?? 0)));
                            tr.appendChild(UI.makeEl("td", "meta-note", rc.explanation || ""));
                            tbody.appendChild(tr);
                        }
                        table.appendChild(tbody);
                        caseCorrelationsList.appendChild(table);
                    }
                }
            }

            caseNotesList.replaceChildren();
            const nItems = notes.items || [];
            if (nItems.length === 0) {
                caseNotesList.appendChild(UI.makeEl("p", "meta-note", "No analyst notes yet."));
            } else {
                for (const n of nItems) {
                    const card = UI.makeEl("div", "note-item");
                    const meta = UI.makeEl("div", "note-meta");
                    meta.appendChild(UI.makeEl("span", "", n.author));
                    meta.appendChild(UI.makeEl("span", "mono", UI.formatUtcShort(n.created_at)));
                    card.appendChild(meta);
                    card.appendChild(UI.makeEl("div", "note-text", n.note));
                    caseNotesList.appendChild(card);
                }
            }

            caseActivityBody.replaceChildren();
            for (const act of activity.items || []) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "mono", UI.formatUtcShort(act.created_at)));
                tr.appendChild(UI.makeEl("td", "mono", act.action));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(act.previous_value)));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(act.new_value)));
                tr.appendChild(UI.makeEl("td", "", UI.escapeText(act.actor)));
                caseActivityBody.appendChild(tr);
            }
        } catch (err) {
            UI.showBanner(caseDetailFeedback, `Failed to load case details: ${err.message}`, true);
        }
    }

    async function openCaseDetail(caseId) {
        UI.hideBanner(caseDetailFeedback);
        try {
            const res = await fetch(`/api/cases/${caseId}`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(casesErrorBanner, data.error || "Unable to load case.", true);
                return;
            }
            renderCaseDetail(data);
            await loadCaseSubresources(caseId);
            caseDetailSection.scrollIntoView({ behavior: "smooth" });
        } catch (err) {
            UI.showBanner(casesErrorBanner, `Failed to open case: ${err.message}`, true);
        }
    }

    caseSearchBtn.addEventListener("click", () => loadCases(1));
    refreshCasesBtn.addEventListener("click", () => loadCases(currentCasesPage));
    caseStatusFilter.addEventListener("change", () => loadCases(1));
    caseArchivedFilter.addEventListener("change", () => loadCases(1));
    caseSearchInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            loadCases(1);
        }
    });
    casesPrevBtn.addEventListener("click", () => {
        if (currentCasesPage > 1) loadCases(currentCasesPage - 1);
    });
    casesNextBtn.addEventListener("click", () => {
        if (currentCasesPage < currentCasesTotalPages) loadCases(currentCasesPage + 1);
    });
    caseDetailCloseBtn.addEventListener("click", () => {
        caseDetailSection.classList.add("hidden");
        activeCaseRecord = null;
    });

    caseStatusUpdateBtn.addEventListener("click", async () => {
        if (!activeCaseRecord) return;
        UI.hideBanner(caseDetailFeedback);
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
            UI.showBanner(caseDetailFeedback, data.error || "Failed to update status.", true);
            return;
        }
        renderCaseDetail(data);
        await loadCaseSubresources(data.id);
        await loadCases(currentCasesPage);
        UI.showBanner(caseDetailFeedback, `Status updated to ${data.status}.`, false);
    });

    casePriorityUpdateBtn.addEventListener("click", async () => {
        if (!activeCaseRecord) return;
        UI.hideBanner(caseDetailFeedback);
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
            UI.showBanner(caseDetailFeedback, data.error || "Failed to update priority.", true);
            return;
        }
        renderCaseDetail(data);
        await loadCaseSubresources(data.id);
        await loadCases(currentCasesPage);
        UI.showBanner(caseDetailFeedback, `Priority updated to ${data.priority}.`, false);
    });

    caseArchiveBtn.addEventListener("click", async () => {
        if (!activeCaseRecord) return;
        UI.hideBanner(caseDetailFeedback);
        const res = await fetch(`/api/cases/${activeCaseRecord.id}/archive`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ actor: caseActionActor.value.trim() || null })
        });
        const data = await res.json();
        if (!res.ok) {
            UI.showBanner(caseDetailFeedback, data.error || "Failed to archive case.", true);
            return;
        }
        renderCaseDetail(data);
        await loadCaseSubresources(data.id);
        await loadCases(currentCasesPage);
        UI.showBanner(caseDetailFeedback, `Case ${data.case_reference} archived.`, false);
    });

    caseRestoreBtn.addEventListener("click", async () => {
        if (!activeCaseRecord) return;
        UI.hideBanner(caseDetailFeedback);
        const res = await fetch(`/api/cases/${activeCaseRecord.id}/restore`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ actor: caseActionActor.value.trim() || null })
        });
        const data = await res.json();
        if (!res.ok) {
            UI.showBanner(caseDetailFeedback, data.error || "Failed to restore case.", true);
            return;
        }
        renderCaseDetail(data);
        await loadCaseSubresources(data.id);
        await loadCases(currentCasesPage);
        UI.showBanner(caseDetailFeedback, `Case ${data.case_reference} restored.`, false);
    });

    if (caseRescoreBtn) {
        caseRescoreBtn.addEventListener("click", async () => {
            if (!activeCaseRecord) return;
            UI.hideBanner(caseDetailFeedback);
            const res = await fetch(`/api/cases/${activeCaseRecord.id}/score`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ actor: caseActionActor.value.trim() || null })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(caseDetailFeedback, data.error || "Failed to re-score case.", true);
                return;
            }
            await openCaseDetail(activeCaseRecord.id);
            await loadCases(currentCasesPage);
            if (window.PhishTriageAlerts) {
                window.PhishTriageAlerts.refresh({ autoOpen: false });
            }
            UI.showBanner(caseDetailFeedback, `Case re-scored: ${data.risk_score}/100 (${data.risk_band}).`, false);
        });
    }

    if (caseEscalateBtn) {
        caseEscalateBtn.addEventListener("click", async () => {
            if (!activeCaseRecord) return;
            UI.hideBanner(caseDetailFeedback);
            const res = await fetch(`/api/cases/${activeCaseRecord.id}/escalation`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ actor: caseActionActor.value.trim() || null })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(caseDetailFeedback, data.error || "Failed to refresh escalation plan.", true);
                return;
            }
            await openCaseDetail(activeCaseRecord.id);
            await loadCases(currentCasesPage);
            UI.showBanner(caseDetailFeedback, `Escalation updated: ${data.soc_tier_label}.`, false);
        });
    }

    caseNoteForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!activeCaseRecord) return;
        UI.hideBanner(caseDetailFeedback);
        const noteText = noteBodyInput.value.trim();
        if (!noteText) {
            UI.showBanner(caseDetailFeedback, "Note text cannot be empty.", true);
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
            UI.showBanner(caseDetailFeedback, data.error || "Failed to add note.", true);
            return;
        }
        noteBodyInput.value = "";
        await loadCaseSubresources(activeCaseRecord.id);
        UI.showBanner(caseDetailFeedback, "Analyst note added.", false);
    });

    loadCases(1);

    const params = new URLSearchParams(window.location.search);
    const initialCaseId = params.get("case_id");
    if (initialCaseId) {
        openCaseDetail(initialCaseId);
    }
})();
