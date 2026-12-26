/* Module 13 — Multi-Panel Analyst Dashboard & Report Exports Client
 * Strict safe DOM APIs only (createElement, textContent, replaceChildren).
 */
(function () {
    "use strict";

    const UI = window.PhishTriageUI;

    const kpiStrip = document.getElementById("dash-kpi-strip");
    const refreshBtn = document.getElementById("dash-refresh-btn");
    const globalFeedback = document.getElementById("dash-global-feedback");

    const railTabButtons = document.querySelectorAll("[data-rail-tab]");
    const railPanels = {
        queue: document.getElementById("rail-panel-queue"),
        history: document.getElementById("rail-panel-history"),
        samples: document.getElementById("rail-panel-samples")
    };

    const queueSearchInput = document.getElementById("dash-queue-search");
    const queueStatusSelect = document.getElementById("dash-queue-status");
    const queuePrioritySelect = document.getElementById("dash-queue-priority");
    const queueListEl = document.getElementById("dash-queue-list");

    const historyArchiveSelect = document.getElementById("dash-history-archive");
    const historyReloadBtn = document.getElementById("dash-history-reload-btn");
    const historyListEl = document.getElementById("dash-history-list");

    const sampleCategorySelect = document.getElementById("dash-sample-category");
    const samplesListEl = document.getElementById("dash-samples-list");

    const inspectorEmpty = document.getElementById("dash-inspector-empty");
    const inspectorContent = document.getElementById("dash-inspector-content");
    const inspectorFeedback = document.getElementById("dash-inspector-feedback");
    const caseTitleEl = document.getElementById("dash-case-title");
    const caseSubtitleEl = document.getElementById("dash-case-subtitle");
    const caseBadgesEl = document.getElementById("dash-case-badges");

    const btnPreviewMd = document.getElementById("btn-preview-md");
    const btnPreviewJson = document.getElementById("btn-preview-json");
    const btnDownloadMd = document.getElementById("btn-download-md");
    const btnDownloadJson = document.getElementById("btn-download-json");
    const btnOpenHtml = document.getElementById("btn-open-html");

    const previewBox = document.getElementById("dash-report-preview-box");
    const previewTitle = document.getElementById("dash-report-preview-title");
    const previewBody = document.getElementById("dash-report-preview-body");
    const btnClosePreview = document.getElementById("btn-close-preview");

    const domainTabButtons = document.querySelectorAll("[data-domain-tab]");
    const domainPanelsEl = document.getElementById("dash-domain-panels");

    let activeCaseId = null;
    let activeReport = null;
    let activeDomainFilter = "all";
    let allSamples = [];

    function riskBandBadgeClass(band) {
        const b = String(band || "").toLowerCase();
        if (b === "critical" || b === "high") return "badge-danger";
        if (b === "medium") return "badge-warn";
        if (b === "low") return "badge-info";
        if (b === "benign") return "badge-ok";
        return "badge-muted";
    }

    function createKpiCard(label, value, sub) {
        const card = UI.makeEl("div", "dashboard-kpi-card");
        card.appendChild(UI.makeEl("div", "stat-label", label));
        card.appendChild(UI.makeEl("div", "stat-value", String(value)));
        if (sub) {
            card.appendChild(UI.makeEl("div", "meta-note", sub));
        }
        return card;
    }

    function createSimpleTable(headers, rows, emptyMsg) {
        const wrap = UI.makeEl("div", "table-wrap");
        const table = UI.makeEl("table", "data-table");
        const thead = document.createElement("thead");
        const trHead = document.createElement("tr");
        for (const h of headers) {
            trHead.appendChild(UI.makeEl("th", "", h));
        }
        thead.appendChild(trHead);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
        if (!rows || rows.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", emptyMsg || "None recorded.");
            td.colSpan = headers.length;
            tr.appendChild(td);
            tbody.appendChild(tr);
        } else {
            for (const row of rows) {
                const tr = document.createElement("tr");
                for (const cell of row) {
                    if (cell instanceof Node) {
                        const td = document.createElement("td");
                        td.appendChild(cell);
                        tr.appendChild(td);
                    } else {
                        tr.appendChild(UI.makeEl("td", "", UI.escapeText(cell)));
                    }
                }
                tbody.appendChild(tr);
            }
        }
        table.appendChild(tbody);
        wrap.appendChild(table);
        return wrap;
    }

    async function loadOverview() {
        try {
            const res = await fetch("/api/dashboard/overview");
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(globalFeedback, data.error || "Failed to load dashboard overview.", true);
                return;
            }
            kpiStrip.replaceChildren(
                createKpiCard("Active Queue", data.active_cases ?? 0, `${data.total_cases ?? 0} total cases`),
                createKpiCard("Escalated", (data.by_status && data.by_status.ESCALATED) || 0, "Status: ESCALATED"),
                createKpiCard(
                    "High / Critical Risk",
                    ((data.risk_bands && data.risk_bands.High) || 0) + ((data.risk_bands && data.risk_bands.Critical) || 0),
                    "Module 11 score >= 60"
                ),
                createKpiCard(
                    "Tier 2 / Tier 3 SOC",
                    ((data.escalation_tiers && data.escalation_tiers.TIER_2_IR) || 0) +
                        ((data.escalation_tiers && data.escalation_tiers.TIER_3_CSIRT) || 0),
                    "Escalated playbooks"
                ),
                createKpiCard("Synthetic Samples", data.samples_count ?? 0, "Offline triage library"),
                createKpiCard("Report Domains", (data.domains && data.domains.length) || 10, "MD / HTML / JSON")
            );
        } catch (err) {
            UI.showBanner(globalFeedback, `Overview error: ${err.message}`, true);
        }
    }

    function renderCaseRailList(container, items, emptyText) {
        container.replaceChildren();
        if (!items || items.length === 0) {
            container.appendChild(UI.makeEl("p", "meta-note", emptyText));
            return;
        }
        for (const item of items) {
            const btn = UI.makeEl("button", "queue-item-card");
            btn.type = "button";
            if (activeCaseId === item.id) {
                btn.classList.add("selected");
            }

            const top = UI.makeEl("div", "queue-item-top");
            top.appendChild(UI.makeEl("span", "mono", item.case_reference));
            top.appendChild(
                UI.makeEl("span", `badge ${UI.STATUS_BADGE_MAP[item.status] || "badge-muted"}`, item.status)
            );
            btn.appendChild(top);

            btn.appendChild(UI.makeEl("div", "queue-item-subject", UI.escapeText(item.subject || item.title)));

            const meta = UI.makeEl("div", "queue-item-meta");
            meta.appendChild(
                UI.makeEl("span", `badge ${UI.PRIORITY_BADGE_MAP[item.priority] || "badge-muted"}`, item.priority)
            );
            if (item.risk_score !== null && item.risk_score !== undefined) {
                meta.appendChild(UI.makeEl("span", "badge badge-info", `Score: ${item.risk_score}`));
            }
            if (item.is_archived) {
                meta.appendChild(UI.makeEl("span", "badge badge-muted", "ARCHIVED"));
            }
            meta.appendChild(UI.makeEl("span", "", UI.formatUtcShort(item.created_at)));
            btn.appendChild(meta);

            btn.addEventListener("click", function () {
                selectCase(item.id);
            });
            container.appendChild(btn);
        }
    }

    async function loadQueueCases() {
        const params = new URLSearchParams();
        params.set("page_size", "40");
        params.set("archived", "false");
        const q = queueSearchInput.value.trim();
        if (q) params.set("q", q);
        if (queueStatusSelect.value) params.set("status", queueStatusSelect.value);
        if (queuePrioritySelect.value) params.set("priority", queuePrioritySelect.value);

        try {
            const res = await fetch(`/api/cases?${params.toString()}`);
            const data = await res.json();
            if (!res.ok) {
                queueListEl.replaceChildren(UI.makeEl("p", "meta-note", data.error || "Failed to load queue."));
                return [];
            }
            const items = data.items || [];
            renderCaseRailList(queueListEl, items, "No active cases in queue. Try ingesting a sample.");
            return items;
        } catch (err) {
            queueListEl.replaceChildren(UI.makeEl("p", "meta-note", `Queue error: ${err.message}`));
            return [];
        }
    }

    async function loadHistoryCases() {
        const params = new URLSearchParams();
        params.set("page_size", "50");
        params.set("archived", historyArchiveSelect.value || "all");
        try {
            const res = await fetch(`/api/cases?${params.toString()}`);
            const data = await res.json();
            if (!res.ok) {
                historyListEl.replaceChildren(UI.makeEl("p", "meta-note", data.error || "Failed to load history."));
                return;
            }
            renderCaseRailList(historyListEl, data.items || [], "No historical cases found.");
        } catch (err) {
            historyListEl.replaceChildren(UI.makeEl("p", "meta-note", `History error: ${err.message}`));
        }
    }

    function renderSamplesRail() {
        samplesListEl.replaceChildren();
        const cat = sampleCategorySelect.value;
        const filtered = cat
            ? allSamples.filter((s) => String(s.category || "").toLowerCase() === cat)
            : allSamples;

        if (filtered.length === 0) {
            samplesListEl.appendChild(UI.makeEl("p", "meta-note", "No matching synthetic samples."));
            return;
        }

        for (const s of filtered) {
            const card = UI.makeEl("div", "queue-item-card");
            const top = UI.makeEl("div", "queue-item-top");
            top.appendChild(UI.makeEl("span", "badge badge-info", s.category || "sample"));
            top.appendChild(UI.makeEl("span", "mono", s.expected_classification || "sample"));
            card.appendChild(top);

            card.appendChild(UI.makeEl("div", "queue-item-subject", s.name || s.sample_id));
            card.appendChild(UI.makeEl("p", "meta-note", s.description || ""));

            const actions = UI.makeEl("div", "d-flex gap-2 align-items-center");
            const ingestBtn = UI.makeEl("button", "btn btn-primary btn-sm", "Triage Sample");
            ingestBtn.type = "button";
            ingestBtn.addEventListener("click", function () {
                ingestSample(s.sample_id, ingestBtn);
            });
            actions.appendChild(ingestBtn);
            card.appendChild(actions);

            samplesListEl.appendChild(card);
        }
    }

    async function loadSamples() {
        try {
            const res = await fetch("/api/samples");
            const data = await res.json();
            if (!res.ok) {
                samplesListEl.replaceChildren(UI.makeEl("p", "meta-note", data.error || "Failed to load samples."));
                return;
            }
            allSamples = data.samples || data.items || [];
            renderSamplesRail();
        } catch (err) {
            samplesListEl.replaceChildren(UI.makeEl("p", "meta-note", `Samples error: ${err.message}`));
        }
    }

    async function ingestSample(sampleId, triggerBtn) {
        UI.hideBanner(globalFeedback);
        if (triggerBtn) {
            triggerBtn.disabled = true;
            triggerBtn.textContent = "Triaging...";
        }
        try {
            const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}/ingest`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ save_as_case: true, actor: "dashboard-analyst" })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(globalFeedback, data.error || "Sample triage failed.", true);
                return;
            }

            if (window.PhishTriageAlerts && typeof window.PhishTriageAlerts.ingestResult === "function") {
                window.PhishTriageAlerts.ingestResult(data);
            }

            await Promise.all([loadOverview(), loadQueueCases(), loadHistoryCases()]);

            const createdIds = [];
            for (const item of data.items || []) {
                if (item.case_id) createdIds.push(item.case_id);
            }
            if (createdIds.length > 0) {
                await selectCase(createdIds[0]);
                UI.showBanner(
                    globalFeedback,
                    `Ingested sample '${sampleId}' into ${createdIds.length} case(s). Viewing Case #${createdIds[0]}.`,
                    false
                );
            } else {
                UI.showBanner(globalFeedback, `Sample '${sampleId}' triaged successfully.`, false);
            }
        } catch (err) {
            UI.showBanner(globalFeedback, `Sample triage error: ${err.message}`, true);
        } finally {
            if (triggerBtn) {
                triggerBtn.disabled = false;
                triggerBtn.textContent = "Triage Sample";
            }
        }
    }

    async function selectCase(caseId) {
        activeCaseId = caseId;
        UI.hideBanner(inspectorFeedback);
        previewBox.classList.add("hidden");

        try {
            const res = await fetch(`/api/cases/${caseId}/report`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(globalFeedback, data.error || "Failed to load case report.", true);
                return;
            }
            activeReport = data;
            renderInspector(data);
            // Update selected highlight in rails without full network roundtrip
            await Promise.all([loadQueueCases()]);
        } catch (err) {
            UI.showBanner(globalFeedback, `Failed to load case #${caseId}: ${err.message}`, true);
        }
    }

    function renderInspector(report) {
        const c = report.case || {};
        inspectorEmpty.classList.add("hidden");
        inspectorContent.classList.remove("hidden");

        caseTitleEl.textContent = `${c.case_reference || "Case"} — ${UI.escapeText(c.subject || c.title)}`;
        caseSubtitleEl.textContent = `Sender: ${UI.escapeText(c.sender)} · Created: ${UI.formatUtcShort(c.created_at)} · SHA-256: ${UI.escapeText(c.raw_sha256)}`;

        btnDownloadMd.href = `/api/cases/${c.id}/report/markdown?download=1`;
        btnDownloadJson.href = `/api/cases/${c.id}/report/json?download=1`;
        btnOpenHtml.href = `/api/cases/${c.id}/report/html`;

        caseBadgesEl.replaceChildren(
            UI.makeEl("span", `badge ${UI.STATUS_BADGE_MAP[c.status] || "badge-muted"}`, `Status: ${c.status}`),
            UI.makeEl("span", `badge ${UI.PRIORITY_BADGE_MAP[c.priority] || "badge-muted"}`, `Priority: ${c.priority}`),
            UI.makeEl("span", `badge ${riskBandBadgeClass(c.risk_band)}`, `Risk: ${c.risk_score ?? "—"}/100 (${c.risk_band || "Unscored"})`),
            UI.makeEl("span", "badge badge-info", `Class: ${c.threat_class || "—"}`),
            UI.makeEl("span", "badge badge-warn", `SOC: ${c.soc_tier_label || c.soc_tier || "—"}`)
        );

        renderDomainPanels();
    }

    function makeDomainPanelShell(key, title, badgeText, badgeClass) {
        const panel = UI.makeEl("article", "domain-panel");
        panel.dataset.domainPanel = key;
        const head = UI.makeEl("div", "domain-panel-header");
        head.appendChild(UI.makeEl("h3", "", title));
        if (badgeText) {
            head.appendChild(UI.makeEl("span", `badge ${badgeClass || "badge-info"}`, badgeText));
        }
        panel.appendChild(head);
        return panel;
    }

    function renderDomainPanels() {
        domainPanelsEl.replaceChildren();
        if (!activeReport || !activeReport.domains) return;

        const d = activeReport.domains;
        const c = activeReport.case || {};
        const show = (key) => activeDomainFilter === "all" || activeDomainFilter === key;
        domainPanelsEl.classList.toggle("single-domain", activeDomainFilter !== "all");

        // 1. Parser
        if (show("parser")) {
            const p = d.parser || {};
            const panel = makeDomainPanelShell("parser", "1. Email Parser & Headers (M02)", `${p.received_hops_count || 0} hops`);
            panel.appendChild(UI.makeEl("p", "meta-note", `Message-ID: ${UI.escapeText(p.message_id)} · Return-Path: ${UI.escapeText(p.return_path)}`));
            panel.appendChild(
                createSimpleTable(
                    ["Hop", "From Host", "From IP", "By Host", "Protocol"],
                    (p.received_hops || []).slice(0, 6).map((h, i) => [
                        String(i + 1),
                        h.from_host,
                        h.from_ip,
                        h.by_host,
                        h.protocol
                    ]),
                    "No Received hops recorded."
                )
            );
            const snippet = (p.body_summary && p.body_summary.plain_text_snippet) || "";
            if (snippet) {
                panel.appendChild(UI.makeEl("pre", "code-box", snippet));
            }
            domainPanelsEl.appendChild(panel);
        }

        // 2. Auth
        if (show("auth")) {
            const a = d.auth || {};
            const auth = a.authentication || {};
            const spf = (auth.spf && auth.spf.reported_result) || "missing";
            const dkim = (auth.dkim && auth.dkim.reported_result) || "missing";
            const dmarc = (auth.dmarc && auth.dmarc.reported_result) || "missing";
            const align = auth.domain_alignment || "missing";
            const verdict = auth.verification_status || a.status || "—";
            const panel = makeDomainPanelShell("auth", "2. Email Authentication (M05)", String(verdict), UI.authBadgeClass(align));
            const badges = UI.makeEl("div", "badge-list");
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(spf)}`, `SPF: ${spf}`));
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(dkim)}`, `DKIM: ${dkim}`));
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(dmarc)}`, `DMARC: ${dmarc}`));
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(align)}`, `Alignment: ${align}`));
            panel.appendChild(badges);
            panel.appendChild(
                createSimpleTable(
                    ["Severity", "Finding"],
                    (a.persisted_findings || []).map((f) => [f.severity, f.title]),
                    "No persisted auth anomalies."
                )
            );
            domainPanelsEl.appendChild(panel);
        }

        // 3. URLs
        if (show("urls")) {
            const u = d.urls || {};
            const urls = (u.url_analysis && u.url_analysis.urls) || [];
            const panel = makeDomainPanelShell("urls", "3. URL Analysis (M06)", `${urls.length} defanged`);
            panel.appendChild(
                createSimpleTable(
                    ["Defanged URL", "Risk", "Flags"],
                    urls.map((item) => [
                        UI.makeEl("span", "mono", item.defanged_url),
                        UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(item.risk_level)}`, item.risk_level || "INFO"),
                        (item.risk_flags || []).join(", ") || "none"
                    ]),
                    "No URLs extracted from message."
                )
            );
            domainPanelsEl.appendChild(panel);
        }

        // 4. Attachments
        if (show("attachments")) {
            const att = d.attachments || {};
            const items = (att.attachment_inspection && att.attachment_inspection.attachments) || [];
            const panel = makeDomainPanelShell("attachments", "4. Attachment Inspection (M07)", `${items.length} file(s)`);
            panel.appendChild(
                createSimpleTable(
                    ["Filename", "Declared MIME", "Detected Magic Type", "Size"],
                    items.map((x) => [
                        x.filename,
                        x.declared_content_type || x.content_type,
                        x.detected_magic_type || "unknown",
                        UI.formatBytes(x.size !== undefined ? x.size : x.size_bytes)
                    ]),
                    "No attachments inspected."
                )
            );
            domainPanelsEl.appendChild(panel);
        }

        // 5. YARA
        if (show("yara")) {
            const y = d.yara || {};
            const scan = y.yara_scan || {};
            const matches = scan.matches || [];
            const panel = makeDomainPanelShell(
                "yara",
                "5. YARA Detection (M08)",
                y.status || "OK",
                y.degraded ? "badge-warn" : (matches.length ? "badge-danger" : "badge-ok")
            );
            if (y.degraded) {
                panel.appendChild(UI.makeEl("p", "meta-note", "Native yara-python unavailable in current environment; pipeline degraded gracefully."));
            }
            panel.appendChild(
                createSimpleTable(
                    ["Rule", "Namespace", "Severity", "Target"],
                    matches.map((m) => [m.rule_id || m.rule, m.rule_namespace || m.namespace, m.severity, m.target_type || m.target]),
                    "No YARA signature matches."
                )
            );
            domainPanelsEl.appendChild(panel);
        }

        // 6. Rules
        if (show("rules")) {
            const r = d.rules || {};
            const evalData = r.rule_evaluation || {};
            const matches = evalData.findings || [];
            const panel = makeDomainPanelShell(
                "rules",
                "6. Detection Rules (M09)",
                `${matches.length} matched`,
                matches.length ? "badge-warn" : "badge-ok"
            );
            panel.appendChild(
                createSimpleTable(
                    ["Rule ID", "Category", "Severity", "Weight"],
                    matches.map((m) => [m.rule_id, m.category, m.severity, m.weight]),
                    "No YAML detection rules matched."
                )
            );
            domainPanelsEl.appendChild(panel);
        }

        // 7. IOCs
        if (show("iocs")) {
            const iocD = d.iocs || {};
            const summary = iocD.summary || {};
            const iocItems = iocD.extracted_iocs || [];
            const panel = makeDomainPanelShell("iocs", "7. IOC Intelligence & Correlation (M10)", `${summary.total_unique || 0} unique`);
            panel.appendChild(
                createSimpleTable(
                    ["Type", "Defanged IOC", "Feed Status", "Cases"],
                    iocItems.map((x) => [
                        x.indicator_type,
                        UI.makeEl("span", "mono", x.defanged_value || x.normalized_value),
                        x.feed_match_status || "unmatched",
                        x.distinct_case_count
                    ]),
                    "No extracted IOCs linked."
                )
            );
            domainPanelsEl.appendChild(panel);
        }

        // 8. Risk Scoring
        if (show("scoring")) {
            const sc = d.scoring || {};
            const assess = sc.assessment || {};
            const panel = makeDomainPanelShell(
                "scoring",
                "8. Risk Scoring (M11)",
                `${sc.risk_score ?? "—"}/100 (${sc.risk_band || "Unscored"})`,
                riskBandBadgeClass(sc.risk_band)
            );
            panel.appendChild(
                UI.makeEl("p", "meta-note", `Threat Class: ${sc.threat_class_label || sc.threat_class || "—"} · Confidence: ${sc.confidence_level || "—"}`)
            );
            panel.appendChild(
                createSimpleTable(
                    ["Contributing Signal", "Module", "Severity", "Weight"],
                    (assess.contributions || []).slice(0, 8).map((s) => [s.title, s.source_module, s.severity, s.effective_weight]),
                    "No scoring contributions."
                )
            );
            domainPanelsEl.appendChild(panel);
        }

        // 9. SOC Escalation
        if (show("escalation")) {
            const es = d.escalation || {};
            const plan = es.plan || {};
            const actions = plan.action_items || [];
            const panel = makeDomainPanelShell(
                "escalation",
                "9. SOC Escalation & Containment (M12)",
                es.tier_label || es.soc_tier || "—",
                "badge-warn"
            );
            panel.appendChild(
                createSimpleTable(
                    ["Priority", "Plane", "Action", "Instruction"],
                    actions.slice(0, 8).map((a) => [a.priority, a.control_plane, a.title, a.instruction]),
                    "No containment actions required."
                )
            );
            if (plan.user_advisory && (plan.user_advisory.body || plan.user_advisory.summary)) {
                panel.appendChild(UI.makeEl("pre", "code-box", plan.user_advisory.body || plan.user_advisory.summary));
            }
            domainPanelsEl.appendChild(panel);
        }

        // 10. Notes & Investigation Workflow
        if (show("workflow")) {
            const wf = d.workflow || {};
            const panel = makeDomainPanelShell(
                "workflow",
                "10. Notes & Investigation Workflow (M03)",
                wf.case_status || c.status || "NEW",
                UI.STATUS_BADGE_MAP[wf.case_status || c.status] || "badge-info"
            );

            // Status & Priority controls
            const wfBar = UI.makeEl("div", "case-toolbar");
            const statusSelect = UI.makeEl("select", "form-control-pt form-control-narrow");
            statusSelect.setAttribute("aria-label", "Transition case status");
            const currentSt = wf.case_status || c.status;
            const allowed = wf.allowed_transitions || UI.ALLOWED_TRANSITIONS[currentSt] || [];
            for (const optVal of allowed) {
                const opt = document.createElement("option");
                opt.value = optVal;
                opt.textContent = `Move -> ${optVal}`;
                statusSelect.appendChild(opt);
            }
            const statusBtn = UI.makeEl("button", "btn btn-primary btn-sm", "Update Status");
            statusBtn.type = "button";
            statusBtn.disabled = allowed.length === 0;
            statusBtn.addEventListener("click", () => updateCaseStatus(c.id, statusSelect.value));

            const prioSelect = UI.makeEl("select", "form-control-pt form-control-narrow");
            prioSelect.setAttribute("aria-label", "Change case priority");
            for (const pVal of ["LOW", "MEDIUM", "HIGH", "CRITICAL"]) {
                const opt = document.createElement("option");
                opt.value = pVal;
                opt.textContent = `Priority: ${pVal}`;
                if (pVal === (wf.case_priority || c.priority)) opt.selected = true;
                prioSelect.appendChild(opt);
            }
            const prioBtn = UI.makeEl("button", "btn btn-secondary btn-sm", "Update Priority");
            prioBtn.type = "button";
            prioBtn.addEventListener("click", () => updateCasePriority(c.id, prioSelect.value));

            wfBar.append(statusSelect, statusBtn, prioSelect, prioBtn);
            panel.appendChild(wfBar);

            // Analyst note form
            const noteForm = UI.makeEl("form", "note-form");
            const authorInput = UI.makeEl("input", "form-control-pt form-control-narrow");
            authorInput.type = "text";
            authorInput.maxLength = 100;
            authorInput.placeholder = "Analyst label (optional)";
            const noteInput = UI.makeEl("textarea", "");
            noteInput.rows = 2;
            noteInput.maxLength = 4000;
            noteInput.placeholder = "Add triage note (URLs will be safely defanged in reports)...";
            const noteActions = UI.makeEl("div", "form-actions");
            const noteBtn = UI.makeEl("button", "btn btn-primary btn-sm", "Add Note");
            noteBtn.type = "submit";
            noteActions.appendChild(noteBtn);
            noteForm.append(authorInput, noteInput, noteActions);
            noteForm.addEventListener("submit", async function (e) {
                e.preventDefault();
                await submitCaseNote(c.id, authorInput.value, noteInput.value);
            });
            panel.appendChild(noteForm);

            // Notes list
            const notesWrap = UI.makeEl("div", "notes-list");
            notesWrap.style.marginTop = "12px";
            for (const n of wf.notes || []) {
                const item = UI.makeEl("div", "note-item");
                const meta = UI.makeEl("div", "note-meta");
                meta.appendChild(UI.makeEl("strong", "", n.author || "analyst"));
                meta.appendChild(UI.makeEl("span", "mono", UI.formatUtcShort(n.created_at)));
                item.appendChild(meta);
                item.appendChild(UI.makeEl("div", "note-text", n.note));
                notesWrap.appendChild(item);
            }
            if ((wf.notes || []).length === 0) {
                notesWrap.appendChild(UI.makeEl("p", "meta-note", "No analyst notes yet."));
            }
            panel.appendChild(notesWrap);

            // Activity audit table
            panel.appendChild(
                createSimpleTable(
                    ["Time (UTC)", "Action", "Previous", "New", "Actor"],
                    (wf.activity || []).slice(0, 12).map((evt) => [
                        UI.formatUtcShort(evt.created_at),
                        evt.action,
                        evt.previous_value,
                        evt.new_value,
                        evt.actor
                    ]),
                    "No activity history recorded."
                )
            );
            domainPanelsEl.appendChild(panel);
        }
    }

    async function updateCaseStatus(caseId, nextStatus) {
        if (!nextStatus) return;
        UI.hideBanner(inspectorFeedback);
        try {
            const res = await fetch(`/api/cases/${caseId}/status`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ status: nextStatus, actor: "dashboard-analyst" })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inspectorFeedback, data.error || "Status update failed.", true);
                return;
            }
            await Promise.all([loadOverview(), loadHistoryCases(), selectCase(caseId)]);
            UI.showBanner(inspectorFeedback, `Case status updated to ${data.status}.`, false);
        } catch (err) {
            UI.showBanner(inspectorFeedback, `Status update error: ${err.message}`, true);
        }
    }

    async function updateCasePriority(caseId, nextPriority) {
        UI.hideBanner(inspectorFeedback);
        try {
            const res = await fetch(`/api/cases/${caseId}`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ priority: nextPriority, actor: "dashboard-analyst" })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inspectorFeedback, data.error || "Priority update failed.", true);
                return;
            }
            await Promise.all([loadOverview(), loadHistoryCases(), selectCase(caseId)]);
            UI.showBanner(inspectorFeedback, `Case priority updated to ${data.priority}.`, false);
        } catch (err) {
            UI.showBanner(inspectorFeedback, `Priority update error: ${err.message}`, true);
        }
    }

    async function submitCaseNote(caseId, author, noteBody) {
        const cleanBody = String(noteBody || "").trim();
        if (!cleanBody) {
            UI.showBanner(inspectorFeedback, "Note text cannot be empty.", true);
            return;
        }
        UI.hideBanner(inspectorFeedback);
        try {
            const res = await fetch(`/api/cases/${caseId}/notes`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    note: cleanBody,
                    author: String(author || "").trim() || undefined
                })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inspectorFeedback, data.error || "Failed to add note.", true);
                return;
            }
            await selectCase(caseId);
            UI.showBanner(inspectorFeedback, "Analyst note saved.", false);
        } catch (err) {
            UI.showBanner(inspectorFeedback, `Note save error: ${err.message}`, true);
        }
    }

    async function previewReport(fmt) {
        if (!activeCaseId) return;
        UI.hideBanner(inspectorFeedback);
        try {
            const endpoint = fmt === "markdown"
                ? `/api/cases/${activeCaseId}/report/markdown`
                : `/api/cases/${activeCaseId}/report/json`;
            const res = await fetch(endpoint);
            const text = await res.text();
            if (!res.ok) {
                UI.showBanner(inspectorFeedback, "Failed to render report preview.", true);
                return;
            }
            previewTitle.textContent = fmt === "markdown"
                ? `Markdown Report Preview (Case #${activeCaseId})`
                : `JSON Report Preview (Case #${activeCaseId})`;
            previewBody.textContent = text;
            previewBox.classList.remove("hidden");
        } catch (err) {
            UI.showBanner(inspectorFeedback, `Preview error: ${err.message}`, true);
        }
    }

    // Wire rail tabs (Case Queue, History, Samples)
    railTabButtons.forEach((btn) => {
        btn.addEventListener("click", function () {
            const target = btn.dataset.railTab;
            railTabButtons.forEach((b) => {
                const isActive = b.dataset.railTab === target;
                b.classList.toggle("active", isActive);
                b.setAttribute("aria-selected", String(isActive));
            });
            Object.entries(railPanels).forEach(([k, el]) => {
                if (el) el.classList.toggle("hidden", k !== target);
            });
        });
    });

    // Wire 10-domain filter tabs
    domainTabButtons.forEach((btn) => {
        btn.addEventListener("click", function () {
            activeDomainFilter = btn.dataset.domainTab || "all";
            domainTabButtons.forEach((b) => {
                const isActive = b.dataset.domainTab === activeDomainFilter;
                b.classList.toggle("active", isActive);
                b.setAttribute("aria-selected", String(isActive));
            });
            renderDomainPanels();
        });
    });

    refreshBtn.addEventListener("click", function () {
        loadOverview();
        loadQueueCases();
        loadHistoryCases();
    });
    queueSearchInput.addEventListener("input", loadQueueCases);
    queueStatusSelect.addEventListener("change", loadQueueCases);
    queuePrioritySelect.addEventListener("change", loadQueueCases);
    historyArchiveSelect.addEventListener("change", loadHistoryCases);
    historyReloadBtn.addEventListener("click", loadHistoryCases);
    sampleCategorySelect.addEventListener("change", renderSamplesRail);

    btnPreviewMd.addEventListener("click", () => previewReport("markdown"));
    btnPreviewJson.addEventListener("click", () => previewReport("json"));
    btnClosePreview.addEventListener("click", () => previewBox.classList.add("hidden"));

    document.addEventListener("DOMContentLoaded", async function () {
        await Promise.all([loadOverview(), loadQueueCases(), loadHistoryCases(), loadSamples()]);

        const qs = new URLSearchParams(window.location.search);
        const rawCaseId = qs.get("case_id");
        if (rawCaseId && /^\d+$/.test(rawCaseId)) {
            await selectCase(Number(rawCaseId));
        }
    });
})();
