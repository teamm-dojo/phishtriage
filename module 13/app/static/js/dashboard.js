/* Module 13 — Simple, Focused Analyst Dashboard Client
 * Strict safe DOM APIs only (createElement, textContent, replaceChildren).
 */
(function () {
    "use strict";

    const UI = window.PhishTriageUI;
    const RB = window.PhishTriageReactBits || {};
    const MB = window.PhishTriageMagicBento || {};

    const bentoMount = document.getElementById("dash-magic-bento");
    const imapStatusMount = document.getElementById("dash-imap-status-mount");
    const imapSyncBtn = document.getElementById("dash-imap-sync-btn");
    const globalFeedback = document.getElementById("dash-global-feedback");

    const railTabButtons = document.querySelectorAll("[data-rail-tab]");
    const railPanels = {
        queue: document.getElementById("rail-panel-queue"),
        history: document.getElementById("rail-panel-history"),
        samples: document.getElementById("rail-panel-samples")
    };

    const queueSearchInput = document.getElementById("dash-queue-search");
    const queueListEl = document.getElementById("dash-queue-list");
    const historyListEl = document.getElementById("dash-history-list");
    const samplesListEl = document.getElementById("dash-samples-list");

    const inspectorEmpty = document.getElementById("dash-inspector-empty");
    const inspectorContent = document.getElementById("dash-inspector-content");
    const inspectorFeedback = document.getElementById("dash-inspector-feedback");

    const scoreRingEl = document.getElementById("dash-score-ring");
    const scoreArcEl = document.getElementById("dash-score-arc");
    const scoreNumEl = document.getElementById("dash-score-num");
    const verdictBandPill = document.getElementById("dash-verdict-band-pill");
    const verdictClassPill = document.getElementById("dash-verdict-class-pill");
    const verdictTierPill = document.getElementById("dash-verdict-tier-pill");
    const caseTitleEl = document.getElementById("dash-case-title");
    const caseSubtitleEl = document.getElementById("dash-case-subtitle");
    const plainReasonEl = document.getElementById("dash-plain-reason");

    const quickStatusSelect = document.getElementById("dash-quick-status");
    const quickStatusBtn = document.getElementById("dash-quick-status-btn");
    const reportFormatSelect = document.getElementById("dash-report-format");
    const reportGoLink = document.getElementById("dash-report-go");

    const domainTabButtons = document.querySelectorAll("[data-domain-tab]");
    const domainPanelsEl = document.getElementById("dash-domain-panels");

    let activeCaseId = null;
    let activeReport = null;
    let activeView = "summary";
    let allSamples = [];
    let latestOverview = null;
    let latestImapStatus = null;
    let latestQueueItems = [];
    let imapMark = null;
    let bentoInstance = null;
    const segmentInstances = [];

    function riskBandBadgeClass(band) {
        const b = String(band || "").toLowerCase();
        if (b === "critical" || b === "high") return "badge-danger";
        if (b === "suspicious" || b === "medium") return "badge-warn";
        if (b === "low") return "badge-info";
        if (b === "benign") return "badge-ok";
        return "badge-muted";
    }

    function riskRingClass(score) {
        const n = Number(score);
        if (Number.isNaN(n)) return "risk-low";
        if (n >= 70) return "risk-high";
        if (n >= 40) return "risk-medium";
        if (n >= 20) return "risk-low";
        return "risk-safe";
    }

    function severityBadgeClass(sev) {
        const s = String(sev || "INFO").toUpperCase();
        if (s === "CRITICAL" || s === "HIGH" || s === "P1") return "badge-danger";
        if (s === "MEDIUM" || s === "P2") return "badge-warn";
        if (s === "LOW" || s === "P3") return "badge-info";
        return "badge-muted";
    }

    function friendlyStatusLabel(st) {
        const map = {
            NEW: "New",
            IN_PROGRESS: "In Progress",
            UNDER_REVIEW: "Under Review",
            ESCALATED: "Escalated",
            CLOSED: "Closed"
        };
        return map[st] || st || "New";
    }

    function renderMagicBento() {
        if (!bentoMount || !MB.mount) return;
        const o = latestOverview || {};
        const im = latestImapStatus || {};
        const bands = o.risk_bands || {};
        const statuses = o.by_status || {};

        const recentAsc = (latestQueueItems || []).slice(0, 10).reverse();
        const series = recentAsc.length
            ? recentAsc.map((c) => Number(c.risk_score || 0))
            : [0, 0];
        const labels = recentAsc.map((c) => c.subject || c.case_reference || "Email");
        const latestScore = recentAsc.length ? Math.round(Number(recentAsc[recentAsc.length - 1].risk_score || 0)) : 0;

        const needReview =
            (statuses.NEW || 0) + (statuses.IN_PROGRESS || 0) + (statuses.UNDER_REVIEW || 0);
        const totalCases = o.total_cases ?? 0;

        const gmailStateText = im.polling_active
            ? `Auto-sync every ${im.poll_interval_seconds}s (${im.username_masked || "Gmail"})`
            : im.configured
                ? `Connected (${im.username_masked || "Gmail"}) · Click to sync`
                : "Set Gmail credentials in .env";

        if (bentoInstance && typeof bentoInstance.destroy === "function") {
            bentoInstance.destroy();
        }

        bentoInstance = MB.mount(bentoMount, {
            columns: 4,
            rowHeight: 174,
            gap: 12,
            items: [
                {
                    kicker: "Risk Trend",
                    visual: "analytics",
                    series: series,
                    labels: labels,
                    headline: `${latestScore}/100`,
                    note: recentAsc.length ? `Across ${recentAsc.length} email(s)` : "No emails yet",
                    description: "Hover across chart to inspect each email"
                },
                {
                    kicker: "Threat Mix",
                    visual: "bars",
                    bars: [
                        bands.Benign || 0,
                        bands.Low || 0,
                        (bands.Suspicious || 0) + (bands.Medium || 0),
                        (bands.High || 0) + (bands.Critical || 0),
                        statuses.ESCALATED || 0
                    ],
                    barLabels: ["Benign", "Low", "Medium", "High", "Escalated"],
                    headline: `${totalCases} Cases`,
                    note: `${needReview} to review`,
                    description: "Benign · Low · Suspicious · High"
                },
                {
                    kicker: "Auto-Triage Pipeline",
                    visual: "steps",
                    colSpan: 2,
                    steps: [
                        { label: "Gmail IMAP / Upload", time: `${im.total_fetched || totalCases} fetched` },
                        { label: "Auth, Links, Rules & IOCs", time: "Active" },
                        { label: "Risk Score & Escalation", time: `${totalCases} scored` }
                    ]
                },
                {
                    kicker: "Connected Gmail & Tools",
                    visual: "hub",
                    colSpan: 2,
                    centerLabel: "PT",
                    nodes: [
                        { label: "IMAP", x: "16%", y: "24%" },
                        { label: "Auth", x: "84%", y: "24%" },
                        { label: "IOC", x: "16%", y: "78%" },
                        { label: "SOC", x: "84%", y: "78%" }
                    ],
                    title: "Gmail IMAP Sync",
                    description: gmailStateText,
                    onClick: function () {
                        if (imapSyncBtn && !imapSyncBtn.disabled) imapSyncBtn.click();
                    }
                },
                {
                    kicker: "Safety Controls",
                    visual: "security",
                    colSpan: 2,
                    toggles: [
                        { label: "Read-Only IMAP (BODY.PEEK)", enabled: Boolean(im.readonly !== false) },
                        { label: "Defanged Links & Zero Execution", enabled: true }
                    ],
                    description: "All links defanged · Reports escaped"
                }
            ]
        });
    }

    function renderImapBadge(st) {
        if (!st) return;
        if (!imapMark && imapStatusMount && RB.createStatusMark) {
            imapMark = RB.createStatusMark(imapStatusMount, { status: "pending", label: "Gmail: Checking...", size: 17 });
        }
        if (!imapMark) return;
        if (st.last_status === "error") {
            imapMark.setState("failed", "Gmail: Sync error");
        } else if (st.polling_active) {
            imapMark.setState("done", `Gmail: Auto (${st.poll_interval_seconds}s)`);
        } else if (st.configured) {
            imapMark.setState("done", "Gmail: Connected");
        } else {
            imapMark.setState("pending", "Gmail: Not connected");
        }
    }

    async function loadOverviewAndImap() {
        try {
            const [ovRes, imRes] = await Promise.all([
                fetch("/api/dashboard/overview"),
                fetch("/api/ingestion/imap/status")
            ]);
            if (ovRes.ok) latestOverview = await ovRes.json();
            if (imRes.ok) {
                latestImapStatus = await imRes.json();
                renderImapBadge(latestImapStatus);
            }
            renderMagicBento();
        } catch (err) {
            UI.showBanner(globalFeedback, `Load error: ${err.message}`, true);
        }
    }

    function scorePillForQueueItem(item) {
        if (item.risk_score === null || item.risk_score === undefined) {
            return UI.makeEl("span", "badge badge-muted", "Unscored");
        }
        const n = Math.round(Number(item.risk_score));
        if (n >= 70) return UI.makeEl("span", "badge badge-danger", `High · ${n}`);
        if (n >= 40) return UI.makeEl("span", "badge badge-warn", `Suspicious · ${n}`);
        if (n >= 20) return UI.makeEl("span", "badge badge-info", `Low · ${n}`);
        return UI.makeEl("span", "badge badge-ok", `Safe · ${n}`);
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
            btn.dataset.caseItemId = String(item.id);
            if (activeCaseId === item.id) btn.classList.add("selected");

            const top = UI.makeEl("div", "queue-item-top");
            top.appendChild(scorePillForQueueItem(item));
            top.appendChild(
                UI.makeEl("span", `badge ${UI.STATUS_BADGE_MAP[item.status] || "badge-muted"}`, friendlyStatusLabel(item.status))
            );
            btn.appendChild(top);
            btn.appendChild(UI.makeEl("div", "queue-item-subject", UI.escapeText(item.subject || item.title)));
            btn.appendChild(UI.makeEl("div", "queue-item-meta", UI.escapeText(item.sender)));

            btn.addEventListener("click", function () {
                selectCase(item.id);
            });
            container.appendChild(btn);
        }
    }

    function updateRailSelectionHighlight() {
        document.querySelectorAll("[data-case-item-id]").forEach((btn) => {
            btn.classList.toggle("selected", Number(btn.dataset.caseItemId) === activeCaseId);
        });
    }

    async function loadQueueCases() {
        const params = new URLSearchParams();
        params.set("page_size", "40");
        params.set("archived", "false");
        const q = queueSearchInput.value.trim();
        if (q) params.set("q", q);

        try {
            const res = await fetch(`/api/cases?${params.toString()}`);
            const data = await res.json();
            if (!res.ok) {
                queueListEl.replaceChildren(UI.makeEl("p", "meta-note", data.error || "Failed to load."));
                return [];
            }
            const items = data.items || [];
            latestQueueItems = items;
            renderCaseRailList(queueListEl, items, "No active emails. Click Sync Gmail or try Samples.");
            renderMagicBento();
            return items;
        } catch (err) {
            queueListEl.replaceChildren(UI.makeEl("p", "meta-note", `Queue error: ${err.message}`));
            return [];
        }
    }

    async function loadHistoryCases() {
        try {
            const res = await fetch("/api/cases?page_size=50&archived=all");
            const data = await res.json();
            if (!res.ok) {
                historyListEl.replaceChildren(UI.makeEl("p", "meta-note", data.error || "Failed to load."));
                return;
            }
            renderCaseRailList(historyListEl, data.items || [], "No past cases yet.");
        } catch (err) {
            historyListEl.replaceChildren(UI.makeEl("p", "meta-note", `History error: ${err.message}`));
        }
    }

    function renderSamplesRail() {
        samplesListEl.replaceChildren();
        if (!allSamples.length) {
            samplesListEl.appendChild(UI.makeEl("p", "meta-note", "No samples available."));
            return;
        }
        for (const s of allSamples) {
            const card = UI.makeEl("div", "queue-item-card");
            const top = UI.makeEl("div", "queue-item-top");
            top.appendChild(UI.makeEl("span", "badge badge-info", s.category || "sample"));
            const btn = UI.makeEl("button", "btn btn-primary btn-sm", "Run Test");
            btn.type = "button";
            const sampleKey = s.id || s.sample_id;
            btn.addEventListener("click", () => ingestSample(sampleKey, btn));
            top.appendChild(btn);
            card.appendChild(top);
            card.appendChild(UI.makeEl("div", "queue-item-subject", s.name || sampleKey));
            card.appendChild(UI.makeEl("div", "queue-item-meta", s.description || ""));
            samplesListEl.appendChild(card);
        }
    }

    async function loadSamples() {
        try {
            const res = await fetch("/api/samples");
            const data = await res.json();
            if (res.ok) {
                allSamples = data.samples || data.items || [];
                renderSamplesRail();
            }
        } catch (_) {
            // ignore offline error
        }
    }

    async function ingestSample(sampleId, triggerBtn) {
        UI.hideBanner(globalFeedback);
        if (triggerBtn) {
            triggerBtn.disabled = true;
            triggerBtn.textContent = "Running...";
        }
        try {
            const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}/ingest`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ save_as_case: true, actor: "dashboard-analyst" })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(globalFeedback, data.error || "Test failed.", true);
                return;
            }
            if (window.PhishTriageAlerts && typeof window.PhishTriageAlerts.refresh === "function") {
                window.PhishTriageAlerts.refresh();
            }
            await Promise.all([loadOverviewAndImap(), loadQueueCases(), loadHistoryCases()]);
            const createdIds = (data.items || []).filter((x) => x.case_id).map((x) => x.case_id);
            if (createdIds.length > 0) await selectCase(createdIds[0]);
        } catch (err) {
            UI.showBanner(globalFeedback, `Error: ${err.message}`, true);
        } finally {
            if (triggerBtn) {
                triggerBtn.disabled = false;
                triggerBtn.textContent = "Run Test";
            }
        }
    }

    function updateReportLink() {
        if (!activeCaseId) return;
        const fmt = reportFormatSelect.value || "html";
        if (fmt === "html") {
            reportGoLink.href = `/api/cases/${activeCaseId}/report/html`;
            reportGoLink.removeAttribute("download");
            reportGoLink.target = "_blank";
            reportGoLink.textContent = "Open Report";
        } else if (fmt === "markdown") {
            reportGoLink.href = `/api/cases/${activeCaseId}/report/markdown?download=1`;
            reportGoLink.setAttribute("download", "");
            reportGoLink.removeAttribute("target");
            reportGoLink.textContent = "Download .md";
        } else {
            reportGoLink.href = `/api/cases/${activeCaseId}/report/json?download=1`;
            reportGoLink.setAttribute("download", "");
            reportGoLink.removeAttribute("target");
            reportGoLink.textContent = "Download .json";
        }
    }

    function buildPlainEnglishReason(report) {
        const d = report.domains || {};
        const sc = d.scoring || {};
        const contribs = (sc.assessment && sc.assessment.contributions) || [];
        const es = d.escalation || {};
        const score = sc.risk_score !== null && sc.risk_score !== undefined ? Math.round(Number(sc.risk_score)) : null;

        if (contribs.length === 0) {
            return score !== null && score < 20
                ? `Looks safe (${score}/100) — no phishing, spoofing, or malware signals found.`
                : `Reviewed cleanly. Next step: ${es.tier_label || "Standard review"}.`;
        }
        const top = contribs.slice(0, 3).map((s) => s.title).join(" · ");
        return `Why flagged: ${top}. Next: ${es.tier_label || "Review"}.`;
    }

    async function selectCase(caseId) {
        activeCaseId = caseId;
        updateRailSelectionHighlight();
        UI.hideBanner(inspectorFeedback);

        try {
            const res = await fetch(`/api/cases/${caseId}/report`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(globalFeedback, data.error || "Failed to load email.", true);
                return;
            }
            activeReport = data;
            renderInspector(data);
        } catch (err) {
            UI.showBanner(globalFeedback, `Load error: ${err.message}`, true);
        }
    }

    function renderInspector(report) {
        const c = report.case || {};
        const d = report.domains || {};
        const sc = d.scoring || {};
        const es = d.escalation || {};

        inspectorEmpty.classList.add("hidden");
        inspectorContent.classList.remove("hidden");

        const rawScore = sc.risk_score !== null && sc.risk_score !== undefined ? Math.max(0, Math.min(100, Math.round(Number(sc.risk_score)))) : null;
        scoreRingEl.className = `verdict-score-ring ${riskRingClass(sc.risk_score)}`;
        if (scoreArcEl) {
            scoreArcEl.style.strokeDashoffset = rawScore !== null ? String(100 - rawScore) : "100";
        }
        if (rawScore !== null && RB.animateCountUp) {
            RB.animateCountUp(scoreNumEl, rawScore, { duration: 480 });
        } else {
            scoreNumEl.textContent = rawScore !== null ? String(rawScore) : "—";
        }

        const bandLabel = sc.risk_band || c.risk_band || "Unscored";
        verdictBandPill.className = `badge ${riskBandBadgeClass(bandLabel)}`;
        verdictBandPill.textContent = `${String(bandLabel).toUpperCase()} RISK`;

        verdictClassPill.textContent = sc.threat_class_label || sc.threat_class || "Email";
        verdictTierPill.className = `badge ${severityBadgeClass(es.soc_tier === "TIER_3_CSIRT" || es.soc_tier === "TIER_2_IR" ? "HIGH" : "INFO")}`;
        verdictTierPill.textContent = es.tier_label || es.soc_tier || "Tier 1";

        caseTitleEl.textContent = UI.escapeText(c.subject || c.title);
        caseSubtitleEl.textContent = `From: ${UI.escapeText(c.sender)}  ·  ${friendlyStatusLabel(c.status)}  ·  ${UI.formatUtcShort(c.created_at)}`;
        plainReasonEl.textContent = buildPlainEnglishReason(report);

        quickStatusSelect.replaceChildren();
        const allowed = (d.workflow && d.workflow.allowed_transitions) || UI.ALLOWED_TRANSITIONS[c.status] || [];
        for (const st of allowed) {
            const opt = document.createElement("option");
            opt.value = st;
            opt.textContent = `Move to ${friendlyStatusLabel(st)}`;
            quickStatusSelect.appendChild(opt);
        }
        quickStatusBtn.disabled = allowed.length === 0;

        updateReportLink();
        renderInspectorPanels();
    }

    function createSimpleTable(headers, rows) {
        const wrap = UI.makeEl("div", "table-wrap");
        const table = UI.makeEl("table", "data-table");
        const thead = document.createElement("thead");
        const trHead = document.createElement("tr");
        for (const h of headers) trHead.appendChild(UI.makeEl("th", "", h));
        thead.appendChild(trHead);
        table.appendChild(thead);

        const tbody = document.createElement("tbody");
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
        table.appendChild(tbody);
        wrap.appendChild(table);
        return wrap;
    }

    function makePanel(title, badgeText, badgeClass) {
        const panel = UI.makeEl("article", "domain-panel");
        const head = UI.makeEl("div", "domain-panel-header");
        head.appendChild(UI.makeEl("h3", "", title));
        if (badgeText) head.appendChild(UI.makeEl("span", `badge ${badgeClass || "badge-info"}`, badgeText));
        panel.appendChild(head);
        return panel;
    }

    function buildDomainCard(key) {
        const d = activeReport.domains || {};
        const c = activeReport.case || {};

        if (key === "parser") {
            const p = d.parser || {};
            const panel = makePanel("1. Email Headers & Text", `${p.received_hops_count || 0} hops`);
            const snippet = (p.body_summary && p.body_summary.plain_text_snippet) || "";
            if (snippet) panel.appendChild(UI.makeEl("pre", "code-box", snippet));
            else panel.appendChild(UI.makeEl("div", "quiet-clean-banner", "Headers parsed cleanly."));
            return panel;
        }
        if (key === "auth") {
            const a = d.auth || {};
            const auth = a.authentication || {};
            const spf = (auth.spf && auth.spf.reported_result) || "missing";
            const dkim = (auth.dkim && auth.dkim.reported_result) || "missing";
            const dmarc = (auth.dmarc && auth.dmarc.reported_result) || "missing";
            const align = auth.domain_alignment || "missing";
            const panel = makePanel("2. Sender Auth (SPF / DKIM / DMARC)", align.toUpperCase(), UI.authBadgeClass(align));
            const badges = UI.makeEl("div", "badge-list");
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(spf)}`, `SPF: ${spf}`));
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(dkim)}`, `DKIM: ${dkim}`));
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(dmarc)}`, `DMARC: ${dmarc}`));
            badges.appendChild(UI.makeEl("span", `badge ${UI.authBadgeClass(align)}`, `Aligned: ${align}`));
            panel.appendChild(badges);
            return panel;
        }
        if (key === "urls") {
            const urls = (d.urls && d.urls.url_analysis && d.urls.url_analysis.urls) || [];
            const panel = makePanel("3. Links Found (Defanged)", `${urls.length}`, urls.length ? "badge-warn" : "badge-ok");
            if (!urls.length) panel.appendChild(UI.makeEl("div", "quiet-clean-banner", "No external links inside email."));
            else {
                panel.appendChild(createSimpleTable(["Safe Link", "Risk"], urls.map((u) => [
                    UI.makeEl("span", "mono", u.defanged_url),
                    UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(u.risk_level)}`, u.risk_level || "INFO")
                ])));
            }
            return panel;
        }
        if (key === "attachments") {
            const items = (d.attachments && d.attachments.attachment_inspection && d.attachments.attachment_inspection.attachments) || [];
            const panel = makePanel("4. Attachments", `${items.length}`, items.length ? "badge-info" : "badge-ok");
            if (!items.length) panel.appendChild(UI.makeEl("div", "quiet-clean-banner", "No file attachments."));
            else panel.appendChild(createSimpleTable(["File", "Type", "Size"], items.map((x) => [x.filename, x.detected_magic_type || "unknown", UI.formatBytes(x.size)])));
            return panel;
        }
        if (key === "yara") {
            const y = d.yara || {};
            const matches = (y.yara_scan && y.yara_scan.matches) || [];
            const panel = makePanel("5. YARA Signatures", y.degraded ? "Unavailable" : (matches.length ? `${matches.length}` : "Clean"), y.degraded ? "badge-muted" : (matches.length ? "badge-danger" : "badge-ok"));
            panel.appendChild(UI.makeEl("div", y.degraded ? "meta-note" : "quiet-clean-banner", y.degraded ? "YARA engine offline on host; skipped safely." : (matches.length ? `${matches.length} YARA rule(s) matched.` : "Zero YARA matches.")));
            return panel;
        }
        if (key === "rules") {
            const matches = (d.rules && d.rules.rule_evaluation && d.rules.rule_evaluation.findings) || [];
            const panel = makePanel("6. Detection Rules", `${matches.length}`, matches.length ? "badge-warn" : "badge-ok");
            if (!matches.length) panel.appendChild(UI.makeEl("div", "quiet-clean-banner", "No detection rules triggered."));
            else {
                const ul = UI.makeEl("ul", "plain-list");
                for (const m of matches) {
                    const li = UI.makeEl("li", "plain-list-item");
                    const left = document.createElement("div");
                    left.appendChild(UI.makeEl("div", "plain-list-title", `${m.rule_id}: ${m.rule_name || m.description || ""}`));
                    li.appendChild(left);
                    li.appendChild(UI.makeEl("span", `badge ${severityBadgeClass(m.severity)}`, m.severity));
                    ul.appendChild(li);
                }
                panel.appendChild(ul);
            }
            return panel;
        }
        if (key === "iocs") {
            const items = (d.iocs && d.iocs.extracted_iocs) || [];
            const panel = makePanel("7. Threat Indicators (IOCs)", `${items.length}`);
            if (!items.length) panel.appendChild(UI.makeEl("div", "quiet-clean-banner", "No external IOCs extracted."));
            else panel.appendChild(createSimpleTable(["Type", "Indicator (Safe)", "Cases"], items.map((x) => [x.indicator_type, UI.makeEl("span", "mono", x.defanged_value || x.normalized_value), x.distinct_case_count])));
            return panel;
        }
        if (key === "scoring") {
            const sc = d.scoring || {};
            const contribs = (sc.assessment && sc.assessment.contributions) || [];
            const panel = makePanel("8. Why It Was Flagged", `${sc.risk_score ?? "—"}/100`, riskBandBadgeClass(sc.risk_band));
            if (!contribs.length) panel.appendChild(UI.makeEl("div", "quiet-clean-banner", "No suspicious signals found."));
            else {
                const ul = UI.makeEl("ul", "plain-list");
                for (const s of contribs.slice(0, 5)) {
                    const li = UI.makeEl("li", "plain-list-item");
                    const left = document.createElement("div");
                    left.appendChild(UI.makeEl("div", "plain-list-title", s.title));
                    if (s.reason) left.appendChild(UI.makeEl("div", "plain-list-desc", s.reason));
                    li.appendChild(left);
                    li.appendChild(UI.makeEl("span", `badge ${severityBadgeClass(s.severity)}`, `+${s.effective_weight}`));
                    ul.appendChild(li);
                }
                panel.appendChild(ul);
            }
            return panel;
        }
        if (key === "escalation") {
            const es = d.escalation || {};
            const actions = (es.plan && es.plan.action_items) || [];
            const panel = makePanel("9. What To Do Next", es.tier_label || "Tier 1", actions.some((a) => a.priority === "P1") ? "badge-danger" : "badge-info");
            if (!actions.length) panel.appendChild(UI.makeEl("div", "quiet-clean-banner", "No action needed."));
            else {
                const ul = UI.makeEl("ul", "plain-list");
                for (const act of actions.slice(0, 5)) {
                    const li = UI.makeEl("li", "plain-list-item");
                    const left = document.createElement("div");
                    left.appendChild(UI.makeEl("div", "plain-list-title", act.title));
                    left.appendChild(UI.makeEl("div", "plain-list-desc", act.instruction));
                    li.appendChild(left);
                    li.appendChild(UI.makeEl("span", `badge ${severityBadgeClass(act.priority)}`, act.priority));
                    ul.appendChild(li);
                }
                panel.appendChild(ul);
            }
            return panel;
        }

        // 10. Quick Notes
        const wf = d.workflow || {};
        const panel = makePanel("10. Analyst Notes", `${wf.notes_count || 0}`);
        const noteForm = UI.makeEl("form", "note-form");
        const noteInput = UI.makeEl("textarea", "");
        noteInput.rows = 2;
        noteInput.maxLength = 4000;
        noteInput.placeholder = "Add a quick note...";
        const actionsDiv = UI.makeEl("div", "form-actions");
        const btn = UI.makeEl("button", "btn btn-primary btn-sm", "Save Note");
        btn.type = "submit";
        actionsDiv.appendChild(btn);
        noteForm.append(noteInput, actionsDiv);
        noteForm.addEventListener("submit", async (e) => {
            e.preventDefault();
            await submitCaseNote(c.id, noteInput.value);
        });
        panel.appendChild(noteForm);

        const notesWrap = UI.makeEl("div", "notes-list");
        notesWrap.style.marginTop = "10px";
        for (const n of wf.notes || []) {
            const item = UI.makeEl("div", "note-item");
            const meta = UI.makeEl("div", "note-meta");
            meta.appendChild(UI.makeEl("strong", "", n.author || "analyst"));
            meta.appendChild(UI.makeEl("span", "mono", UI.formatUtcShort(n.created_at)));
            item.append(meta, UI.makeEl("div", "note-text", n.note));
            notesWrap.appendChild(item);
        }
        panel.appendChild(notesWrap);
        return panel;
    }

    function renderInspectorPanels() {
        domainPanelsEl.replaceChildren();
        if (!activeReport || !activeReport.domains) return;

        let keys = [];
        if (activeView === "summary") {
            keys = ["scoring", "escalation", "workflow"];
        } else if (activeView === "details") {
            keys = ["auth", "urls", "attachments", "iocs", "rules", "parser"];
        } else {
            keys = ["parser", "auth", "urls", "attachments", "yara", "rules", "iocs", "scoring", "escalation", "workflow"];
        }

        domainPanelsEl.classList.toggle("single-domain", keys.length === 1);
        for (const k of keys) domainPanelsEl.appendChild(buildDomainCard(k));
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
            await Promise.all([loadOverviewAndImap(), loadQueueCases(), loadHistoryCases(), selectCase(caseId)]);
            UI.showBanner(inspectorFeedback, `Status saved: ${friendlyStatusLabel(data.status)}.`, false);
        } catch (err) {
            UI.showBanner(inspectorFeedback, `Error: ${err.message}`, true);
        }
    }

    async function submitCaseNote(caseId, noteBody) {
        const cleanBody = String(noteBody || "").trim();
        if (!cleanBody) {
            UI.showBanner(inspectorFeedback, "Please type a note first.", true);
            return;
        }
        UI.hideBanner(inspectorFeedback);
        try {
            const res = await fetch(`/api/cases/${caseId}/notes`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ note: cleanBody })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inspectorFeedback, data.error || "Could not save note.", true);
                return;
            }
            await selectCase(caseId);
            UI.showBanner(inspectorFeedback, "Note saved.", false);
        } catch (err) {
            UI.showBanner(inspectorFeedback, `Error: ${err.message}`, true);
        }
    }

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

    domainTabButtons.forEach((btn) => {
        btn.addEventListener("click", function () {
            activeView = btn.dataset.domainTab || "summary";
            domainTabButtons.forEach((b) => {
                const isActive = b.dataset.domainTab === activeView;
                b.classList.toggle("active", isActive);
                b.setAttribute("aria-selected", String(isActive));
            });
            renderInspectorPanels();
        });
    });

    quickStatusBtn.addEventListener("click", () => {
        if (activeCaseId) updateCaseStatus(activeCaseId, quickStatusSelect.value);
    });
    reportFormatSelect.addEventListener("change", updateReportLink);

    if (imapSyncBtn) {
        imapSyncBtn.addEventListener("click", async function () {
            UI.hideBanner(globalFeedback);
            imapSyncBtn.disabled = true;
            imapSyncBtn.textContent = "Syncing...";
            if (imapMark) imapMark.setState("running", "Gmail: Syncing...");
            try {
                const res = await fetch("/api/ingestion/imap/sync", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ save_as_case: true, skip_duplicates: true })
                });
                const data = await res.json();
                if (!res.ok) {
                    if (imapMark) imapMark.setState("failed", "Gmail: Sync failed");
                    UI.showBanner(globalFeedback, data.error || "Gmail sync failed.", true);
                    return;
                }
                const batch = data.batch || {};
                if (data.status) renderImapBadge(data.status);
                else if (imapMark) imapMark.setState("done", "Gmail: Synced");
                if (window.PhishTriageAlerts && typeof window.PhishTriageAlerts.refresh === "function") {
                    window.PhishTriageAlerts.refresh();
                }
                await Promise.all([loadOverviewAndImap(), loadQueueCases(), loadHistoryCases()]);
                const newIds = (batch.items || []).filter((x) => x.case_id).map((x) => x.case_id);
                if (newIds.length > 0) await selectCase(newIds[0]);
                UI.showBanner(
                    globalFeedback,
                    `Gmail synced: ${batch.persisted_count || 0} new, ${batch.skipped_count || 0} already checked.`,
                    false
                );
            } catch (err) {
                if (imapMark) imapMark.setState("failed", "Gmail: Error");
                UI.showBanner(globalFeedback, `Gmail error: ${err.message}`, true);
            } finally {
                imapSyncBtn.disabled = false;
                imapSyncBtn.textContent = "Sync Gmail";
            }
        });
    }

    queueSearchInput.addEventListener("input", loadQueueCases);

    document.addEventListener("DOMContentLoaded", async function () {
        if (RB.createStatusMark && imapStatusMount && !imapMark) {
            imapMark = RB.createStatusMark(imapStatusMount, { status: "pending", label: "Gmail: Checking...", size: 17 });
        }
        if (RB.attachRubberSegment) {
            document.querySelectorAll(".wb-segment-track").forEach((track) => {
                const inst = RB.attachRubberSegment(track);
                if (inst) segmentInstances.push(inst);
            });
        }

        const [, queueItems] = await Promise.all([
            loadOverviewAndImap().then(() => null),
            loadQueueCases(),
            loadHistoryCases(),
            loadSamples()
        ]);
        const qs = new URLSearchParams(window.location.search);
        const rawCaseId = qs.get("case_id");
        if (rawCaseId && /^\d+$/.test(rawCaseId)) {
            await selectCase(Number(rawCaseId));
        } else if (Array.isArray(queueItems) && queueItems.length > 0) {
            await selectCase(queueItems[0].id);
        }
        segmentInstances.forEach((inst) => inst.refresh());
    });
})();
