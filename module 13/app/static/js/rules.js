(function () {
    const UI = window.PhishTriageUI;

    const catalogBadge = document.getElementById("rules-catalog-badge");
    const engineStats = document.getElementById("rules-engine-stats");
    const inventoryError = document.getElementById("rules-inventory-error");
    const catalogBody = document.getElementById("rules-catalog-body");
    const catalogSevFilter = document.getElementById("catalog-severity-filter");
    const catalogCatFilter = document.getElementById("catalog-category-filter");
    const refreshBtn = document.getElementById("rules-refresh-btn");

    const form = document.getElementById("rules-eval-form");
    const fileInput = document.getElementById("rules-file-input");
    const sampleSelect = document.getElementById("rules-sample-select");
    const saveCaseChk = document.getElementById("rules-save-case-chk");
    const rawEmailTextarea = document.getElementById("rules-raw-email");
    const loadSampleBtn = document.getElementById("rules-load-sample-btn");
    const clearBtn = document.getElementById("rules-clear-btn");
    const submitBtn = document.getElementById("rules-submit-btn");
    const errorBanner = document.getElementById("rules-error-banner");

    const resultsCard = document.getElementById("rules-results-card");
    const resultModeBadge = document.getElementById("rules-result-mode-badge");
    const resultMeta = document.getElementById("rules-result-meta");
    const summaryGrid = document.getElementById("rules-summary-grid");
    const severityBadges = document.getElementById("rules-severity-badges");
    const analyzerBadges = document.getElementById("rules-analyzer-badges");
    const warningsBox = document.getElementById("rules-warnings-box");
    const findingsContainer = document.getElementById("rules-findings-container");
    const findingsSevFilter = document.getElementById("findings-severity-filter");
    const findingsCatFilter = document.getElementById("findings-category-filter");
    const nonmatchBody = document.getElementById("rules-nonmatch-body");

    let loadedRules = [];
    let lastReport = null;

    function renderStatCard(container, label, value) {
        const box = UI.makeEl("div", "stat-card");
        box.appendChild(UI.makeEl("div", "stat-label", label));
        box.appendChild(UI.makeEl("div", "stat-value", value));
        container.appendChild(box);
    }

    function stateBadgeClass(state) {
        const s = String(state || "").toUpperCase();
        if (s === "MATCHED") return "badge-danger";
        if (s === "NOT_MATCHED") return "badge-ok";
        if (s === "INDETERMINATE" || s === "ERROR") return "badge-warn";
        return "badge-muted";
    }

    function renderCatalogTable() {
        catalogBody.replaceChildren();
        const sevFilter = (catalogSevFilter.value || "").toUpperCase();
        const catFilter = (catalogCatFilter.value || "").toLowerCase();
        const filtered = loadedRules.filter((r) => {
            if (sevFilter && String(r.severity).toUpperCase() !== sevFilter) return false;
            if (catFilter && String(r.category).toLowerCase() !== catFilter) return false;
            return true;
        });

        if (filtered.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No rules match the selected filters.");
            td.colSpan = 8;
            tr.appendChild(td);
            catalogBody.appendChild(tr);
            return;
        }

        for (const r of filtered) {
            const tr = document.createElement("tr");
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(r.id)));
            tr.appendChild(UI.makeEl("td", "", UI.escapeText(r.name)));
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(r.category)));
            tr.appendChild(UI.makeEl("td", "mono", (r.source_modules || []).map((m) => `M${String(m).padStart(2, "0")}`).join(", ")));

            const sevTd = document.createElement("td");
            sevTd.appendChild(UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(r.severity)}`, UI.escapeText(r.severity)));
            tr.appendChild(sevTd);

            tr.appendChild(UI.makeEl("td", "mono", String(r.weight ?? 0)));
            const enTd = document.createElement("td");
            enTd.appendChild(UI.makeEl("span", `badge ${r.enabled ? "badge-ok" : "badge-muted"}`, r.enabled ? "Enabled" : "Disabled"));
            tr.appendChild(enTd);
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(r.version)));
            catalogBody.appendChild(tr);
        }
    }

    async function loadRuleInventory() {
        UI.hideBanner(inventoryError);
        try {
            const res = await fetch("/api/rules");
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inventoryError, data.error || "Failed to load rule catalog.", true);
                return;
            }
            loadedRules = data.rules || [];
            catalogBadge.textContent = `Catalog ${UI.escapeText(data.catalog_version)}`;
            catalogBadge.className = "badge badge-ok";

            engineStats.replaceChildren();
            renderStatCard(engineStats, "Available Rules", String(data.total_rules ?? 0));
            renderStatCard(engineStats, "Enabled", String(data.enabled_rules ?? 0));
            renderStatCard(engineStats, "Disabled", String(data.disabled_rules ?? 0));
            renderStatCard(engineStats, "Categories", String(Object.keys(data.categories || {}).length));
            renderStatCard(engineStats, "Operators", String((data.supported_operators || []).length));
            renderCatalogTable();
        } catch (err) {
            UI.showBanner(inventoryError, `Failed to load rule catalog: ${err.message}`, true);
        }
    }

    async function loadSamplesDropdown() {
        if (!sampleSelect) return;
        try {
            const res = await fetch("/api/samples");
            if (!res.ok) return;
            const data = await res.json();
            for (const s of data.items || []) {
                const opt = document.createElement("option");
                opt.value = s.id;
                opt.textContent = `[${s.category}] ${s.name}`;
                sampleSelect.appendChild(opt);
            }
        } catch (_) {
            // Optional helper
        }
    }

    function formatEvidenceValue(val) {
        if (val === null || val === undefined) return "null";
        if (Array.isArray(val)) return val.length ? val.join(", ") : "[]";
        if (typeof val === "object") return JSON.stringify(val);
        return String(val);
    }

    function renderFindings(report) {
        findingsContainer.replaceChildren();
        const sevFilter = (findingsSevFilter.value || "").toUpperCase();
        const catFilter = (findingsCatFilter.value || "").toLowerCase();
        const findings = (report.findings || []).filter((f) => {
            if (sevFilter && String(f.severity).toUpperCase() !== sevFilter) return false;
            if (catFilter && String(f.category).toLowerCase() !== catFilter) return false;
            return true;
        });

        if (findings.length === 0) {
            findingsContainer.appendChild(
                UI.makeEl("p", "meta-note", (report.findings || []).length === 0 ? "No detection rules matched this message." : "No matched findings match the selected filters.")
            );
            return;
        }

        for (const f of findings) {
            const details = document.createElement("details");
            details.className = "note-item";
            details.style.marginBottom = "10px";

            const summary = document.createElement("summary");
            summary.style.cursor = "pointer";
            summary.style.display = "flex";
            summary.style.alignItems = "center";
            summary.style.gap = "8px";
            summary.style.flexWrap = "wrap";

            summary.appendChild(UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(f.severity)}`, UI.escapeText(f.severity)));
            summary.appendChild(UI.makeEl("span", "mono", UI.escapeText(f.rule_id)));
            summary.appendChild(UI.makeEl("strong", "", UI.escapeText(f.rule_name)));
            summary.appendChild(UI.makeEl("span", "badge badge-muted", `weight: ${f.weight ?? 0}`));
            summary.appendChild(UI.makeEl("span", "badge badge-info", UI.escapeText(f.category)));
            summary.appendChild(UI.makeEl("span", "meta-note mono", `target: ${UI.escapeText(f.affected_target)}`));
            details.appendChild(summary);

            const body = UI.makeEl("div", "");
            body.style.marginTop = "10px";

            body.appendChild(UI.makeEl("p", "", UI.escapeText(f.description)));
            const expBox = UI.makeEl("p", "meta-note", `Why suspicious: ${UI.escapeText(f.analyst_explanation)}`);
            body.appendChild(expBox);

            const metaLine = UI.makeEl(
                "p",
                "meta-note mono",
                `Finding ID: ${f.finding_id} · Rule v${f.rule_version} · ` +
                `Modules: ${(f.source_modules || []).map((m) => `M${String(m).padStart(2, "0")}`).join(", ")} · ` +
                `Trust: ${f.evidence_trust_level} · Verification: ${f.verification_status} · Provenance: ${f.provenance}`
            );
            body.appendChild(metaLine);

            if (f.mitre_attack && f.mitre_attack.length > 0) {
                body.appendChild(UI.makeEl("p", "meta-note mono", `MITRE ATT&CK: ${f.mitre_attack.join(", ")}`));
            }
            if (f.overlap_note) {
                body.appendChild(UI.makeEl("p", "meta-note", `Overlap note: ${f.overlap_note}`));
            }

            const evItems = f.supporting_evidence || [];
            if (evItems.length > 0) {
                const table = UI.makeEl("table", "data-table");
                const thead = document.createElement("thead");
                const hrow = document.createElement("tr");
                for (const h of ["Field", "Value (Defanged / Bounded)", "Source", "Location", "Trust / Verification"]) {
                    hrow.appendChild(UI.makeEl("th", "", h));
                }
                thead.appendChild(hrow);
                table.appendChild(thead);

                const tbody = document.createElement("tbody");
                for (const ev of evItems) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(ev.field)));
                    const valText = formatEvidenceValue(ev.value) + (ev.truncated ? " [trunc]" : "");
                    tr.appendChild(UI.makeEl("td", "mono", valText));
                    tr.appendChild(UI.makeEl("td", "mono", `M${String(ev.source_module).padStart(2, "0")}`));
                    tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(ev.location)));
                    tr.appendChild(UI.makeEl("td", "mono", `${ev.trust_level} / ${ev.verification_status}`));
                    tbody.appendChild(tr);
                }
                table.appendChild(tbody);
                const wrap = UI.makeEl("div", "table-wrap");
                wrap.appendChild(table);
                body.appendChild(wrap);
            }

            details.appendChild(body);
            findingsContainer.appendChild(details);
        }
    }

    function renderReport(report) {
        if (!report) {
            resultsCard.classList.add("hidden");
            return;
        }
        lastReport = report;
        if (window.PhishTriageAlerts) {
            window.PhishTriageAlerts.notifyFromResult(report);
        }
        resultModeBadge.textContent = `${report.evaluation_mode || "offline"} · ${report.provenance || "live_evaluation"}`;
        resultModeBadge.className = "badge badge-info";

        const metaParts = [`Catalog: ${report.catalog_version || "—"}`];
        if (report.subject) metaParts.push(`Subject: ${report.subject}`);
        if (report.case_reference) metaParts.push(`Saved Case: ${report.case_reference}`);
        if (report.raw_sha256) metaParts.push(`SHA-256: ${String(report.raw_sha256).slice(0, 16)}...`);
        resultMeta.textContent = metaParts.join(" · ");

        summaryGrid.replaceChildren();
        renderStatCard(summaryGrid, "Total Rules", String(report.total_rules ?? 0));
        renderStatCard(summaryGrid, "Enabled", String(report.enabled_rules ?? 0));
        renderStatCard(summaryGrid, "Evaluated", String(report.rules_evaluated ?? 0));
        renderStatCard(summaryGrid, "Matched", String(report.rules_matched ?? 0));
        renderStatCard(summaryGrid, "Not Matched", String(report.rules_not_matched ?? 0));
        renderStatCard(summaryGrid, "Skipped", String(report.rules_skipped ?? 0));
        renderStatCard(summaryGrid, "Indeterminate", String(report.rules_indeterminate ?? 0));
        renderStatCard(summaryGrid, "Errors", String(report.rules_errored ?? 0));
        renderStatCard(summaryGrid, "Duration", `${report.processing_duration_ms ?? 0} ms`);

        severityBadges.replaceChildren();
        const sevMap = report.severity_breakdown || {};
        for (const sev of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
            const count = sevMap[sev] ?? 0;
            const cls = count > 0 ? UI.urlRiskBadgeClass(sev) : "badge-muted";
            severityBadges.appendChild(UI.makeEl("span", `badge ${cls}`, `${sev}: ${count}`));
        }

        analyzerBadges.replaceChildren();
        const avail = report.analyzer_availability || {};
        for (const [name, info] of Object.entries(avail)) {
            const status = info && info.status ? info.status : "UNKNOWN";
            const cls = info && info.available && status === "COMPLETED"
                ? "badge-ok"
                : (info && info.available ? "badge-warn" : "badge-danger");
            analyzerBadges.appendChild(UI.makeEl("span", `badge ${cls}`, `${name}: ${status}`));
        }

        const warnings = report.warnings || [];
        if (warnings.length > 0) {
            UI.showBanner(warningsBox, warnings.join(" | "), true);
        } else {
            UI.hideBanner(warningsBox);
        }

        renderFindings(report);

        nonmatchBody.replaceChildren();
        const nonMatches = (report.evaluations || []).filter(
            (e) => e.state === "SKIPPED" || e.state === "INDETERMINATE" || e.state === "ERROR"
        );
        if (nonMatches.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "All enabled rules evaluated cleanly with complete evidence.");
            td.colSpan = 4;
            tr.appendChild(td);
            nonmatchBody.appendChild(tr);
        } else {
            for (const e of nonMatches) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(e.rule_id)));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(e.category)));
                const stTd = document.createElement("td");
                stTd.appendChild(UI.makeEl("span", `badge ${stateBadgeClass(e.state)}`, UI.escapeText(e.state)));
                tr.appendChild(stTd);
                const missing = (e.missing_fields || []).length
                    ? ` (missing: ${e.missing_fields.join(", ")})`
                    : "";
                tr.appendChild(UI.makeEl("td", "", UI.escapeText(e.reason) + missing));
                nonmatchBody.appendChild(tr);
            }
        }

        resultsCard.classList.remove("hidden");
        resultsCard.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }

    async function loadCaseRules(caseId) {
        UI.hideBanner(errorBanner);
        try {
            const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/rules`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "Failed to load case rule evaluation.", true);
                return;
            }
            const report = data.rule_evaluation;
            if (report) {
                report.case_reference = data.case_reference;
                renderReport(report);
            }
        } catch (err) {
            UI.showBanner(errorBanner, `Failed to load case rule evaluation: ${err.message}`, true);
        }
    }

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(errorBanner);
        submitBtn.disabled = true;

        try {
            let res;
            const saveCase = Boolean(saveCaseChk && saveCaseChk.checked);
            if (fileInput.files && fileInput.files.length > 0) {
                const fd = new FormData();
                fd.append("file", fileInput.files[0]);
                if (saveCase) fd.append("save_as_case", "true");
                res = await fetch("/api/rules/evaluate", { method: "POST", body: fd });
            } else if (sampleSelect && sampleSelect.value) {
                res = await fetch("/api/rules/evaluate", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ sample_id: sampleSelect.value, save_as_case: saveCase })
                });
            } else {
                const rawEmail = rawEmailTextarea.value;
                if (!rawEmail.trim()) {
                    UI.showBanner(errorBanner, "Upload an .eml/.mbox file, pick a sample, or paste raw email text.", true);
                    return;
                }
                res = await fetch("/api/rules/evaluate", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: rawEmail, save_as_case: saveCase })
                });
            }

            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "Rule evaluation failed.", true);
                return;
            }
            if (data.messages && Array.isArray(data.messages)) {
                const firstParsed = data.messages.find((m) => m.rule_evaluation);
                if (firstParsed) {
                    const rep = firstParsed.rule_evaluation;
                    rep.subject = `[MBOX batch ${data.parsed_count} msg(s)] ${firstParsed.subject || ""}`;
                    renderReport(rep);
                } else {
                    UI.showBanner(errorBanner, "No valid messages found in uploaded MBOX.", true);
                }
            } else {
                renderReport(data);
            }
        } catch (err) {
            UI.showBanner(errorBanner, `Evaluation error: ${err.message}`, true);
        } finally {
            submitBtn.disabled = false;
        }
    });

    loadSampleBtn.addEventListener("click", () => {
        rawEmailTextarea.value = UI.SAMPLE_EMAIL;
        fileInput.value = "";
        if (sampleSelect) sampleSelect.value = "";
    });

    clearBtn.addEventListener("click", () => {
        rawEmailTextarea.value = "";
        fileInput.value = "";
        if (sampleSelect) sampleSelect.value = "";
        UI.hideBanner(errorBanner);
        resultsCard.classList.add("hidden");
        lastReport = null;
    });

    refreshBtn.addEventListener("click", loadRuleInventory);
    catalogSevFilter.addEventListener("change", renderCatalogTable);
    catalogCatFilter.addEventListener("change", renderCatalogTable);
    findingsSevFilter.addEventListener("change", () => { if (lastReport) renderFindings(lastReport); });
    findingsCatFilter.addEventListener("change", () => { if (lastReport) renderFindings(lastReport); });

    loadRuleInventory();
    loadSamplesDropdown();

    const params = new URLSearchParams(window.location.search);
    const caseId = params.get("case_id");
    if (caseId) {
        loadCaseRules(caseId);
    }
})();
