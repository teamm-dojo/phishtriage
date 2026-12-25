(function () {
    const UI = window.PhishTriageUI;

    const statsGrid = document.getElementById("scoring-stats-grid");
    const configBadges = document.getElementById("scoring-config-badges");
    const overviewFeedback = document.getElementById("scoring-overview-feedback");
    const scoreAllBtn = document.getElementById("score-all-cases-btn");
    const refreshBtn = document.getElementById("scoring-refresh-btn");

    const form = document.getElementById("scoring-eval-form");
    const fileInput = document.getElementById("scoring-file-input");
    const sampleSelect = document.getElementById("scoring-sample-select");
    const caseIdInput = document.getElementById("scoring-case-id-input");
    const saveCaseChk = document.getElementById("scoring-save-case-chk");
    const rawEmailTextarea = document.getElementById("scoring-raw-email");
    const loadSampleBtn = document.getElementById("scoring-load-sample-btn");
    const clearBtn = document.getElementById("scoring-clear-btn");
    const errorBanner = document.getElementById("scoring-error-banner");

    const resultsCard = document.getElementById("scoring-results-card");
    const bandBadge = document.getElementById("scoring-band-badge");
    const resultMeta = document.getElementById("scoring-result-meta");
    const resultKpis = document.getElementById("scoring-result-kpis");
    const warningsBox = document.getElementById("scoring-warnings-box");
    const categoryBody = document.getElementById("scoring-category-body");
    const reasoningGrid = document.getElementById("scoring-reasoning-grid");
    const contributionsBody = document.getElementById("scoring-contributions-body");
    const topCasesBody = document.getElementById("scoring-top-cases-body");

    function bandBadgeClass(band) {
        const b = String(band || "").toLowerCase();
        if (b === "high") return "badge-danger";
        if (b === "suspicious") return "badge-warn";
        if (b === "low") return "badge-info";
        return "badge-ok";
    }

    function confidenceBadgeClass(level) {
        const l = String(level || "").toLowerCase();
        if (l === "high") return "badge-ok";
        if (l === "medium") return "badge-info";
        return "badge-warn";
    }

    function buildStatCard(label, value) {
        const card = UI.makeEl("div", "summary-item");
        card.appendChild(UI.makeEl("div", "summary-label", label));
        card.appendChild(UI.makeEl("div", "summary-value mono", String(value)));
        return card;
    }

    async function loadConfig() {
        try {
            const res = await fetch("/api/scoring/config");
            if (!res.ok) return;
            const cfg = await res.json();
            configBadges.replaceChildren();
            const caps = cfg.category_caps || {};
            for (const cat of cfg.categories || []) {
                configBadges.appendChild(
                    UI.makeEl("span", "badge badge-info", `${cat}: cap ${caps[cat]}`)
                );
            }
            for (const b of cfg.risk_bands || []) {
                const range = b.max_inclusive !== undefined
                    ? `${b.min}-${b.max_inclusive}`
                    : `${b.min}-${b.max_exclusive - 1}`;
                configBadges.appendChild(
                    UI.makeEl("span", `badge ${bandBadgeClass(b.band)}`, `${b.band} (${range})`)
                );
            }
        } catch (_) {
            // ignore
        }
    }

    async function loadStats() {
        try {
            const res = await fetch("/api/scoring/stats");
            if (!res.ok) return;
            const data = await res.json();
            const byBand = data.by_band || {};
            statsGrid.replaceChildren(
                buildStatCard("Scored Cases", `${data.scored_cases ?? 0}/${data.total_cases ?? 0}`),
                buildStatCard("High Risk (>=70)", byBand.High ?? 0),
                buildStatCard("Suspicious (40-69)", byBand.Suspicious ?? 0),
                buildStatCard("Low (20-39)", byBand.Low ?? 0),
                buildStatCard("Benign (<20)", byBand.Benign ?? 0),
                buildStatCard("Average Score", data.average_score ?? 0)
            );

            topCasesBody.replaceChildren();
            const topCases = data.top_scored_cases || [];
            if (topCases.length === 0) {
                const tr = document.createElement("tr");
                const td = UI.makeEl("td", "meta-note", "No scored cases recorded yet.");
                td.colSpan = 7;
                tr.appendChild(td);
                topCasesBody.appendChild(tr);
            } else {
                for (const c of topCases) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", c.case_reference));
                    tr.appendChild(UI.makeEl("td", "", UI.escapeText(c.subject)));
                    tr.appendChild(UI.makeEl("td", "mono", `${c.risk_score} / 100`));
                    const bTd = document.createElement("td");
                    bTd.appendChild(UI.makeEl("span", `badge ${bandBadgeClass(c.risk_band)}`, c.risk_band));
                    tr.appendChild(bTd);
                    tr.appendChild(UI.makeEl("td", "mono", c.threat_class_label || c.threat_class));
                    const cTd = document.createElement("td");
                    cTd.appendChild(UI.makeEl("span", `badge ${confidenceBadgeClass(c.confidence_level)}`, c.confidence_level));
                    tr.appendChild(cTd);
                    const actTd = document.createElement("td");
                    const openBtn = UI.makeEl("button", "btn btn-secondary btn-sm", "Inspect");
                    openBtn.type = "button";
                    openBtn.addEventListener("click", () => evaluateCaseById(c.case_id));
                    actTd.appendChild(openBtn);
                    tr.appendChild(actTd);
                    topCasesBody.appendChild(tr);
                }
            }
        } catch (_) {
            // ignore
        }
    }

    async function loadSamplesDropdown() {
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
            // ignore
        }
    }

    function renderAssessment(data) {
        resultsCard.classList.remove("hidden");
        bandBadge.textContent = `${data.risk_band || "Benign"} (${data.risk_score ?? 0}/100)`;
        bandBadge.className = `badge ${bandBadgeClass(data.risk_band)}`;

        const metaParts = [
            `Engine: v${data.engine_version || "1.0.0"}`,
            `Mode: ${data.scoring_mode || "offline"}`,
            `Uncapped Sum: ${data.uncapped_total ?? 0}`,
            `Capped Sum: ${data.total_capped_sum ?? 0}`
        ];
        if (data.case_reference) metaParts.push(`Case: ${data.case_reference}`);
        if (data.raw_sha256) metaParts.push(`SHA-256: ${String(data.raw_sha256).slice(0, 16)}...`);
        resultMeta.textContent = metaParts.join(" · ");

        resultKpis.replaceChildren(
            buildStatCard("Risk Score", `${data.risk_score ?? 0} / 100`),
            buildStatCard("Risk Band", data.risk_band || "Benign"),
            buildStatCard("Threat Class", data.threat_class_label || data.threat_class || "Benign"),
            buildStatCard("Confidence", `${String(data.confidence_level || "low").toUpperCase()} (${data.confidence_score ?? 0}%)`),
            buildStatCard("Corroborating Domains", data.corroboration_count ?? 0),
            buildStatCard("Active Contributions", (data.contributions || []).filter((c) => !c.deduplicated).length)
        );

        const warnings = data.warnings || [];
        if (warnings.length > 0) {
            warningsBox.textContent = warnings.join(" ");
            warningsBox.classList.remove("hidden");
        } else {
            warningsBox.textContent = "";
            warningsBox.classList.add("hidden");
        }

        categoryBody.replaceChildren();
        const breakdown = data.category_breakdown || {};
        for (const catKey of Object.keys(breakdown)) {
            const cat = breakdown[catKey];
            const tr = document.createElement("tr");
            tr.appendChild(UI.makeEl("td", "mono", cat.category));
            tr.appendChild(UI.makeEl("td", "mono", String(cat.raw_score)));
            tr.appendChild(UI.makeEl("td", "mono", String(cat.cap)));
            tr.appendChild(UI.makeEl("td", "mono", String(cat.capped_score)));
            const capTd = document.createElement("td");
            capTd.appendChild(
                UI.makeEl("span", `badge ${cat.cap_applied ? "badge-warn" : "badge-muted"}`, cat.cap_applied ? "Capped" : "No")
            );
            tr.appendChild(capTd);
            tr.appendChild(UI.makeEl("td", "mono", String(cat.signal_count ?? 0)));
            categoryBody.appendChild(tr);
        }

        reasoningGrid.replaceChildren();
        const classScores = data.threat_class_scores || {};
        const reasoningItems = [
            ["Threat Class", `${data.threat_class_label || data.threat_class} (${data.threat_class})`],
            ["Class Affinities", `malware=${classScores.malware ?? 0}, credential_phish=${classScores.credential_phish ?? 0}, bec=${classScores.bec ?? 0}`],
            ["Threat Reasons", (data.threat_class_reasons || []).join(" | ") || "—"],
            ["Corroborating Domains", (data.corroborating_domains || []).join(", ") || "None"],
            ["Confidence Reasons", (data.confidence_reasons || []).join(" | ") || "—"]
        ];
        for (const [k, v] of reasoningItems) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val", v));
            reasoningGrid.appendChild(box);
        }

        contributionsBody.replaceChildren();
        const contribs = data.contributions || [];
        if (contribs.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "Zero risk contributions detected (Benign).");
            td.colSpan = 6;
            tr.appendChild(td);
            contributionsBody.appendChild(tr);
        } else {
            for (const c of contribs) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "mono", c.signal_id));
                tr.appendChild(UI.makeEl("td", "mono", c.category));
                const sevTd = document.createElement("td");
                sevTd.appendChild(UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(c.severity)}`, c.severity));
                tr.appendChild(sevTd);
                tr.appendChild(UI.makeEl("td", "mono", c.deduplicated ? `0 (dup of ${c.raw_weight})` : `+${c.effective_weight}`));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(c.affected_target)));
                tr.appendChild(UI.makeEl("td", "meta-note", c.reason || ""));
                contributionsBody.appendChild(tr);
            }
        }
    }

    async function evaluateCaseById(caseId) {
        UI.hideBanner(errorBanner);
        try {
            const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/score`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "Failed to load case score.", true);
                return;
            }
            renderAssessment(data);
            resultsCard.scrollIntoView({ behavior: "smooth" });
        } catch (err) {
            UI.showBanner(errorBanner, `Failed to load case score: ${err.message}`, true);
        }
    }

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(errorBanner);

        const saveAsCase = Boolean(saveCaseChk && saveCaseChk.checked);
        let res;
        try {
            if (fileInput.files && fileInput.files.length > 0) {
                const fd = new FormData();
                fd.append("file", fileInput.files[0]);
                fd.append("save_as_case", saveAsCase ? "true" : "false");
                res = await fetch("/api/scoring/evaluate", { method: "POST", body: fd });
            } else if (caseIdInput.value.trim()) {
                res = await fetch("/api/scoring/evaluate", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ case_id: Number(caseIdInput.value.trim()), persist: true })
                });
            } else if (sampleSelect.value) {
                res = await fetch("/api/scoring/evaluate", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ sample_id: sampleSelect.value, save_as_case: saveAsCase })
                });
            } else if (rawEmailTextarea.value.trim()) {
                res = await fetch("/api/scoring/evaluate", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: rawEmailTextarea.value, save_as_case: saveAsCase })
                });
            } else {
                UI.showBanner(errorBanner, "Upload a file, select a sample, enter a Case ID, or paste raw email source.", true);
                return;
            }

            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "Risk evaluation failed.", true);
                return;
            }

            if (Array.isArray(data.messages) && data.messages.length > 0) {
                const firstParsed = data.messages.find((m) => m.risk_assessment);
                if (firstParsed && firstParsed.risk_assessment) {
                    renderAssessment(firstParsed.risk_assessment);
                }
                if (window.PhishTriageAlerts) {
                    for (const msg of data.messages) {
                        if (msg.risk_assessment) window.PhishTriageAlerts.notifyFromResult(msg);
                    }
                }
            } else {
                renderAssessment(data);
                if (window.PhishTriageAlerts) {
                    window.PhishTriageAlerts.notifyFromResult(data);
                }
            }
            await loadStats();
        } catch (err) {
            UI.showBanner(errorBanner, `Risk evaluation failed: ${err.message}`, true);
        }
    });

    loadSampleBtn.addEventListener("click", () => {
        rawEmailTextarea.value = UI.SAMPLE_EMAIL;
        sampleSelect.value = "";
        caseIdInput.value = "";
        fileInput.value = "";
    });

    clearBtn.addEventListener("click", () => {
        rawEmailTextarea.value = "";
        sampleSelect.value = "";
        caseIdInput.value = "";
        fileInput.value = "";
        UI.hideBanner(errorBanner);
        resultsCard.classList.add("hidden");
    });

    scoreAllBtn.addEventListener("click", async () => {
        UI.hideBanner(overviewFeedback);
        try {
            const res = await fetch("/api/scoring/score-cases", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ limit: 500 })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(overviewFeedback, data.error || "Batch scoring failed.", true);
                return;
            }
            UI.showBanner(overviewFeedback, `Scored ${data.cases_scored ?? 0} case(s).`, false);
            await loadStats();
            if (window.PhishTriageAlerts) {
                await window.PhishTriageAlerts.refresh({ autoOpen: false });
            }
        } catch (err) {
            UI.showBanner(overviewFeedback, `Batch scoring failed: ${err.message}`, true);
        }
    });

    refreshBtn.addEventListener("click", () => {
        loadStats();
        loadConfig();
    });

    loadConfig();
    loadStats();
    loadSamplesDropdown();

    const params = new URLSearchParams(window.location.search);
    const cid = params.get("case_id");
    if (cid) {
        caseIdInput.value = cid;
        evaluateCaseById(cid);
    }
})();
