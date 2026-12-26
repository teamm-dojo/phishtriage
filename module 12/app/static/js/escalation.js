(function () {
    const UI = window.PhishTriageUI;

    const statsGrid = document.getElementById("escalation-stats-grid");
    const overviewFeedback = document.getElementById("escalation-overview-feedback");
    const escalateAllBtn = document.getElementById("escalate-all-cases-btn");
    const refreshBtn = document.getElementById("escalation-refresh-btn");

    const form = document.getElementById("escalation-advise-form");
    const fileInput = document.getElementById("escalation-file-input");
    const sampleSelect = document.getElementById("escalation-sample-select");
    const caseIdInput = document.getElementById("escalation-case-id-input");
    const saveCaseChk = document.getElementById("escalation-save-case-chk");
    const rawEmailTextarea = document.getElementById("escalation-raw-email");
    const loadSampleBtn = document.getElementById("escalation-load-sample-btn");
    const clearBtn = document.getElementById("escalation-clear-btn");
    const errorBanner = document.getElementById("escalation-error-banner");

    const resultsCard = document.getElementById("escalation-results-card");
    const tierBadge = document.getElementById("escalation-tier-badge");
    const resultMeta = document.getElementById("escalation-result-meta");
    const resultKpis = document.getElementById("escalation-result-kpis");
    const reasonsList = document.getElementById("escalation-reasons-list");
    const priorityFilter = document.getElementById("action-priority-filter");
    const planeFilter = document.getElementById("action-plane-filter");
    const actionsBody = document.getElementById("escalation-actions-body");
    const targetsBody = document.getElementById("escalation-targets-body");
    const excludedBox = document.getElementById("escalation-excluded-box");
    const copyAdvisoryBtn = document.getElementById("copy-advisory-btn");
    const advisoryMeta = document.getElementById("advisory-meta");
    const advisoryFields = document.getElementById("advisory-fields");
    const advisoryBodyPre = document.getElementById("advisory-body-pre");
    const queueBody = document.getElementById("escalation-queue-body");

    let lastPlan = null;

    function tierBadgeClass(tier) {
        const t = String(tier || "").toUpperCase();
        if (t === "TIER_3_CSIRT") return "badge-danger";
        if (t === "TIER_2_IR") return "badge-warn";
        if (t === "TIER_1_MONITOR") return "badge-info";
        return "badge-ok";
    }

    function priorityBadgeClass(prio) {
        const p = String(prio || "").toUpperCase();
        if (p === "P1") return "badge-danger";
        if (p === "P2") return "badge-warn";
        return "badge-info";
    }

    function buildStatCard(label, value) {
        const card = UI.makeEl("div", "summary-item");
        card.appendChild(UI.makeEl("div", "summary-label", label));
        card.appendChild(UI.makeEl("div", "summary-value mono", String(value)));
        return card;
    }

    async function loadStats() {
        try {
            const res = await fetch("/api/escalation/stats");
            if (!res.ok) return;
            const data = await res.json();
            const byTier = data.by_tier || {};
            statsGrid.replaceChildren(
                buildStatCard("Escalated Cases", `${data.escalated_cases ?? 0}/${data.total_cases ?? 0}`),
                buildStatCard("Tier 3 · CSIRT", byTier.TIER_3_CSIRT ?? 0),
                buildStatCard("Tier 2 · IR", byTier.TIER_2_IR ?? 0),
                buildStatCard("Tier 1 · Monitor", byTier.TIER_1_MONITOR ?? 0),
                buildStatCard("Tier 1 · Close", byTier.TIER_1_CLOSE ?? 0),
                buildStatCard("Total P1 Actions", data.total_p1_actions ?? 0)
            );

            queueBody.replaceChildren();
            const queue = data.escalation_queue || [];
            if (queue.length === 0) {
                const tr = document.createElement("tr");
                const td = UI.makeEl("td", "meta-note", "No escalation plans stored yet.");
                td.colSpan = 7;
                tr.appendChild(td);
                queueBody.appendChild(tr);
            } else {
                for (const q of queue) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", q.case_reference));
                    tr.appendChild(UI.makeEl("td", "", UI.escapeText(q.subject)));
                    const tTd = document.createElement("td");
                    tTd.appendChild(UI.makeEl("span", `badge ${tierBadgeClass(q.soc_tier)}`, q.soc_tier_label));
                    tr.appendChild(tTd);
                    tr.appendChild(UI.makeEl("td", "mono", `${q.risk_score ?? 0} / 100`));
                    tr.appendChild(UI.makeEl("td", "mono", String(q.p1_count ?? 0)));
                    tr.appendChild(UI.makeEl("td", "mono", String(q.containment_target_count ?? 0)));
                    const actTd = document.createElement("td");
                    const openBtn = UI.makeEl("button", "btn btn-secondary btn-sm", "Inspect");
                    openBtn.type = "button";
                    openBtn.addEventListener("click", () => loadCasePlan(q.case_id));
                    actTd.appendChild(openBtn);
                    tr.appendChild(actTd);
                    queueBody.appendChild(tr);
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

    function renderActionsTable() {
        if (!lastPlan) return;
        actionsBody.replaceChildren();
        const pFilter = (priorityFilter.value || "").toUpperCase();
        const cpFilter = (planeFilter.value || "").toLowerCase();
        const items = (lastPlan.action_items || []).filter((item) => {
            if (pFilter && String(item.priority).toUpperCase() !== pFilter) return false;
            if (cpFilter && String(item.control_plane).toLowerCase() !== cpFilter) return false;
            return true;
        });

        if (items.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No action items match the selected filter.");
            td.colSpan = 5;
            tr.appendChild(td);
            actionsBody.appendChild(tr);
            return;
        }

        for (const a of items) {
            const tr = document.createElement("tr");
            const pTd = document.createElement("td");
            pTd.appendChild(UI.makeEl("span", `badge ${priorityBadgeClass(a.priority)}`, a.priority));
            tr.appendChild(pTd);
            tr.appendChild(UI.makeEl("td", "mono", a.control_plane_label || a.control_plane));
            tr.appendChild(UI.makeEl("td", "", a.title));
            const iocTd = UI.makeEl("td", "mono", (a.target_iocs || []).join(", ") || "—");
            iocTd.style.wordBreak = "break-all";
            tr.appendChild(iocTd);
            tr.appendChild(UI.makeEl("td", "meta-note", a.instruction));
            actionsBody.appendChild(tr);
        }
    }

    function renderPlan(plan) {
        lastPlan = plan;
        resultsCard.classList.remove("hidden");

        tierBadge.textContent = plan.soc_tier_label || plan.soc_tier;
        tierBadge.className = `badge ${tierBadgeClass(plan.soc_tier)}`;

        const metaParts = [
            `Advisor v${plan.advisor_version || "1.0.0"}`,
            `SLA: ${plan.sla_target || "—"}`,
            `Recommended Status: ${plan.recommended_case_status || "—"}`,
            `Recommended Priority: ${plan.recommended_case_priority || "—"}`,
            `All IOCs Defanged: ${plan.all_iocs_defanged ? "True" : "False"}`
        ];
        if (plan.case_reference) metaParts.push(`Case: ${plan.case_reference}`);
        resultMeta.textContent = metaParts.join(" · ");

        const byPrio = plan.actions_by_priority || {};
        resultKpis.replaceChildren(
            buildStatCard("SOC Tier", plan.soc_tier_label || plan.soc_tier),
            buildStatCard("Risk Score", `${plan.risk_score ?? 0}/100 (${plan.risk_band})`),
            buildStatCard("Threat Class", plan.threat_class_label || plan.threat_class),
            buildStatCard("P1 Actions", byPrio.P1 ?? 0),
            buildStatCard("P2 / P3 Actions", `${byPrio.P2 ?? 0} / ${byPrio.P3 ?? 0}`),
            buildStatCard("Containment IOCs", (plan.containment_targets || []).length)
        );

        reasonsList.replaceChildren();
        for (const r of plan.escalation_reasons || []) {
            reasonsList.appendChild(UI.makeEl("span", "badge badge-info", r));
        }

        renderActionsTable();

        targetsBody.replaceChildren();
        const targets = plan.containment_targets || [];
        if (targets.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No external actionable IOC containment targets required.");
            td.colSpan = 5;
            tr.appendChild(td);
            targetsBody.appendChild(tr);
        } else {
            for (const t of targets) {
                const tr = document.createElement("tr");
                const pTd = document.createElement("td");
                pTd.appendChild(UI.makeEl("span", `badge ${priorityBadgeClass(t.priority)}`, t.priority));
                tr.appendChild(pTd);
                tr.appendChild(UI.makeEl("td", "mono", t.indicator_type));
                const dTd = UI.makeEl("td", "mono", t.defanged_value);
                dTd.style.wordBreak = "break-all";
                tr.appendChild(dTd);
                tr.appendChild(UI.makeEl("td", "mono", t.control_plane_label || t.control_plane));
                tr.appendChild(UI.makeEl("td", "meta-note", t.recommended_action));
                targetsBody.appendChild(tr);
            }
        }

        excludedBox.replaceChildren();
        for (const ex of plan.excluded_iocs || []) {
            excludedBox.appendChild(
                UI.makeEl("span", "badge badge-muted", `Excluded (${ex.indicator_type}): ${ex.defanged_value}`)
            );
        }

        const adv = plan.user_advisory || {};
        advisoryMeta.textContent = adv.send_recommended
            ? "Advisory recommended for targeted recipient(s). All IOCs are defanged."
            : "Informational draft only (no user action required).";

        advisoryFields.replaceChildren();
        for (const [k, v] of [
            ["Audience", adv.audience || "—"],
            ["Subject", adv.subject || "—"]
        ]) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val", v));
            advisoryFields.appendChild(box);
        }
        advisoryBodyPre.textContent = adv.body || "";
    }

    async function loadCasePlan(caseId) {
        UI.hideBanner(errorBanner);
        try {
            const res = await fetch(`/api/cases/${encodeURIComponent(caseId)}/escalation`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "Failed to load escalation plan.", true);
                return;
            }
            renderPlan(data);
            resultsCard.scrollIntoView({ behavior: "smooth" });
        } catch (err) {
            UI.showBanner(errorBanner, `Failed to load escalation plan: ${err.message}`, true);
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
                res = await fetch("/api/escalation/advise", { method: "POST", body: fd });
            } else if (caseIdInput.value.trim()) {
                res = await fetch("/api/escalation/advise", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ case_id: Number(caseIdInput.value.trim()), persist: true })
                });
            } else if (sampleSelect.value) {
                res = await fetch("/api/escalation/advise", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ sample_id: sampleSelect.value, save_as_case: saveAsCase })
                });
            } else if (rawEmailTextarea.value.trim()) {
                res = await fetch("/api/escalation/advise", {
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
                UI.showBanner(errorBanner, data.error || "Escalation generation failed.", true);
                return;
            }

            if (Array.isArray(data.messages) && data.messages.length > 0) {
                const firstPlan = data.messages.find((m) => m.escalation_plan);
                if (firstPlan && firstPlan.escalation_plan) {
                    renderPlan(firstPlan.escalation_plan);
                }
            } else {
                renderPlan(data);
            }
            if (window.PhishTriageAlerts) {
                await window.PhishTriageAlerts.refresh({ autoOpen: false });
            }
            await loadStats();
        } catch (err) {
            UI.showBanner(errorBanner, `Escalation generation failed: ${err.message}`, true);
        }
    });

    if (priorityFilter) priorityFilter.addEventListener("change", renderActionsTable);
    if (planeFilter) planeFilter.addEventListener("change", renderActionsTable);

    if (copyAdvisoryBtn) {
        copyAdvisoryBtn.addEventListener("click", async () => {
            if (!lastPlan || !lastPlan.user_advisory) return;
            const adv = lastPlan.user_advisory;
            const fullText = `Subject: ${adv.subject || ""}\n\n${adv.body || ""}`;
            try {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    await navigator.clipboard.writeText(fullText);
                    copyAdvisoryBtn.textContent = "Copied Safe Draft";
                    setTimeout(() => {
                        copyAdvisoryBtn.textContent = "Copy Advisory Draft";
                    }, 1800);
                }
            } catch (_) {
                // ignore clipboard rejection
            }
        });
    }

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

    escalateAllBtn.addEventListener("click", async () => {
        UI.hideBanner(overviewFeedback);
        try {
            const res = await fetch("/api/escalation/escalate-cases", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ limit: 500 })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(overviewFeedback, data.error || "Batch escalation failed.", true);
                return;
            }
            UI.showBanner(overviewFeedback, `Generated escalation plans for ${data.cases_escalated ?? 0} case(s).`, false);
            await loadStats();
        } catch (err) {
            UI.showBanner(overviewFeedback, `Batch escalation failed: ${err.message}`, true);
        }
    });

    refreshBtn.addEventListener("click", loadStats);

    loadStats();
    loadSamplesDropdown();

    const params = new URLSearchParams(window.location.search);
    const cid = params.get("case_id");
    if (cid) {
        caseIdInput.value = cid;
        loadCasePlan(cid);
    }
})();
