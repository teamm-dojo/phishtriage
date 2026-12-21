(function () {
    const UI = window.PhishTriageUI;

    const availabilityBadge = document.getElementById("yara-availability-badge");
    const engineStats = document.getElementById("yara-engine-stats");
    const inventoryError = document.getElementById("yara-inventory-error");
    const rulesBody = document.getElementById("yara-rules-body");
    const refreshRulesBtn = document.getElementById("yara-refresh-rules-btn");

    const form = document.getElementById("yara-scan-form");
    const fileInput = document.getElementById("yara-file-input");
    const inputTypeSelect = document.getElementById("yara-input-type");
    const rawEmailTextarea = document.getElementById("yara-raw-email");
    const loadSampleBtn = document.getElementById("yara-load-sample-btn");
    const clearBtn = document.getElementById("yara-clear-btn");
    const submitBtn = document.getElementById("yara-submit-btn");
    const errorBanner = document.getElementById("yara-error-banner");

    const resultsCard = document.getElementById("yara-results-card");
    const resultStatusBadge = document.getElementById("yara-result-status-badge");
    const guardrailsNote = document.getElementById("yara-guardrails-note");
    const summaryGrid = document.getElementById("yara-summary-grid");
    const warningsBox = document.getElementById("yara-warnings-box");
    const matchesBody = document.getElementById("yara-matches-body");
    const targetsBody = document.getElementById("yara-targets-body");

    const SAMPLE_YARA_EMAIL = [
        "Return-Path: <alert@portal-verify.invalid>",
        "Authentication-Results: mx.northwind.example; spf=fail smtp.mailfrom=alert@portal-verify.invalid; dmarc=fail header.from=northwind.example",
        "From: \"IT Security\" <support@northwind.example>",
        "Reply-To: verify@external-helpdesk.invalid",
        "To: employee@northwind.example",
        "Subject: Action Required: Urgent Password Verification",
        "Message-ID: <yara-sample-001@portal-verify.invalid>",
        "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=\"yara-sample-b\"",
        "",
        "--yara-sample-b",
        "Content-Type: text/plain; charset=\"utf-8\"",
        "",
        "Your password expires in 2 hours. Immediate action required: verify your account immediately.",
        "Marker: PHISHTRIAGE_SYNTHETIC_PHISH_BODY",
        "",
        "--yara-sample-b",
        "Content-Type: text/html; charset=\"utf-8\"",
        "",
        "<html><body><form action=\"https://login.invalid/auth\"><input type=\"password\" name=\"pw\"></form></body></html>",
        "",
        "--yara-sample-b",
        "Content-Type: application/octet-stream",
        "Content-Disposition: attachment; filename=\"notice.txt\"",
        "",
        "PHISHTRIAGE_SYNTHETIC_ATTACHMENT_TEST",
        "--yara-sample-b--"
    ].join("\r\n");

    function statusBadgeClass(status) {
        const s = String(status || "").toUpperCase();
        if (s === "MATCHED") return "badge-danger";
        if (s === "NO_MATCH") return "badge-ok";
        if (s === "TIMEOUT" || s === "ERROR" || s === "UNAVAILABLE") return "badge-warn";
        return "badge-muted";
    }

    function renderStatCard(container, label, value) {
        const box = UI.makeEl("div", "stat-card");
        box.appendChild(UI.makeEl("div", "stat-label", label));
        box.appendChild(UI.makeEl("div", "stat-value", value));
        container.appendChild(box);
    }

    async function loadRuleInventory() {
        UI.hideBanner(inventoryError);
        try {
            const res = await fetch("/api/yara/rules");
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inventoryError, data.error || "Failed to load YARA inventory.", true);
                return;
            }
            const available = Boolean(data.yara_available);
            availabilityBadge.textContent = available ? "YARA Available" : "YARA UNAVAILABLE";
            availabilityBadge.className = `badge ${available ? "badge-ok" : "badge-danger"}`;

            engineStats.replaceChildren();
            renderStatCard(engineStats, "Availability", available ? "Available" : "UNAVAILABLE");
            renderStatCard(engineStats, "Active Backend", UI.escapeText(data.backend));
            renderStatCard(engineStats, "YARA Version", UI.escapeText(data.yara_version));
            renderStatCard(engineStats, "Available Rules", String(data.rule_count ?? 0));
            renderStatCard(engineStats, "Namespaces", (data.namespaces || []).join(", ") || "—");

            rulesBody.replaceChildren();
            const rules = data.rules || [];
            if (rules.length === 0) {
                const tr = document.createElement("tr");
                const td = UI.makeEl("td", "meta-note", available ? "No rules loaded." : "Native yara-python unavailable.");
                td.colSpan = 6;
                tr.appendChild(td);
                rulesBody.appendChild(tr);
            } else {
                for (const rule of rules) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(rule.rule_id)));
                    tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(rule.scan_target)));
                    const sevTd = document.createElement("td");
                    sevTd.appendChild(
                        UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(rule.severity)}`, UI.escapeText(rule.severity))
                    );
                    tr.appendChild(sevTd);
                    tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(rule.version)));
                    tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(rule.filename)));
                    tr.appendChild(UI.makeEl("td", "", UI.escapeText(rule.description)));
                    rulesBody.appendChild(tr);
                }
            }
        } catch (err) {
            UI.showBanner(inventoryError, `Failed to load rule inventory: ${err.message}`, true);
        }
    }

    function renderScanReport(report) {
        if (!report) {
            resultsCard.classList.add("hidden");
            return;
        }
        resultStatusBadge.textContent = String(report.status || "UNKNOWN");
        resultStatusBadge.className = `badge ${statusBadgeClass(report.status)}`;
        guardrailsNote.textContent =
            `Backend: ${report.backend || "unavailable"} ${report.yara_version || ""} · ` +
            `Mode: ${report.analysis_mode || "offline"} · Executed: ${report.executed ? "YES" : "False"} · ` +
            `Written to Disk: ${report.written_to_disk ? "YES" : "False"}`;

        summaryGrid.replaceChildren();
        renderStatCard(summaryGrid, "YARA Available", report.yara_available ? "Yes" : "NO");
        renderStatCard(summaryGrid, "Targets Scanned", String(report.targets_scanned ?? 0));
        renderStatCard(summaryGrid, "Matched Rules", String(report.matched_rule_count ?? 0));
        renderStatCard(summaryGrid, "Total Matches", String(report.match_count ?? 0));
        renderStatCard(summaryGrid, "Skipped Targets", String(report.targets_skipped ?? 0));
        renderStatCard(summaryGrid, "Timeouts / Errors", `${report.targets_timed_out ?? 0} / ${report.targets_errored ?? 0}`);
        renderStatCard(summaryGrid, "Duration", `${report.total_duration_ms ?? 0} ms`);

        const notices = [...(report.warnings || []), ...(report.errors || [])];
        if (notices.length > 0) {
            UI.showBanner(warningsBox, notices.join(" | "), true);
        } else {
            UI.hideBanner(warningsBox);
        }

        matchesBody.replaceChildren();
        const matches = report.matches || [];
        if (matches.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl(
                "td",
                "meta-note",
                report.status === "NO_MATCH"
                    ? "No YARA rules matched the scanned targets."
                    : `No matches reported (overall status: ${report.status}).`
            );
            td.colSpan = 7;
            tr.appendChild(td);
            matchesBody.appendChild(tr);
        } else {
            for (const m of matches) {
                const tr = document.createElement("tr");

                const sevTd = document.createElement("td");
                sevTd.appendChild(
                    UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(m.severity)}`, UI.escapeText(m.severity))
                );
                tr.appendChild(sevTd);

                const ruleTd = document.createElement("td", "mono");
                ruleTd.appendChild(UI.makeEl("div", "", UI.escapeText(m.rule_id)));
                ruleTd.appendChild(UI.makeEl("div", "meta-note", `ns: ${UI.escapeText(m.rule_namespace)}`));
                tr.appendChild(ruleTd);

                const targetLabel = m.attachment_filename
                    ? `${m.target_type} (${m.attachment_filename})`
                    : `${m.target_type} (${m.target_id})`;
                tr.appendChild(UI.makeEl("td", "mono", targetLabel));

                const offsetsText = (m.match_offsets || [])
                    .map((o) => `${o.identifier}@${o.offset}`)
                    .join(", ") || "—";
                tr.appendChild(UI.makeEl("td", "mono", offsetsText));

                const evidenceText = (m.evidence || [])
                    .map((e) => `${e.identifier}: "${e.preview}"${e.truncated ? " [trunc]" : ""}`)
                    .join(" | ") || "—";
                tr.appendChild(UI.makeEl("td", "mono", evidenceText));

                const expTd = document.createElement("td");
                expTd.appendChild(UI.makeEl("div", "", UI.escapeText(m.description)));
                if (m.explanation) {
                    expTd.appendChild(UI.makeEl("div", "meta-note", m.explanation));
                }
                tr.appendChild(expTd);

                tr.appendChild(UI.makeEl("td", "mono", `${m.scan_duration_ms ?? 0} ms`));
                matchesBody.appendChild(tr);
            }
        }

        targetsBody.replaceChildren();
        const targets = report.targets || [];
        for (const t of targets) {
            const tr = document.createElement("tr");
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(t.target_type)));
            const idLabel = t.attachment_filename ? `${t.target_id} (${t.attachment_filename})` : t.target_id;
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(idLabel)));

            const stTd = document.createElement("td");
            stTd.appendChild(UI.makeEl("span", `badge ${statusBadgeClass(t.status)}`, UI.escapeText(t.status)));
            tr.appendChild(stTd);

            tr.appendChild(UI.makeEl("td", "mono", UI.formatBytes(t.input_size_bytes)));
            tr.appendChild(UI.makeEl("td", "", String((t.matches || []).length)));
            tr.appendChild(UI.makeEl("td", "mono", `${t.scan_duration_ms ?? 0} ms`));
            const notes = [...(t.warnings || []), ...(t.errors || [])].join(" | ");
            tr.appendChild(UI.makeEl("td", "meta-note", notes || "—"));
            targetsBody.appendChild(tr);
        }

        resultsCard.classList.remove("hidden");
    }

    loadSampleBtn.addEventListener("click", () => {
        fileInput.value = "";
        rawEmailTextarea.value = SAMPLE_YARA_EMAIL;
        UI.hideBanner(errorBanner);
    });

    clearBtn.addEventListener("click", () => {
        fileInput.value = "";
        rawEmailTextarea.value = "";
        UI.hideBanner(errorBanner);
        resultsCard.classList.add("hidden");
    });

    refreshRulesBtn.addEventListener("click", loadRuleInventory);

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(errorBanner);

        const hasFile = fileInput.files && fileInput.files.length > 0;
        const rawText = rawEmailTextarea.value;
        if (!hasFile && !rawText.trim()) {
            UI.showBanner(errorBanner, "Please select an .eml/attachment file or paste raw email source.", true);
            return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = "Scanning...";
        try {
            let res;
            if (hasFile) {
                const fd = new FormData();
                fd.append("file", fileInput.files[0]);
                if (inputTypeSelect.value !== "auto") {
                    fd.append("input_type", inputTypeSelect.value);
                }
                res = await fetch("/api/yara/scan", { method: "POST", body: fd });
            } else {
                res = await fetch("/api/yara/scan", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: rawText })
                });
            }
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "YARA scan failed.", true);
                return;
            }
            renderScanReport(data);
        } catch (err) {
            UI.showBanner(errorBanner, `Request failed: ${err.message}`, true);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Run YARA Scan";
        }
    });

    loadRuleInventory();

    const params = new URLSearchParams(window.location.search);
    const caseId = params.get("case_id");
    if (caseId) {
        fetch(`/api/cases/${encodeURIComponent(caseId)}/yara`)
            .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
            .then(({ ok, d }) => {
                if (!ok) {
                    UI.showBanner(errorBanner, d.error || "Unable to load case YARA scan.", true);
                    return;
                }
                renderScanReport(d.yara_scan);
            })
            .catch((err) => UI.showBanner(errorBanner, `Failed to load case YARA scan: ${err.message}`, true));
    }
})();
