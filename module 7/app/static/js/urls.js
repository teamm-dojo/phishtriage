(function () {
    const UI = window.PhishTriageUI;
    const form = document.getElementById("urls-analyze-form");
    const fileInput = document.getElementById("urls-file-input");
    const senderDomainInput = document.getElementById("urls-sender-domain");
    const rawInput = document.getElementById("urls-raw-input");
    const submitBtn = document.getElementById("urls-submit-btn");
    const clearBtn = document.getElementById("urls-clear-btn");
    const loadSampleBtn = document.getElementById("urls-load-sample-btn");
    const errorBanner = document.getElementById("urls-error-banner");
    const card = document.getElementById("url-analysis-card");

    const utilUrlInput = document.getElementById("util-url-input");
    const utilDefangBtn = document.getElementById("util-defang-btn");
    const utilUnwrapBtn = document.getElementById("util-unwrap-btn");
    const utilUrlOutput = document.getElementById("util-url-output");

    function renderUrlAnalysis(urlReport) {
        if (!urlReport) {
            card.classList.add("hidden");
            return;
        }
        const modeBadge = document.getElementById("url-mode-badge");
        const summaryGrid = document.getElementById("url-summary-grid");
        const findingsWrap = document.getElementById("url-findings-wrap");
        const findingsList = document.getElementById("url-findings-list");
        const tbody = document.getElementById("urls-table-body");

        modeBadge.textContent = `Mode: ${urlReport.analysis_mode || "offline"} · Network Calls: ${urlReport.network_calls_made ?? 0}`;

        summaryGrid.replaceChildren();
        const stats = [
            ["Unique URLs", String(urlReport.unique_url_count ?? 0)],
            ["Suspicious", String(urlReport.suspicious_url_count ?? 0)],
            ["Anchor Mismatches", String(urlReport.anchor_mismatch_count ?? 0)],
            ["Unwrapped Redirects", String(urlReport.unwrapped_count ?? 0)],
            ["IP / Punycode / Shorteners", `${urlReport.ip_host_count ?? 0} / ${urlReport.punycode_count ?? 0} / ${urlReport.shortener_count ?? 0}`]
        ];
        for (const [label, value] of stats) {
            const box = UI.makeEl("div", "stat-card");
            box.appendChild(UI.makeEl("div", "stat-label", label));
            box.appendChild(UI.makeEl("div", "stat-value", value));
            summaryGrid.appendChild(box);
        }

        findingsList.replaceChildren();
        const urlFindings = urlReport.findings || [];
        if (urlFindings.length === 0) {
            findingsWrap.classList.add("hidden");
        } else {
            for (const f of urlFindings) {
                findingsList.appendChild(
                    UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(f.severity)}`, `[${f.severity}] ${f.title}`)
                );
            }
            findingsWrap.classList.remove("hidden");
        }

        tbody.replaceChildren();
        const urls = urlReport.urls || [];
        if (urls.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No URLs extracted from text or HTML.");
            td.colSpan = 6;
            tr.appendChild(td);
            tbody.appendChild(tr);
        } else {
            for (const u of urls) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "", String(u.index)));
                tr.appendChild(UI.makeEl("td", "mono", u.defanged_url));

                const srcTd = document.createElement("td");
                srcTd.appendChild(UI.makeEl("div", "mono", (u.sources || []).join(", ") || "—"));
                if (u.anchor_texts && u.anchor_texts.length > 0) {
                    srcTd.appendChild(UI.makeEl("div", "meta-note", `Anchor: ${u.anchor_texts.join(" | ")}`));
                }
                tr.appendChild(srcTd);

                const unwrapTd = document.createElement("td");
                if (u.was_unwrapped) {
                    unwrapTd.appendChild(UI.makeEl("div", "mono", (u.unwrap_reasons || []).join(", ")));
                    unwrapTd.appendChild(UI.makeEl("div", "meta-note mono", `From: ${u.original_defanged_url}`));
                } else {
                    unwrapTd.textContent = "—";
                }
                tr.appendChild(unwrapTd);

                const flagsTd = document.createElement("td");
                const flags = u.risk_flags || [];
                flagsTd.textContent = flags.length ? flags.join(", ") : "None";
                tr.appendChild(flagsTd);

                const riskTd = document.createElement("td");
                riskTd.appendChild(UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(u.risk_level)}`, u.risk_level || "INFO"));
                tr.appendChild(riskTd);

                tbody.appendChild(tr);
            }
        }

        card.classList.remove("hidden");
    }

    function looksLikeRawEmail(text) {
        return /^(Return-Path|Received|From|To|Subject|MIME-Version|Content-Type):/im.test(text);
    }

    loadSampleBtn.addEventListener("click", () => {
        fileInput.value = "";
        rawInput.value = UI.SAMPLE_EMAIL;
        UI.hideBanner(errorBanner);
    });

    clearBtn.addEventListener("click", () => {
        fileInput.value = "";
        rawInput.value = "";
        senderDomainInput.value = "";
        UI.hideBanner(errorBanner);
        card.classList.add("hidden");
    });

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(errorBanner);

        const hasFile = fileInput.files && fileInput.files.length > 0;
        const text = rawInput.value;
        if (!hasFile && !text.trim()) {
            UI.showBanner(errorBanner, "Please upload an .eml file or paste an email, HTML, or URLs.", true);
            return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = "Analyzing...";
        try {
            let res;
            if (hasFile) {
                const fd = new FormData();
                fd.append("file", fileInput.files[0]);
                res = await fetch("/api/urls/analyze", { method: "POST", body: fd });
            } else if (looksLikeRawEmail(text)) {
                res = await fetch("/api/urls/analyze", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: text })
                });
            } else if (text.includes("<") && text.includes(">")) {
                res = await fetch("/api/urls/analyze", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        html: text,
                        sender_domain: senderDomainInput.value.trim() || null
                    })
                });
            } else {
                res = await fetch("/api/urls/analyze", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({
                        text,
                        sender_domain: senderDomainInput.value.trim() || null
                    })
                });
            }

            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "URL analysis failed.", true);
                return;
            }
            renderUrlAnalysis(data);
        } catch (err) {
            UI.showBanner(errorBanner, `Request failed: ${err.message}`, true);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Analyze URLs (Offline)";
        }
    });

    utilDefangBtn.addEventListener("click", async () => {
        UI.hideBanner(errorBanner);
        const val = utilUrlInput.value.trim();
        if (!val) return;
        const res = await fetch("/api/urls/defang", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: val })
        });
        const data = await res.json();
        if (!res.ok) {
            UI.showBanner(errorBanner, data.error || "Defang failed.", true);
            return;
        }
        utilUrlOutput.replaceChildren();
        const box = UI.makeEl("div", "kv-item");
        box.appendChild(UI.makeEl("div", "kv-key", "Defanged URL"));
        box.appendChild(UI.makeEl("div", "kv-val mono", data.defanged_url));
        utilUrlOutput.appendChild(box);
        utilUrlOutput.classList.remove("hidden");
    });

    utilUnwrapBtn.addEventListener("click", async () => {
        UI.hideBanner(errorBanner);
        const val = utilUrlInput.value.trim();
        if (!val) return;
        const res = await fetch("/api/urls/unwrap", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ url: val })
        });
        const data = await res.json();
        if (!res.ok) {
            UI.showBanner(errorBanner, data.error || "Unwrap failed.", true);
            return;
        }
        utilUrlOutput.replaceChildren();
        const pairs = [
            ["Defanged Final URL", data.defanged_url],
            ["Unwrap Reasons", (data.unwrap_reasons && data.unwrap_reasons.length) ? data.unwrap_reasons.join(", ") : "None (not wrapped)"],
            ["Chain (Defanged)", (data.unwrapped_chain || []).join(" → ")]
        ];
        for (const [k, v] of pairs) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val mono", v));
            utilUrlOutput.appendChild(box);
        }
        utilUrlOutput.classList.remove("hidden");
    });

    // Support ?case_id=<id> deep-linking from Cases page
    const params = new URLSearchParams(window.location.search);
    const caseId = params.get("case_id");
    if (caseId) {
        fetch(`/api/cases/${encodeURIComponent(caseId)}/urls`)
            .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
            .then(({ ok, d }) => {
                if (!ok) {
                    UI.showBanner(errorBanner, d.error || "Unable to load case URLs.", true);
                    return;
                }
                renderUrlAnalysis(d.url_analysis);
            })
            .catch((err) => UI.showBanner(errorBanner, `Failed to load case URLs: ${err.message}`, true));
    }
})();
