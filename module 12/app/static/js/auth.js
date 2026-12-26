(function () {
    const UI = window.PhishTriageUI;
    const form = document.getElementById("auth-analyze-form");
    const fileInput = document.getElementById("auth-file-input");
    const rawEmailTextarea = document.getElementById("auth-raw-email");
    const submitBtn = document.getElementById("auth-submit-btn");
    const clearBtn = document.getElementById("auth-clear-btn");
    const loadSampleBtn = document.getElementById("auth-load-sample-btn");
    const errorBanner = document.getElementById("auth-error-banner");
    const card = document.getElementById("auth-analysis-card");

    const dkimCheckForm = document.getElementById("dkim-check-form");
    const dkimRawHeader = document.getElementById("dkim-raw-header");
    const dkimCheckOutput = document.getElementById("dkim-check-output");

    function renderAuthAnalysis(auth) {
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
            { label: "SPF (Reported)", value: String(spf.reported_result || "missing").toUpperCase(), cls: UI.authBadgeClass(spf.reported_result) },
            { label: "DKIM (Reported)", value: String(dkim.reported_result || "missing").toUpperCase(), cls: UI.authBadgeClass(dkim.reported_result) },
            { label: "DMARC (Reported)", value: String(dmarc.reported_result || "missing").toUpperCase(), cls: UI.authBadgeClass(dmarc.reported_result) },
            { label: "Domain Alignment", value: String(auth.domain_alignment || "missing").toUpperCase(), cls: UI.authBadgeClass(auth.domain_alignment) },
            {
                label: "Independent Verification",
                value: auth.independent_verification ? "Verified" : "Not Verified",
                cls: auth.independent_verification ? "badge-ok" : "badge-warn"
            },
            { label: "Analysis Mode", value: String(auth.analysis_mode || "offline").toUpperCase(), cls: "badge-info" }
        ];
        for (const c of cards) {
            const box = UI.makeEl("div", "stat-card");
            box.appendChild(UI.makeEl("div", "stat-label", c.label));
            const valDiv = UI.makeEl("div", "stat-value");
            valDiv.appendChild(UI.makeEl("span", `badge ${c.cls}`, c.value));
            box.appendChild(valDiv);
            summaryGrid.appendChild(box);
        }

        detailsGrid.replaceChildren();
        const detailItems = [
            ["Visible From Domain", UI.escapeText(auth.visible_from_domain)],
            ["SPF Authenticated Domain", UI.escapeText(spf.authenticated_domain)],
            ["SPF Source Header", UI.escapeText(spf.source_header)],
            ["DKIM Signing Domain(s)", (dkim.signing_domains && dkim.signing_domains.length) ? dkim.signing_domains.join(", ") : "—"],
            ["DKIM Selector(s)", (dkim.selectors && dkim.selectors.length) ? dkim.selectors.join(", ") : "—"],
            ["DMARC Alignment Detail", UI.escapeText(dmarc.alignment_details)],
            ["DMARC Policy", UI.escapeText(dmarc.policy)],
            ["AuthServ-ID(s)", (auth.auth_serv_ids && auth.auth_serv_ids.length) ? auth.auth_serv_ids.join(", ") : "—"]
        ];
        for (const [k, v] of detailItems) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val mono", v));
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
                findingsList.appendChild(UI.makeEl("span", `badge ${cls}`, `[${f.severity}] ${f.title}`));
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
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(s.signing_domain)));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(s.selector)));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(s.algorithm)));
                tr.appendChild(UI.makeEl("td", "mono", (s.signed_headers && s.signed_headers.length) ? s.signed_headers.join(", ") : "—"));
                const checkTd = document.createElement("td");
                if (s.structural_valid) {
                    checkTd.appendChild(UI.makeEl("span", "badge badge-ok", "Structurally valid (not crypto verified)"));
                } else {
                    checkTd.appendChild(UI.makeEl("span", "badge badge-danger", (s.structural_issues || []).join(", ")));
                }
                tr.appendChild(checkTd);
                dkimBody.appendChild(tr);
            }
            dkimWrap.classList.remove("hidden");
        }

        card.classList.remove("hidden");
    }

    loadSampleBtn.addEventListener("click", () => {
        fileInput.value = "";
        rawEmailTextarea.value = UI.SAMPLE_EMAIL;
        UI.hideBanner(errorBanner);
    });

    clearBtn.addEventListener("click", () => {
        fileInput.value = "";
        rawEmailTextarea.value = "";
        UI.hideBanner(errorBanner);
        card.classList.add("hidden");
    });

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(errorBanner);

        const hasFile = fileInput.files && fileInput.files.length > 0;
        const rawText = rawEmailTextarea.value;
        if (!hasFile && !rawText.trim()) {
            UI.showBanner(errorBanner, "Please upload an .eml file or paste raw email content.", true);
            return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = "Analyzing...";
        try {
            let res;
            if (hasFile) {
                const fd = new FormData();
                fd.append("file", fileInput.files[0]);
                res = await fetch("/api/auth/analyze", { method: "POST", body: fd });
            } else {
                res = await fetch("/api/auth/analyze", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: rawText })
                });
            }
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "Authentication analysis failed.", true);
                return;
            }
            renderAuthAnalysis(data);
        } catch (err) {
            UI.showBanner(errorBanner, `Request failed: ${err.message}`, true);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Run Auth Analysis";
        }
    });

    dkimCheckForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(errorBanner);
        const headerVal = dkimRawHeader.value.trim();
        if (!headerVal) {
            UI.showBanner(errorBanner, "Please paste a DKIM-Signature header value.", true);
            return;
        }
        const res = await fetch("/api/auth/dkim-check", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ dkim_signature: headerVal })
        });
        const data = await res.json();
        if (!res.ok) {
            UI.showBanner(errorBanner, data.error || "DKIM check failed.", true);
            return;
        }
        dkimCheckOutput.replaceChildren();
        const rows = [
            ["Signing Domain (d=)", UI.escapeText(data.signing_domain)],
            ["Selector (s=)", UI.escapeText(data.selector)],
            ["Algorithm (a=)", UI.escapeText(data.algorithm)],
            ["Signed Headers (h=)", (data.signed_headers && data.signed_headers.length) ? data.signed_headers.join(", ") : "—"],
            ["Structural Valid", data.structural_valid ? "Yes (tags complete)" : `Issues: ${(data.structural_issues || []).join(", ")}`],
            ["Cryptographic Verified", "False (structural check only)"]
        ];
        for (const [k, v] of rows) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val mono", v));
            dkimCheckOutput.appendChild(box);
        }
        dkimCheckOutput.classList.remove("hidden");
    });

    // Support ?case_id=<id> deep-linking from Cases page
    const params = new URLSearchParams(window.location.search);
    const caseId = params.get("case_id");
    if (caseId) {
        fetch(`/api/cases/${encodeURIComponent(caseId)}/auth`)
            .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
            .then(({ ok, d }) => {
                if (!ok) {
                    UI.showBanner(errorBanner, d.error || "Unable to load case authentication.", true);
                    return;
                }
                renderAuthAnalysis(d.authentication);
            })
            .catch((err) => UI.showBanner(errorBanner, `Failed to load case auth: ${err.message}`, true));
    }
})();
