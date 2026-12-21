(function () {
    const UI = window.PhishTriageUI;
    const form = document.getElementById("att-inspect-form");
    const fileInput = document.getElementById("att-file-input");
    const inputTypeSelect = document.getElementById("att-input-type");
    const rawEmailTextarea = document.getElementById("att-raw-email");
    const submitBtn = document.getElementById("att-submit-btn");
    const clearBtn = document.getElementById("att-clear-btn");
    const loadSampleBtn = document.getElementById("att-load-sample-btn");
    const errorBanner = document.getElementById("att-error-banner");
    const card = document.getElementById("att-results-card");

    const magicFileInput = document.getElementById("magic-file-input");
    const magicFilenameOverride = document.getElementById("magic-filename-override");
    const magicCheckBtn = document.getElementById("magic-check-btn");
    const magicCheckOutput = document.getElementById("magic-check-output");

    const SAMPLE_ATTACHMENT_EMAIL = [
        "Return-Path: <ship@parcel-alert.invalid>",
        "From: Shipping Notice <ship@parcel-alert.invalid>",
        "To: ops@northwind.example",
        "Subject: Delivery Label Copy (Double Extension Sample)",
        "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=\"att-sample-b\"",
        "",
        "--att-sample-b",
        "Content-Type: text/plain; charset=\"utf-8\"",
        "",
        "Please inspect the attached delivery label.",
        "",
        "--att-sample-b",
        "Content-Type: application/octet-stream",
        "Content-Transfer-Encoding: base64",
        "Content-Disposition: attachment; filename=\"delivery_label.pdf.exe\"",
        "",
        "SU5FUlQgVEVYVCBPTkxZIC0gTk9UIEVYRUNVVEFCTEUuCg==",
        "--att-sample-b--"
    ].join("\r\n");

    function describeDeepChecks(att) {
        const notes = [];
        if (att.zip_report && att.zip_report.is_zip) {
            const z = att.zip_report;
            notes.push(`ZIP: ${z.entry_count} entries, ${z.compression_ratio}x${z.bomb_detected ? " [BOMB]" : ""}`);
        }
        if (att.macro_report && att.macro_report.checked) {
            const m = att.macro_report;
            if (m.has_macros || m.dde_detected) {
                notes.push(`Macros(${m.backend}): streams=${(m.vba_streams || []).length}${m.dde_detected ? ", DDE" : ""}`);
            } else {
                notes.push(`Macro scan(${m.backend}): clean`);
            }
        }
        if (att.pdf_report && att.pdf_report.is_pdf) {
            const p = att.pdf_report;
            const toks = p.suspicious_tokens || [];
            notes.push(toks.length ? `PDF: ${toks.join(", ")}` : "PDF: clean");
        }
        if (att.html_report && att.html_report.is_html_or_svg) {
            const h = att.html_report;
            const toks = h.suspicious_tokens || [];
            notes.push(toks.length ? `HTML/SVG: ${toks.join(", ")}` : "HTML/SVG: clean");
        }
        if (!att.inspected_from_bytes) {
            notes.push("Metadata-only (stored case)");
        }
        return notes.length ? notes.join(" | ") : "—";
    }

    function renderAttachmentReport(report) {
        if (!report) {
            card.classList.add("hidden");
            return;
        }
        const badge = document.getElementById("att-guardrails-badge");
        const summaryGrid = document.getElementById("att-summary-grid");
        const findingsWrap = document.getElementById("att-findings-wrap");
        const findingsList = document.getElementById("att-findings-list");
        const tbody = document.getElementById("att-table-body");

        badge.textContent = `Mode: ${report.analysis_mode || "offline"} · Executed: ${report.executed ? "YES" : "False"} · Written to Disk: ${report.written_to_disk ? "YES" : "False"}`;

        summaryGrid.replaceChildren();
        const stats = [
            ["Attachments", String(report.attachment_count ?? 0)],
            ["Suspicious", String(report.suspicious_count ?? 0)],
            ["Type Mismatches", String(report.mismatch_count ?? 0)],
            ["Double Extensions", String(report.double_extension_count ?? 0)],
            ["Macros / DDE", String(report.macro_count ?? 0)],
            ["ZIP Bombs", String(report.zip_bomb_count ?? 0)]
        ];
        for (const [label, value] of stats) {
            const box = UI.makeEl("div", "stat-card");
            box.appendChild(UI.makeEl("div", "stat-label", label));
            box.appendChild(UI.makeEl("div", "stat-value", value));
            summaryGrid.appendChild(box);
        }

        findingsList.replaceChildren();
        const findings = report.findings || [];
        if (findings.length === 0) {
            findingsWrap.classList.add("hidden");
        } else {
            for (const f of findings) {
                findingsList.appendChild(
                    UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(f.severity)}`, `[${f.severity}] ${f.title}`)
                );
            }
            findingsWrap.classList.remove("hidden");
        }

        tbody.replaceChildren();
        const items = report.attachments || [];
        if (items.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No attachments found in this message.");
            td.colSpan = 8;
            tr.appendChild(td);
            tbody.appendChild(tr);
        } else {
            for (const att of items) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "", String(att.index)));
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(att.filename || "(unnamed)")));
                tr.appendChild(
                    UI.makeEl("td", "mono", `${UI.escapeText(att.declared_content_type)} (${UI.escapeText(att.declared_extension)})`)
                );
                tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(att.detected_magic_type)));
                tr.appendChild(UI.makeEl("td", "mono", `${att.entropy ?? 0} / ${UI.formatBytes(att.size)}`));
                tr.appendChild(UI.makeEl("td", "mono", describeDeepChecks(att)));
                tr.appendChild(UI.makeEl("td", "mono", (att.risk_flags && att.risk_flags.length) ? att.risk_flags.join(", ") : "None"));

                const riskTd = document.createElement("td");
                riskTd.appendChild(UI.makeEl("span", `badge ${UI.urlRiskBadgeClass(att.risk_level)}`, att.risk_level || "INFO"));
                tr.appendChild(riskTd);

                tbody.appendChild(tr);
            }
        }

        card.classList.remove("hidden");
    }

    loadSampleBtn.addEventListener("click", () => {
        fileInput.value = "";
        rawEmailTextarea.value = SAMPLE_ATTACHMENT_EMAIL;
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
            UI.showBanner(errorBanner, "Please select an .eml/attachment file or paste raw email source.", true);
            return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = "Inspecting...";
        try {
            let res;
            if (hasFile) {
                const fd = new FormData();
                fd.append("file", fileInput.files[0]);
                if (inputTypeSelect.value !== "auto") {
                    fd.append("input_type", inputTypeSelect.value);
                }
                res = await fetch("/api/attachments/inspect", { method: "POST", body: fd });
            } else {
                res = await fetch("/api/attachments/inspect", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: rawText })
                });
            }
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(errorBanner, data.error || "Attachment inspection failed.", true);
                return;
            }
            renderAttachmentReport(data);
        } catch (err) {
            UI.showBanner(errorBanner, `Request failed: ${err.message}`, true);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Inspect in Memory";
        }
    });

    magicCheckBtn.addEventListener("click", async () => {
        UI.hideBanner(errorBanner);
        const file = magicFileInput.files && magicFileInput.files[0];
        if (!file) {
            UI.showBanner(errorBanner, "Please choose a file for magic-byte inspection.", true);
            return;
        }
        const fd = new FormData();
        fd.append("attachment", file);
        if (magicFilenameOverride.value.trim()) {
            fd.append("filename", magicFilenameOverride.value.trim());
        }
        const res = await fetch("/api/attachments/magic-check", { method: "POST", body: fd });
        const data = await res.json();
        if (!res.ok) {
            UI.showBanner(errorBanner, data.error || "Magic check failed.", true);
            return;
        }
        magicCheckOutput.replaceChildren();
        const rows = [
            ["Filename", UI.escapeText(data.filename)],
            ["Detected Magic", UI.escapeText(data.detected_magic_type)],
            ["Declared Extension", UI.escapeText(data.declared_extension)],
            ["Double Extension", String(data.has_double_extension)],
            ["Magic vs Extension Mismatch", String(data.magic_vs_extension_mismatch)],
            ["Declared MIME Mismatch", String(data.declared_mime_mismatch)],
            ["Entropy / Size", `${data.entropy} / ${UI.formatBytes(data.size)}`]
        ];
        for (const [k, v] of rows) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val mono", v));
            magicCheckOutput.appendChild(box);
        }
        magicCheckOutput.classList.remove("hidden");
    });

    // Support ?case_id=<id> deep-linking from Cases page
    const params = new URLSearchParams(window.location.search);
    const caseId = params.get("case_id");
    if (caseId) {
        fetch(`/api/cases/${encodeURIComponent(caseId)}/attachments`)
            .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
            .then(({ ok, d }) => {
                if (!ok) {
                    UI.showBanner(errorBanner, d.error || "Unable to load case attachments.", true);
                    return;
                }
                renderAttachmentReport(d.attachment_inspection);
            })
            .catch((err) => UI.showBanner(errorBanner, `Failed to load case attachments: ${err.message}`, true));
    }
})();
