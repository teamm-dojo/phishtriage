(function () {
    const UI = window.PhishTriageUI;
    const form = document.getElementById("parse-form");
    const fileInput = document.getElementById("email-file");
    const dropzone = document.getElementById("dropzone");
    const browseBtn = document.getElementById("browse-btn");
    const selectedFileLabel = document.getElementById("selected-file-label");
    const rawEmailTextarea = document.getElementById("raw-email");
    const submitBtn = document.getElementById("submit-btn");
    const clearBtn = document.getElementById("clear-btn");
    const loadSampleBtn = document.getElementById("load-sample-btn");
    const errorBanner = document.getElementById("error-banner");
    const resultsSection = document.getElementById("results-section");
    const toggleHeadersBtn = document.getElementById("toggle-raw-headers");
    const unfoldedHeadersWrap = document.getElementById("unfolded-headers-wrap");

    const saveCaseBtn = document.getElementById("save-case-btn");
    const saveCaseTitle = document.getElementById("save-case-title");
    const saveCasePriority = document.getElementById("save-case-priority");
    const saveCaseActor = document.getElementById("save-case-actor");
    const saveCaseFeedback = document.getElementById("save-case-feedback");
    const initialDataEl = document.getElementById("initial-result-data");

    let lastSourceFile = null;
    let lastSourceText = "";

    function showError(message) {
        errorBanner.textContent = message;
        errorBanner.classList.remove("hidden");
    }

    function clearError() {
        errorBanner.textContent = "";
        errorBanner.classList.add("hidden");
    }

    function renderSummary(data) {
        const grid = document.getElementById("summary-grid");
        grid.replaceChildren();
        const headers = data.headers || {};
        const path = data.delivery_path || {};
        const attachments = data.attachments || [];

        const cards = [
            { label: "Subject", value: UI.escapeText(headers.subject) },
            { label: "From", value: UI.formatAddress(headers.sender) },
            { label: "Origin IP", value: UI.escapeText(path.origin_ip) },
            { label: "Relay Hops", value: String(path.hop_count ?? 0) },
            { label: "Attachments", value: String(attachments.length) },
            {
                label: "Sender Alignment",
                value: headers.sender_mismatch ? "Mismatch Detected" : "Aligned",
                badge: headers.sender_mismatch ? "badge-danger" : "badge-ok"
            }
        ];

        for (const item of cards) {
            const card = UI.makeEl("div", "stat-card");
            card.appendChild(UI.makeEl("div", "stat-label", item.label));
            const valDiv = UI.makeEl("div", "stat-value");
            if (item.badge) {
                valDiv.appendChild(UI.makeEl("span", `badge ${item.badge}`, item.value));
            } else {
                valDiv.textContent = item.value;
            }
            card.appendChild(valDiv);
            grid.appendChild(card);
        }
    }

    function renderSignals(data) {
        const card = document.getElementById("alerts-card");
        const list = document.getElementById("alerts-list");
        list.replaceChildren();

        const mismatchReasons = (data.headers && data.headers.mismatch_reasons) || [];
        const pathAnomalies = (data.delivery_path && data.delivery_path.anomalies) || [];
        const allSignals = [
            ...mismatchReasons.map((r) => ({ text: r, cls: "badge-danger" })),
            ...pathAnomalies.map((a) => ({ text: a, cls: "badge-warn" }))
        ];

        if (allSignals.length === 0) {
            card.classList.add("hidden");
            return;
        }

        for (const sig of allSignals) {
            list.appendChild(UI.makeEl("span", `badge ${sig.cls}`, sig.text));
        }
        card.classList.remove("hidden");
    }

    function renderHeaders(data) {
        const meta = document.getElementById("headers-meta");
        meta.replaceChildren();
        const h = data.headers || {};
        const items = [
            ["From", UI.formatAddress(h.sender)],
            ["Return-Path", UI.formatAddress(h.return_path)],
            ["Reply-To", UI.formatAddressList(h.reply_to)],
            ["To", UI.formatAddressList(h.to)],
            ["Cc", UI.formatAddressList(h.cc)],
            ["Date (UTC)", UI.escapeText(h.date_utc || h.date_raw)],
            ["Message-ID", UI.escapeText(h.message_id)],
            ["Content-Type", `${UI.escapeText(data.content_type)} (${data.is_multipart ? "multipart" : "single-part"})`],
            ["Raw Size", UI.formatBytes(data.raw_size_bytes)],
            ["X-Mailer / UA", UI.escapeText(h.x_mailer || h.user_agent)]
        ];

        for (const [k, v] of items) {
            const box = UI.makeEl("div", "kv-item");
            box.appendChild(UI.makeEl("div", "kv-key", k));
            box.appendChild(UI.makeEl("div", "kv-val", v));
            meta.appendChild(box);
        }

        const tbody = document.getElementById("unfolded-headers-body");
        tbody.replaceChildren();
        const unfolded = h.unfolded_headers || {};
        for (const [name, values] of Object.entries(unfolded)) {
            for (const val of values) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "mono", name));
                tr.appendChild(UI.makeEl("td", "mono", val));
                tbody.appendChild(tr);
            }
        }
    }

    function renderHops(data) {
        const path = data.delivery_path || {};
        const hops = path.hops || [];
        const summary = document.getElementById("transit-summary");
        summary.textContent = path.total_transit_seconds !== null && path.total_transit_seconds !== undefined
            ? `Total transit: ${path.total_transit_seconds}s`
            : "";

        const tbody = document.getElementById("hops-body");
        tbody.replaceChildren();

        if (hops.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No Received headers found.");
            td.colSpan = 7;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        for (const hop of hops) {
            const tr = document.createElement("tr");
            tr.appendChild(UI.makeEl("td", "", String(hop.hop_index)));

            const fromTd = document.createElement("td");
            const hostPart = hop.from_host || "—";
            const ipPart = hop.from_ip ? ` [${hop.from_ip}]` : "";
            fromTd.appendChild(UI.makeEl("span", "mono", `${hostPart}${ipPart}`));
            if (hop.is_private_source === true) {
                fromTd.appendChild(document.createTextNode(" "));
                fromTd.appendChild(UI.makeEl("span", "badge badge-warn", "private"));
            } else if (hop.is_private_source === false) {
                fromTd.appendChild(document.createTextNode(" "));
                fromTd.appendChild(UI.makeEl("span", "badge badge-ok", "public"));
            }
            tr.appendChild(fromTd);

            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(hop.helo)));
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(hop.by_host)));
            tr.appendChild(UI.makeEl("td", "", UI.escapeText(hop.protocol)));
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(hop.timestamp_utc || hop.timestamp_raw)));
            tr.appendChild(
                UI.makeEl(
                    "td",
                    "",
                    hop.delay_seconds !== null && hop.delay_seconds !== undefined ? `${hop.delay_seconds}s` : "—"
                )
            );
            tbody.appendChild(tr);
        }
    }

    function renderBody(data) {
        const body = data.body || {};
        document.getElementById("body-plain").textContent =
            body.plain_text || "(No text/plain body part present)";
        document.getElementById("body-html-source").textContent =
            body.html || "(No text/html body part present)";
        document.getElementById("body-html-frame").srcdoc =
            body.html || "<p style='font-family:sans-serif;color:#64748b'>No HTML body part present.</p>";
    }

    function renderAttachments(data) {
        const tbody = document.getElementById("attachments-body");
        tbody.replaceChildren();
        const attachments = data.attachments || [];

        if (attachments.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No attachments or inline files found.");
            td.colSpan = 6;
            tr.appendChild(td);
            tbody.appendChild(tr);
            return;
        }

        for (const att of attachments) {
            const tr = document.createElement("tr");
            tr.appendChild(UI.makeEl("td", "", UI.escapeText(att.filename || "(unnamed)")));
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(att.content_type)));
            const dispText = att.is_nested_message ? `${att.content_disposition} (nested .eml)` : att.content_disposition;
            tr.appendChild(UI.makeEl("td", "", UI.escapeText(dispText)));
            tr.appendChild(UI.makeEl("td", "", UI.formatBytes(att.size)));
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(att.sha256)));
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(att.md5)));
            tbody.appendChild(tr);
        }
    }

    function renderResult(data) {
        renderSummary(data);
        renderSignals(data);
        renderHeaders(data);
        renderHops(data);
        renderBody(data);
        renderAttachments(data);
        resultsSection.classList.remove("hidden");
    }

    browseBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        fileInput.click();
    });

    dropzone.addEventListener("click", () => fileInput.click());

    fileInput.addEventListener("change", () => {
        const file = fileInput.files && fileInput.files[0];
        selectedFileLabel.textContent = file
            ? `Selected file: ${file.name} (${UI.formatBytes(file.size)})`
            : "No file selected (supports RFC 5322 .eml / raw text up to 16 MB)";
    });

    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
    });

    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));

    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length > 0) {
            fileInput.files = e.dataTransfer.files;
            fileInput.dispatchEvent(new Event("change"));
        }
    });

    loadSampleBtn.addEventListener("click", () => {
        fileInput.value = "";
        fileInput.dispatchEvent(new Event("change"));
        rawEmailTextarea.value = UI.SAMPLE_EMAIL;
        clearError();
    });

    clearBtn.addEventListener("click", () => {
        fileInput.value = "";
        fileInput.dispatchEvent(new Event("change"));
        rawEmailTextarea.value = "";
        lastSourceFile = null;
        lastSourceText = "";
        UI.hideBanner(saveCaseFeedback);
        clearError();
        resultsSection.classList.add("hidden");
    });

    toggleHeadersBtn.addEventListener("click", () => {
        const isHidden = unfoldedHeadersWrap.classList.toggle("hidden");
        toggleHeadersBtn.textContent = isHidden
            ? "Show All Unfolded Headers"
            : "Hide Unfolded Headers";
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
            btn.classList.add("active");
            const tab = btn.getAttribute("data-tab");
            document.getElementById("body-plain-panel").classList.toggle("hidden", tab !== "plain");
            document.getElementById("body-html-source-panel").classList.toggle("hidden", tab !== "html-source");
            document.getElementById("body-html-preview-panel").classList.toggle("hidden", tab !== "html-preview");
        });
    });

    form.addEventListener("submit", async (e) => {
        e.preventDefault();
        clearError();

        const hasFile = fileInput.files && fileInput.files.length > 0;
        const rawText = rawEmailTextarea.value;
        if (!hasFile && !rawText.trim()) {
            showError("Please upload an .eml file or paste raw email content.");
            return;
        }

        submitBtn.disabled = true;
        submitBtn.textContent = "Parsing...";

        try {
            let response;
            if (hasFile) {
                const formData = new FormData();
                formData.append("file", fileInput.files[0]);
                response = await fetch("/parse", { method: "POST", body: formData });
            } else {
                response = await fetch("/parse", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ raw_email: rawText })
                });
            }

            const payload = await response.json();
            if (!response.ok) {
                showError(payload.error || "Failed to parse email.");
                return;
            }
            lastSourceFile = hasFile ? fileInput.files[0] : null;
            lastSourceText = hasFile ? "" : rawText;
            UI.hideBanner(saveCaseFeedback);
            renderResult(payload);
            if (window.PhishTriageAlerts) {
                const checkRes = hasFile
                    ? (() => {
                        const fd = new FormData();
                        fd.append("file", fileInput.files[0]);
                        return fetch("/api/scoring/evaluate", { method: "POST", body: fd });
                    })()
                    : fetch("/api/scoring/evaluate", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ raw_email: rawText })
                    });
                checkRes
                    .then((r) => (r.ok ? r.json() : null))
                    .then((scored) => {
                        if (scored) window.PhishTriageAlerts.notifyFromResult(scored);
                    })
                    .catch(() => {});
            }
        } catch (err) {
            showError(`Request failed: ${err.message}`);
        } finally {
            submitBtn.disabled = false;
            submitBtn.textContent = "Parse Email";
        }
    });

    if (saveCaseBtn) {
        saveCaseBtn.addEventListener("click", async () => {
            UI.hideBanner(saveCaseFeedback);
            const title = saveCaseTitle ? saveCaseTitle.value.trim() : "";
            const priority = saveCasePriority ? saveCasePriority.value : "MEDIUM";
            const actor = saveCaseActor ? saveCaseActor.value.trim() : "";

            saveCaseBtn.disabled = true;
            saveCaseBtn.textContent = "Saving...";
            try {
                let res;
                if (lastSourceFile) {
                    const formData = new FormData();
                    formData.append("file", lastSourceFile);
                    if (title) formData.append("title", title);
                    if (priority) formData.append("priority", priority);
                    if (actor) formData.append("actor", actor);
                    res = await fetch("/api/cases", { method: "POST", body: formData });
                } else if (lastSourceText && lastSourceText.trim()) {
                    res = await fetch("/api/cases", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({
                            raw_email: lastSourceText,
                            title: title || null,
                            priority,
                            actor: actor || null
                        })
                    });
                } else {
                    UI.showBanner(
                        saveCaseFeedback,
                        "Re-upload the .eml file or paste the raw email source before saving as a case.",
                        true
                    );
                    return;
                }

                const payload = await res.json();
                if (!res.ok) {
                    UI.showBanner(saveCaseFeedback, payload.error || "Failed to save case.", true);
                    return;
                }
                UI.showBanner(saveCaseFeedback, `Saved as case ${payload.case_reference}. View it on the Cases page.`, false);
                if (window.PhishTriageAlerts) {
                    window.PhishTriageAlerts.notifyFromResult(payload);
                    window.PhishTriageAlerts.refresh({ autoOpen: false });
                }
                if (saveCaseTitle) saveCaseTitle.value = "";
            } catch (err) {
                UI.showBanner(saveCaseFeedback, `Save failed: ${err.message}`, true);
            } finally {
                saveCaseBtn.disabled = false;
                saveCaseBtn.textContent = "Save as Case";
            }
        });
    }

    if (initialDataEl) {
        try {
            const initialParsed = JSON.parse(initialDataEl.textContent);
            lastSourceText = rawEmailTextarea ? rawEmailTextarea.value : "";
            renderResult(initialParsed);
        } catch (_) {
            // ignore malformed bootstrap JSON
        }
    }

    // Support ?case_id=<id> deep-linking from Cases page
    const params = new URLSearchParams(window.location.search);
    const caseId = params.get("case_id");
    if (caseId) {
        fetch(`/api/cases/${encodeURIComponent(caseId)}`)
            .then((r) => r.json().then((d) => ({ ok: r.ok, d })))
            .then(({ ok, d }) => {
                if (!ok) {
                    showError(d.error || "Unable to load case.");
                    return;
                }
                if (d.parsed_email) {
                    renderResult(d.parsed_email);
                }
            })
            .catch((err) => showError(`Failed to load case: ${err.message}`));
    }
})();
