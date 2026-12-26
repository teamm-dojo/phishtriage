(function () {
    const UI = window.PhishTriageUI;
    const mboxForm = document.getElementById("mbox-import-form");
    const mboxFileInput = document.getElementById("mbox-file-input");
    const mboxMaxMessages = document.getElementById("mbox-max-messages");
    const mboxPriority = document.getElementById("mbox-priority");
    const mboxActor = document.getElementById("mbox-actor");
    const mboxSaveCases = document.getElementById("mbox-save-cases");
    const mboxSkipDuplicates = document.getElementById("mbox-skip-duplicates");
    const mboxImportBtn = document.getElementById("mbox-import-btn");

    const sampleCategoryFilter = document.getElementById("sample-category-filter");
    const sampleSelect = document.getElementById("sample-select");
    const sampleDescription = document.getElementById("sample-description");
    const sampleObservations = document.getElementById("sample-observations");
    const sampleSaveCases = document.getElementById("sample-save-cases");
    const sampleImportBtn = document.getElementById("sample-import-btn");

    const imapStatusBadge = document.getElementById("imap-status-badge");
    const imapStatusSummary = document.getElementById("imap-status-summary");
    const imapUsernameInput = document.getElementById("imap-username-input");
    const imapPasswordInput = document.getElementById("imap-password-input");
    const imapMailboxInput = document.getElementById("imap-mailbox-input");
    const imapIntervalInput = document.getElementById("imap-interval-input");
    const imapTestBtn = document.getElementById("imap-test-btn");
    const imapSyncBtn = document.getElementById("imap-sync-btn");
    const imapPollStartBtn = document.getElementById("imap-poll-start-btn");
    const imapPollStopBtn = document.getElementById("imap-poll-stop-btn");

    const ingestionErrorBanner = document.getElementById("ingestion-error-banner");
    const ingestionStatusBanner = document.getElementById("ingestion-status-banner");
    const batchResultsPanel = document.getElementById("batch-results-panel");
    const batchResultsHeading = document.getElementById("batch-results-heading");
    const batchResultsMeta = document.getElementById("batch-results-meta");
    const batchSummaryGrid = document.getElementById("batch-summary-grid");
    const batchWarningsList = document.getElementById("batch-warnings-list");
    const batchItemsBody = document.getElementById("batch-items-body");

    let loadedSamples = [];

    function renderSampleDetails() {
        if (!sampleSelect || !sampleDescription || !sampleObservations) return;
        const sample = loadedSamples.find((s) => s.id === sampleSelect.value);
        sampleObservations.replaceChildren();
        if (!sample) {
            sampleDescription.textContent = "Select a synthetic fixture to view its description.";
            return;
        }
        sampleDescription.textContent = `[${sample.category} · ${sample.source_type} · ${sample.level}] ${sample.description}`;
        for (const obs of sample.expected_observations || []) {
            sampleObservations.appendChild(UI.makeEl("span", "badge badge-info", obs));
        }
    }

    async function loadSamples(category = "") {
        const params = new URLSearchParams();
        if (category) params.set("category", category);
        const query = params.toString() ? `?${params.toString()}` : "";
        try {
            const res = await fetch(`/api/samples${query}`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(ingestionErrorBanner, data.error || "Failed to load samples.", true);
                return;
            }
            loadedSamples = data.items || [];
            sampleSelect.replaceChildren();
            if (loadedSamples.length === 0) {
                const opt = document.createElement("option");
                opt.value = "";
                opt.textContent = "No samples available";
                sampleSelect.appendChild(opt);
            } else {
                for (const s of loadedSamples) {
                    const opt = document.createElement("option");
                    opt.value = s.id;
                    opt.textContent = `${s.name} (${s.category})`;
                    sampleSelect.appendChild(opt);
                }
            }
            renderSampleDetails();
        } catch (err) {
            UI.showBanner(ingestionErrorBanner, `Failed to load samples: ${err.message}`, true);
        }
    }

    function renderBatchResult(batch) {
        batchResultsHeading.textContent = `Batch ${batch.batch_id} — ${batch.source_name}`;
        batchResultsMeta.textContent =
            `${batch.source_type} · ${batch.duration_ms} ms` +
            (batch.truncated ? " · TRUNCATED" : "");

        batchSummaryGrid.replaceChildren();
        const stats = [
            ["Discovered", batch.total_discovered ?? "—"],
            ["Processed", batch.processed_count],
            ["Parsed", batch.parsed_count],
            ["Persisted", batch.persisted_count],
            ["Failed", batch.failed_count],
            ["Skipped", batch.skipped_count],
            ["Duplicates", batch.duplicate_count]
        ];
        for (const [label, value] of stats) {
            const card = UI.makeEl("div", "stat-card");
            card.appendChild(UI.makeEl("div", "stat-label", label));
            card.appendChild(UI.makeEl("div", "stat-value", String(value)));
            batchSummaryGrid.appendChild(card);
        }

        batchWarningsList.replaceChildren();
        for (const w of batch.warnings || []) {
            batchWarningsList.appendChild(UI.makeEl("span", "badge badge-warn", w));
        }

        batchItemsBody.replaceChildren();
        for (const item of batch.items || []) {
            const tr = document.createElement("tr");
            tr.appendChild(UI.makeEl("td", "", String(item.index)));
            tr.appendChild(UI.makeEl("td", "", UI.escapeText(item.subject)));
            tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(item.sender)));
            tr.appendChild(
                UI.makeEl("td", "mono", item.raw_sha256 ? item.raw_sha256.slice(0, 12) + "…" : "—")
            );

            const statusTd = document.createElement("td");
            const sCls = item.status === "PARSED"
                ? "badge-ok"
                : (item.status === "SKIPPED" ? "badge-warn" : "badge-danger");
            statusTd.appendChild(UI.makeEl("span", `badge ${sCls}`, item.status));
            if (item.duplicate && item.duplicate.is_duplicate) {
                statusTd.appendChild(document.createTextNode(" "));
                statusTd.appendChild(UI.makeEl("span", "badge badge-warn", "DUP"));
            }
            tr.appendChild(statusTd);

            const caseTd = document.createElement("td");
            if (item.persisted && item.case_id && item.case_reference) {
                const link = UI.makeEl("a", "link-btn mono", item.case_reference);
                link.href = `/cases?case_id=${encodeURIComponent(item.case_id)}`;
                caseTd.appendChild(link);
            } else {
                caseTd.textContent = "—";
            }
            tr.appendChild(caseTd);

            const notesTd = document.createElement("td");
            const details = [];
            if (item.error) details.push(item.error);
            for (const w of item.warnings || []) details.push(w);
            notesTd.textContent = details.length ? details.join(" | ") : "OK";
            tr.appendChild(notesTd);

            batchItemsBody.appendChild(tr);
        }

        batchResultsPanel.classList.remove("hidden");
        if (window.PhishTriageAlerts) {
            for (const item of batch.items || []) {
                if (item.risk_assessment) {
                    window.PhishTriageAlerts.notifyFromResult(item);
                }
            }
            if ((batch.persisted_count || 0) > 0) {
                window.PhishTriageAlerts.refresh({ autoOpen: false });
            }
        }
    }

    mboxForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(ingestionErrorBanner);
        UI.hideBanner(ingestionStatusBanner);

        const file = mboxFileInput && mboxFileInput.files && mboxFileInput.files[0];
        if (!file) {
            UI.showBanner(ingestionErrorBanner, "Please select an .mbox or .mbx file.", true);
            return;
        }

        const formData = new FormData();
        formData.append("file", file);
        formData.append("save_as_case", mboxSaveCases.checked ? "true" : "false");
        formData.append("skip_duplicates", mboxSkipDuplicates.checked ? "true" : "false");
        formData.append("priority", mboxPriority.value || "MEDIUM");
        if (mboxActor.value.trim()) formData.append("actor", mboxActor.value.trim());
        if (mboxMaxMessages.value.trim()) formData.append("max_messages", mboxMaxMessages.value.trim());

        mboxImportBtn.disabled = true;
        mboxImportBtn.textContent = "Importing...";
        try {
            const res = await fetch("/api/ingestion/mbox", { method: "POST", body: formData });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(ingestionErrorBanner, data.error || "MBOX import failed.", true);
                return;
            }
            renderBatchResult(data);
            UI.showBanner(
                ingestionStatusBanner,
                `MBOX imported: ${data.parsed_count} parsed, ${data.persisted_count} saved, ${data.failed_count} failed, ${data.skipped_count} skipped.`,
                false
            );
        } catch (err) {
            UI.showBanner(ingestionErrorBanner, `MBOX import failed: ${err.message}`, true);
        } finally {
            mboxImportBtn.disabled = false;
            mboxImportBtn.textContent = "Import MBOX";
        }
    });

    sampleCategoryFilter.addEventListener("change", () => loadSamples(sampleCategoryFilter.value));
    sampleSelect.addEventListener("change", renderSampleDetails);

    sampleImportBtn.addEventListener("click", async () => {
        UI.hideBanner(ingestionErrorBanner);
        UI.hideBanner(ingestionStatusBanner);
        const sampleId = sampleSelect.value;
        if (!sampleId) {
            UI.showBanner(ingestionErrorBanner, "Please select a synthetic sample.", true);
            return;
        }
        sampleImportBtn.disabled = true;
        sampleImportBtn.textContent = "Importing...";
        try {
            const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}/ingest`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ save_as_case: sampleSaveCases.checked })
            });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(ingestionErrorBanner, data.error || "Sample import failed.", true);
                return;
            }
            renderBatchResult(data);
            UI.showBanner(
                ingestionStatusBanner,
                `Sample '${sampleId}' imported (${data.parsed_count} parsed, ${data.persisted_count} saved).`,
                false
            );
        } catch (err) {
            UI.showBanner(ingestionErrorBanner, `Sample import failed: ${err.message}`, true);
        } finally {
            sampleImportBtn.disabled = false;
            sampleImportBtn.textContent = "Import Sample";
        }
    });

    loadSamples("");

    function renderImapStatus(st) {
        if (!imapStatusBadge || !st) return;
        imapStatusBadge.classList.remove("badge-ok", "badge-warn", "badge-danger", "badge-muted");
        if (st.polling_active) {
            imapStatusBadge.classList.add("badge-ok");
            imapStatusBadge.textContent = `Auto-Polling (${st.poll_interval_seconds}s)`;
        } else if (st.configured) {
            imapStatusBadge.classList.add("badge-warn");
            imapStatusBadge.textContent = "Configured · Manual / Idle";
        } else {
            imapStatusBadge.classList.add("badge-muted");
            imapStatusBadge.textContent = "Credentials Needed";
        }

        if (imapMailboxInput && st.mailbox && !imapMailboxInput.matches(":focus")) {
            imapMailboxInput.value = st.mailbox;
        }
        if (imapIntervalInput && st.poll_interval_seconds && !imapIntervalInput.matches(":focus")) {
            imapIntervalInput.value = String(st.poll_interval_seconds);
        }

        if (imapStatusSummary) {
            const acct = st.username_masked || "not set";
            const last = st.last_run_at ? `Last run: ${UI.formatUtcShort(st.last_run_at)} (${st.last_status})` : "Never synced yet";
            imapStatusSummary.textContent =
                `${st.host}:${st.port} · Account: ${acct} · Mailbox: ${st.mailbox} (${st.search_criteria}, read-only) · ${last} · Saved: ${st.total_persisted || 0} case(s), Skipped dupes: ${st.total_skipped_duplicates || 0}`;
        }
    }

    function buildImapPayload(extra) {
        const body = Object.assign({}, extra || {});
        const user = imapUsernameInput && imapUsernameInput.value.trim();
        const pw = imapPasswordInput && imapPasswordInput.value.trim();
        const mbx = imapMailboxInput && imapMailboxInput.value.trim();
        const interval = imapIntervalInput && imapIntervalInput.value.trim();
        if (user) body.username = user;
        if (pw) body.app_password = pw;
        if (mbx) body.mailbox = mbx;
        if (interval && /^\d+$/.test(interval)) body.poll_interval_seconds = Number(interval);
        return body;
    }

    async function loadImapStatus() {
        if (!imapStatusBadge) return;
        try {
            const res = await fetch("/api/ingestion/imap/status");
            if (res.ok) {
                renderImapStatus(await res.json());
            }
        } catch (_) {
            // ignore offline error
        }
    }

    if (imapTestBtn) {
        imapTestBtn.addEventListener("click", async () => {
            UI.hideBanner(ingestionErrorBanner);
            UI.hideBanner(ingestionStatusBanner);
            imapTestBtn.disabled = true;
            imapTestBtn.textContent = "Testing...";
            try {
                const res = await fetch("/api/ingestion/imap/test", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(buildImapPayload())
                });
                const data = await res.json();
                if (!res.ok) {
                    UI.showBanner(ingestionErrorBanner, data.error || "IMAP connection test failed.", true);
                    return;
                }
                UI.showBanner(
                    ingestionStatusBanner,
                    `Gmail IMAP TLS verified (${data.host}:${data.port}, ${data.mailbox} read-only): ${data.matching_count} ${data.search_criteria} message(s) found.`,
                    false
                );
            } catch (err) {
                UI.showBanner(ingestionErrorBanner, `IMAP test error: ${err.message}`, true);
            } finally {
                imapTestBtn.disabled = false;
                imapTestBtn.textContent = "Test Connection";
            }
        });
    }

    if (imapSyncBtn) {
        imapSyncBtn.addEventListener("click", async () => {
            UI.hideBanner(ingestionErrorBanner);
            UI.hideBanner(ingestionStatusBanner);
            imapSyncBtn.disabled = true;
            imapSyncBtn.textContent = "Syncing...";
            try {
                const res = await fetch("/api/ingestion/imap/sync", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(buildImapPayload({ save_as_case: true, skip_duplicates: true }))
                });
                const data = await res.json();
                if (!res.ok) {
                    UI.showBanner(ingestionErrorBanner, data.error || "Gmail IMAP sync failed.", true);
                    await loadImapStatus();
                    return;
                }
                if (data.status) renderImapStatus(data.status);
                if (data.batch) renderBatchResult(data.batch);
                if (window.PhishTriageAlerts && typeof window.PhishTriageAlerts.refresh === "function") {
                    window.PhishTriageAlerts.refresh();
                }
                const b = data.batch || {};
                UI.showBanner(
                    ingestionStatusBanner,
                    `Gmail IMAP synced: ${b.processed_count || 0} fetched, ${b.persisted_count || 0} new case(s) saved, ${b.skipped_count || 0} duplicate(s) skipped.`,
                    false
                );
            } catch (err) {
                UI.showBanner(ingestionErrorBanner, `Gmail IMAP sync error: ${err.message}`, true);
            } finally {
                imapSyncBtn.disabled = false;
                imapSyncBtn.textContent = "Sync Gmail Inbox Now";
            }
        });
    }

    if (imapPollStartBtn) {
        imapPollStartBtn.addEventListener("click", async () => {
            UI.hideBanner(ingestionErrorBanner);
            UI.hideBanner(ingestionStatusBanner);
            try {
                const res = await fetch("/api/ingestion/imap/poller", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify(buildImapPayload({ action: "start" }))
                });
                const data = await res.json();
                if (!res.ok) {
                    UI.showBanner(ingestionErrorBanner, data.error || "Failed to start auto-poller.", true);
                    return;
                }
                renderImapStatus(data);
                UI.showBanner(ingestionStatusBanner, `Gmail IMAP background auto-polling started (${data.poll_interval_seconds}s interval).`, false);
            } catch (err) {
                UI.showBanner(ingestionErrorBanner, `Start poller error: ${err.message}`, true);
            }
        });
    }

    if (imapPollStopBtn) {
        imapPollStopBtn.addEventListener("click", async () => {
            UI.hideBanner(ingestionErrorBanner);
            UI.hideBanner(ingestionStatusBanner);
            try {
                const res = await fetch("/api/ingestion/imap/poller", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ action: "stop" })
                });
                const data = await res.json();
                if (!res.ok) {
                    UI.showBanner(ingestionErrorBanner, data.error || "Failed to pause auto-poller.", true);
                    return;
                }
                renderImapStatus(data);
                UI.showBanner(ingestionStatusBanner, "Gmail IMAP background auto-polling paused.", false);
            } catch (err) {
                UI.showBanner(ingestionErrorBanner, `Stop poller error: ${err.message}`, true);
            }
        });
    }

    loadImapStatus();
})();
