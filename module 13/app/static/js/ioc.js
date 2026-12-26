(function () {
    const UI = window.PhishTriageUI;

    const statsGrid = document.getElementById("ioc-stats-grid");
    const typeDist = document.getElementById("ioc-type-distribution");
    const recentList = document.getElementById("ioc-recent-list");
    const overviewFeedback = document.getElementById("ioc-overview-feedback");
    const indexCasesBtn = document.getElementById("ioc-index-cases-btn");
    const refreshBtn = document.getElementById("ioc-refresh-btn");

    const searchInput = document.getElementById("ioc-search-input");
    const typeFilter = document.getElementById("ioc-type-filter");
    const classFilter = document.getElementById("ioc-class-filter");
    const feedFilter = document.getElementById("ioc-feed-filter");
    const sharedFilter = document.getElementById("ioc-shared-filter");
    const sortSelect = document.getElementById("ioc-sort-select");
    const searchBtn = document.getElementById("ioc-search-btn");
    const exportCsvLink = document.getElementById("ioc-export-csv-link");
    const inventoryError = document.getElementById("ioc-inventory-error");
    const tableBody = document.getElementById("ioc-table-body");
    const paginationInfo = document.getElementById("ioc-pagination-info");
    const prevBtn = document.getElementById("ioc-prev-btn");
    const nextBtn = document.getElementById("ioc-next-btn");

    const detailCard = document.getElementById("ioc-detail-card");
    const detailTitle = document.getElementById("ioc-detail-title");
    const detailId = document.getElementById("ioc-detail-id");
    const detailCloseBtn = document.getElementById("ioc-detail-close-btn");
    const detailMeta = document.getElementById("ioc-detail-meta");
    const detailFeeds = document.getElementById("ioc-detail-feeds");
    const detailCases = document.getElementById("ioc-detail-cases");
    const detailOccurrences = document.getElementById("ioc-detail-occurrences");

    const bundledSelect = document.getElementById("bundled-feed-select");
    const feedModeSelect = document.getElementById("feed-import-mode");
    const importBundledBtn = document.getElementById("import-bundled-feed-btn");
    const feedUploadForm = document.getElementById("feed-upload-form");
    const feedFileInput = document.getElementById("feed-file-input");
    const feedNameInput = document.getElementById("feed-name-input");
    const feedVersionInput = document.getElementById("feed-version-input");
    const feedFeedback = document.getElementById("feed-import-feedback");
    const feedSummaryGrid = document.getElementById("feed-import-summary");
    const feedsTableBody = document.getElementById("feeds-table-body");

    let currentPage = 1;
    let totalPages = 0;

    function sigBadgeClass(sig) {
        const s = String(sig || "informational").toLowerCase();
        if (s === "strong") return "badge-danger";
        if (s === "moderate") return "badge-warn";
        if (s === "weak") return "badge-info";
        return "badge-muted";
    }

    function feedBadgeClass(status) {
        const s = String(status || "no_match").toLowerCase();
        if (s === "matched") return "badge-danger";
        if (s === "conflicting_match") return "badge-warn";
        if (s === "expired_match") return "badge-muted";
        if (s === "feed_unavailable") return "badge-muted";
        return "badge-ok";
    }

    function buildStatCard(label, value) {
        const card = UI.makeEl("div", "summary-item");
        card.appendChild(UI.makeEl("div", "summary-label", label));
        card.appendChild(UI.makeEl("div", "summary-value mono", String(value)));
        return card;
    }

    function buildQueryParams(page) {
        const params = new URLSearchParams();
        if (page) params.set("page", String(page));
        const q = searchInput.value.trim();
        if (q) params.set("q", q);
        if (typeFilter.value) params.set("type", typeFilter.value);
        if (classFilter.value) params.set("classification", classFilter.value);
        if (feedFilter.value) params.set("feed_matched", feedFilter.value);
        if (sharedFilter.value && sharedFilter.value !== "0") {
            params.set("min_cases", sharedFilter.value);
        }
        params.set("sort_by", sortSelect.value || "last_seen_at");
        params.set("sort_dir", sortSelect.value === "indicator_type" ? "asc" : "desc");
        return params;
    }

    async function loadStats() {
        try {
            const res = await fetch("/api/iocs/stats");
            const data = await res.json();
            if (!res.ok) return;

            statsGrid.replaceChildren(
                buildStatCard("Unique Indicators", data.total_unique_iocs ?? 0),
                buildStatCard("Shared (2+ Cases)", data.shared_across_cases ?? 0),
                buildStatCard("Feed-Listed IOCs", data.feed_listed_count ?? 0),
                buildStatCard("Total Occurrences", data.total_occurrences ?? 0),
                buildStatCard("Imported Feeds", data.feed_count ?? 0),
                buildStatCard("Feed Indicators", data.total_feed_indicators ?? 0)
            );

            typeDist.replaceChildren();
            const byType = data.by_type || {};
            const keys = Object.keys(byType);
            if (keys.length === 0) {
                typeDist.appendChild(UI.makeEl("span", "meta-note", "No indicators indexed yet."));
            } else {
                for (const k of keys) {
                    typeDist.appendChild(UI.makeEl("span", "badge badge-info", `${k}: ${byType[k]}`));
                }
            }

            recentList.replaceChildren();
            const recent = data.recently_observed || [];
            if (recent.length === 0) {
                recentList.appendChild(UI.makeEl("span", "meta-note", "No recent observations."));
            } else {
                for (const item of recent) {
                    const btn = UI.makeEl(
                        "button",
                        `badge ${sigBadgeClass(item.significance)}`,
                        `[${item.indicator_type}] ${item.display_value}`
                    );
                    btn.type = "button";
                    btn.style.cursor = "pointer";
                    btn.addEventListener("click", () => openIocDetail(item.ioc_id));
                    recentList.appendChild(btn);
                }
            }
        } catch (_) {
            // handled silently on overview refresh
        }
    }

    async function loadIocs(page = 1) {
        UI.hideBanner(inventoryError);
        currentPage = page;
        const params = buildQueryParams(page);
        if (exportCsvLink) {
            const expParams = buildQueryParams(null);
            exportCsvLink.href = `/api/iocs/export?${expParams.toString()}`;
        }

        try {
            const res = await fetch(`/api/iocs?${params.toString()}`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inventoryError, data.error || "Failed to load IOC inventory.", true);
                return;
            }
            renderIocTable(data);
        } catch (err) {
            UI.showBanner(inventoryError, `Failed to load IOCs: ${err.message}`, true);
        }
    }

    function renderIocTable(data) {
        tableBody.replaceChildren();
        const items = data.items || [];
        totalPages = data.total_pages || 0;

        if (items.length === 0) {
            const tr = document.createElement("tr");
            const td = UI.makeEl("td", "meta-note", "No matching indicators found.");
            td.colSpan = 9;
            tr.appendChild(td);
            tableBody.appendChild(tr);
        } else {
            for (const item of items) {
                const tr = document.createElement("tr");
                tr.appendChild(UI.makeEl("td", "mono", item.indicator_type));

                const valTd = UI.makeEl("td", "mono", item.display_value);
                valTd.style.wordBreak = "break-all";
                tr.appendChild(valTd);

                const clsTd = document.createElement("td");
                clsTd.appendChild(UI.makeEl("span", "badge badge-muted", item.classification));
                tr.appendChild(clsTd);

                const sigTd = document.createElement("td");
                sigTd.appendChild(
                    UI.makeEl("span", `badge ${sigBadgeClass(item.significance)}`, item.significance)
                );
                tr.appendChild(sigTd);

                tr.appendChild(UI.makeEl("td", "mono", String(item.distinct_case_count ?? 0)));
                tr.appendChild(UI.makeEl("td", "mono", String(item.occurrence_count ?? 0)));

                const feedTd = document.createElement("td");
                feedTd.appendChild(
                    UI.makeEl("span", `badge ${feedBadgeClass(item.feed_match_status)}`, item.feed_match_status)
                );
                tr.appendChild(feedTd);

                tr.appendChild(UI.makeEl("td", "mono", UI.formatUtcShort(item.last_seen_at)));

                const actTd = document.createElement("td");
                const btn = UI.makeEl("button", "btn btn-secondary btn-sm", "Details");
                btn.type = "button";
                btn.addEventListener("click", () => openIocDetail(item.ioc_id));
                actTd.appendChild(btn);
                tr.appendChild(actTd);

                tableBody.appendChild(tr);
            }
        }

        const total = data.total || 0;
        const page = data.page || 1;
        paginationInfo.textContent = total === 0
            ? "0 indicators"
            : `Page ${page} of ${Math.max(totalPages, 1)} (${total} unique)`;
        prevBtn.disabled = page <= 1;
        nextBtn.disabled = page >= totalPages;
    }

    async function openIocDetail(iocId) {
        try {
            const res = await fetch(`/api/iocs/${encodeURIComponent(iocId)}`);
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(inventoryError, data.error || "Unable to load IOC detail.", true);
                return;
            }
            detailTitle.textContent = `[${data.indicator_type}] ${data.display_value}`;
            detailId.textContent = data.ioc_id;

            detailMeta.replaceChildren();
            const kv = [
                ["Type", data.indicator_type],
                ["Defanged Value", data.display_value],
                ["Classification", data.classification],
                ["Significance", `${data.significance} — ${data.significance_reason || ""}`],
                ["Distinct Cases", String(data.distinct_case_count ?? 0)],
                ["Occurrences", String(data.occurrence_count ?? 0)],
                ["Feed Status", data.feed_match_status],
                ["Trust / Verification", `${data.trust_level} / ${data.verification_status}`],
                ["Source Modules", (data.source_modules || []).join(", ") || "—"],
                ["Tags", (data.tags || []).join(", ") || "—"],
                ["First Seen (UTC)", UI.formatUtcShort(data.first_seen_at)],
                ["Last Seen (UTC)", UI.formatUtcShort(data.last_seen_at)],
                ["Risk Score", "Pending (Module 11)"],
                ["Threat Class", "Pending (Module 11)"]
            ];
            for (const [k, v] of kv) {
                const box = UI.makeEl("div", "kv-item");
                box.appendChild(UI.makeEl("div", "kv-key", k));
                box.appendChild(UI.makeEl("div", "kv-val mono", v));
                detailMeta.appendChild(box);
            }

            detailFeeds.replaceChildren();
            const fm = data.feed_matches || [];
            if (fm.length === 0) {
                detailFeeds.appendChild(
                    UI.makeEl("span", "meta-note", `Status: ${data.feed_match_status} (no feed records matched).`)
                );
            } else {
                for (const match of fm) {
                    const label = `${match.feed_name} v${match.feed_version}: ${match.classification}`
                        + (match.confidence !== null && match.confidence !== undefined ? ` (conf ${match.confidence})` : "")
                        + (match.is_expired ? " [EXPIRED]" : "");
                    detailFeeds.appendChild(
                        UI.makeEl("span", `badge ${match.is_expired ? "badge-muted" : "badge-danger"}`, label)
                    );
                }
            }

            detailCases.replaceChildren();
            const cases = data.cases || [];
            if (cases.length === 0) {
                detailCases.appendChild(UI.makeEl("p", "meta-note", "Not linked to any persisted cases."));
            } else {
                const table = UI.makeEl("table", "data-table");
                const thead = document.createElement("thead");
                const hr = document.createElement("tr");
                for (const h of ["Case Ref", "Title", "Status", "Occ.", "Provenance", "Open"]) {
                    hr.appendChild(UI.makeEl("th", "", h));
                }
                thead.appendChild(hr);
                table.appendChild(thead);
                const tbody = document.createElement("tbody");
                for (const c of cases) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", c.case_reference + (c.is_archived ? " [ARCHIVED]" : "")));
                    tr.appendChild(UI.makeEl("td", "", UI.escapeText(c.title)));
                    tr.appendChild(UI.makeEl("td", "", c.status));
                    tr.appendChild(UI.makeEl("td", "mono", String(c.occurrence_count ?? 1)));
                    tr.appendChild(UI.makeEl("td", "mono", c.provenance));
                    const openTd = document.createElement("td");
                    const link = UI.makeEl("a", "btn btn-secondary btn-sm", "View Case");
                    link.href = `/cases?case_id=${encodeURIComponent(c.case_id)}`;
                    openTd.appendChild(link);
                    tr.appendChild(openTd);
                    tbody.appendChild(tr);
                }
                table.appendChild(tbody);
                detailCases.appendChild(table);
            }

            detailOccurrences.replaceChildren();
            const occs = data.occurrences || [];
            if (occs.length === 0) {
                detailOccurrences.appendChild(UI.makeEl("p", "meta-note", "No provenance records available."));
            } else {
                const table = UI.makeEl("table", "data-table");
                const thead = document.createElement("thead");
                const hr = document.createElement("tr");
                for (const h of ["Module", "Location", "Case Ref", "Trust", "Provenance", "Observed"]) {
                    hr.appendChild(UI.makeEl("th", "", h));
                }
                thead.appendChild(hr);
                table.appendChild(thead);
                const tbody = document.createElement("tbody");
                for (const o of occs) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "mono", o.source_module));
                    tr.appendChild(UI.makeEl("td", "mono", o.evidence_location));
                    tr.appendChild(UI.makeEl("td", "mono", UI.escapeText(o.case_reference)));
                    tr.appendChild(UI.makeEl("td", "", `${o.trust_level} (${o.verification_status})`));
                    tr.appendChild(UI.makeEl("td", "mono", o.provenance));
                    tr.appendChild(UI.makeEl("td", "mono", UI.formatUtcShort(o.observed_at)));
                    tbody.appendChild(tr);
                }
                table.appendChild(tbody);
                detailOccurrences.appendChild(table);
            }

            detailCard.classList.remove("hidden");
            detailCard.scrollIntoView({ behavior: "smooth" });
        } catch (err) {
            UI.showBanner(inventoryError, `Failed to open IOC details: ${err.message}`, true);
        }
    }

    async function loadFeeds() {
        try {
            const res = await fetch("/api/iocs/feeds");
            const data = await res.json();
            if (!res.ok) return;

            const currentSelected = bundledSelect.value;
            bundledSelect.replaceChildren();
            const defaultOpt = document.createElement("option");
            defaultOpt.value = "";
            defaultOpt.textContent = "Select bundled synthetic feed...";
            bundledSelect.appendChild(defaultOpt);
            for (const bf of data.bundled_feeds || []) {
                const opt = document.createElement("option");
                opt.value = bf.feed_file;
                opt.textContent = `${bf.feed_file} (${bf.format.toUpperCase()}, ${bf.size_bytes} B)`;
                bundledSelect.appendChild(opt);
            }
            if (currentSelected) bundledSelect.value = currentSelected;

            feedsTableBody.replaceChildren();
            const feeds = data.feeds || [];
            if (feeds.length === 0) {
                const tr = document.createElement("tr");
                const td = UI.makeEl("td", "meta-note", "No threat feeds imported yet.");
                td.colSpan = 5;
                tr.appendChild(td);
                feedsTableBody.appendChild(tr);
            } else {
                for (const f of feeds) {
                    const tr = document.createElement("tr");
                    tr.appendChild(UI.makeEl("td", "", f.name));
                    tr.appendChild(UI.makeEl("td", "mono", f.version));
                    tr.appendChild(UI.makeEl("td", "mono", f.source_type.toUpperCase()));
                    tr.appendChild(UI.makeEl("td", "mono", String(f.indicator_count ?? 0)));
                    tr.appendChild(UI.makeEl("td", "mono", UI.formatUtcShort(f.updated_at)));
                    feedsTableBody.appendChild(tr);
                }
            }
        } catch (_) {
            // ignore
        }
    }

    function renderFeedImportSummary(summary, isError) {
        UI.showBanner(
            feedFeedback,
            `Import ${summary.status}: ${summary.feed_name || ""} v${summary.feed_version || ""} — `
            + `${summary.inserted_indicators ?? 0} inserted, ${summary.updated_indicators ?? 0} updated, `
            + `${summary.invalid_records ?? 0} invalid, ${summary.duplicate_records ?? 0} duplicates.`,
            isError
        );
        feedSummaryGrid.replaceChildren(
            buildStatCard("Status", summary.status || "—"),
            buildStatCard("Received", summary.records_received ?? 0),
            buildStatCard("Valid", summary.valid_records ?? 0),
            buildStatCard("Invalid", summary.invalid_records ?? 0),
            buildStatCard("Inserted", summary.inserted_indicators ?? 0),
            buildStatCard("Expired", summary.expired_records ?? 0)
        );
        feedSummaryGrid.classList.remove("hidden");
    }

    importBundledBtn.addEventListener("click", async () => {
        UI.hideBanner(feedFeedback);
        const file = bundledSelect.value;
        if (!file) {
            UI.showBanner(feedFeedback, "Please select a bundled synthetic feed first.", true);
            return;
        }
        try {
            const res = await fetch("/api/iocs/feeds/import", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    bundled_feed: file,
                    import_mode: feedModeSelect.value || "strict"
                })
            });
            const data = await res.json();
            if (!res.ok && !data.status) {
                UI.showBanner(feedFeedback, data.error || "Feed import failed.", true);
                return;
            }
            renderFeedImportSummary(data, !res.ok || data.status === "ROLLED_BACK");
            await Promise.all([loadFeeds(), loadStats(), loadIocs(currentPage)]);
        } catch (err) {
            UI.showBanner(feedFeedback, `Feed import error: ${err.message}`, true);
        }
    });

    feedUploadForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        UI.hideBanner(feedFeedback);
        const file = feedFileInput.files && feedFileInput.files[0];
        if (!file) {
            UI.showBanner(feedFeedback, "Please select a local .json or .csv file.", true);
            return;
        }
        const formData = new FormData();
        formData.append("file", file);
        formData.append("import_mode", feedModeSelect.value || "strict");
        if (feedNameInput.value.trim()) formData.append("name", feedNameInput.value.trim());
        if (feedVersionInput.value.trim()) formData.append("version", feedVersionInput.value.trim());

        try {
            const res = await fetch("/api/iocs/feeds/import", {
                method: "POST",
                body: formData
            });
            const data = await res.json();
            if (!res.ok && !data.status) {
                UI.showBanner(feedFeedback, data.error || "Feed upload failed.", true);
                return;
            }
            renderFeedImportSummary(data, !res.ok || data.status === "ROLLED_BACK");
            await Promise.all([loadFeeds(), loadStats(), loadIocs(currentPage)]);
        } catch (err) {
            UI.showBanner(feedFeedback, `Feed upload error: ${err.message}`, true);
        }
    });

    indexCasesBtn.addEventListener("click", async () => {
        UI.hideBanner(overviewFeedback);
        try {
            const res = await fetch("/api/iocs/index-cases", { method: "POST" });
            const data = await res.json();
            if (!res.ok) {
                UI.showBanner(overviewFeedback, data.error || "Indexing failed.", true);
                return;
            }
            UI.showBanner(
                overviewFeedback,
                `Indexed ${data.cases_indexed} case(s): ${data.inserted_occurrences} new observation(s), `
                + `${data.skipped_duplicate_occurrences} duplicate(s) skipped.`,
                false
            );
            await Promise.all([loadStats(), loadIocs(1)]);
        } catch (err) {
            UI.showBanner(overviewFeedback, `Indexing error: ${err.message}`, true);
        }
    });

    refreshBtn.addEventListener("click", () => Promise.all([loadStats(), loadIocs(currentPage), loadFeeds()]));
    searchBtn.addEventListener("click", () => loadIocs(1));
    typeFilter.addEventListener("change", () => loadIocs(1));
    classFilter.addEventListener("change", () => loadIocs(1));
    feedFilter.addEventListener("change", () => loadIocs(1));
    sharedFilter.addEventListener("change", () => loadIocs(1));
    sortSelect.addEventListener("change", () => loadIocs(1));
    searchInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
            e.preventDefault();
            loadIocs(1);
        }
    });
    prevBtn.addEventListener("click", () => { if (currentPage > 1) loadIocs(currentPage - 1); });
    nextBtn.addEventListener("click", () => { if (currentPage < totalPages) loadIocs(currentPage + 1); });
    detailCloseBtn.addEventListener("click", () => detailCard.classList.add("hidden"));

    const params = new URLSearchParams(window.location.search);
    const searchParam = params.get("q");
    if (searchParam) searchInput.value = searchParam;

    Promise.all([loadStats(), loadIocs(1), loadFeeds()]);
})();
