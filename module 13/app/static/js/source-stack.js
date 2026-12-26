/**
 * SourceStack — Vanilla JS Port of React Bits SourceStack Component
 * Live Phishing Detection Notification Stack for PhishTriage non-home workbench pages.
 * Uses safe DOM/SVG APIs only (zero innerHTML).
 */
(function () {
    "use strict";

    const SVG_NS = "http://www.w3.org/2000/svg";
    const SEEN_STORAGE_KEY = "pt_seen_phish_alerts_v1";

    const CLASS_STYLE = {
        credential_phish: { color: "#ef4444", short: "PH" },
        bec: { color: "#f59e0b", short: "BC" },
        malware: { color: "#ec4899", short: "MW" },
        suspicious: { color: "#f97316", short: "SP" },
        benign: { color: "#22c55e", short: "OK" }
    };

    function svgIcon(pathD, size) {
        const svg = document.createElementNS(SVG_NS, "svg");
        svg.setAttribute("viewBox", "0 0 24 24");
        svg.setAttribute("width", String(size || 16));
        svg.setAttribute("height", String(size || 16));
        svg.setAttribute("fill", "none");
        svg.setAttribute("stroke", "currentColor");
        svg.setAttribute("stroke-width", "2");
        svg.setAttribute("stroke-linecap", "round");
        svg.setAttribute("stroke-linejoin", "round");
        svg.setAttribute("aria-hidden", "true");
        const p = document.createElementNS(SVG_NS, "path");
        p.setAttribute("d", pathD);
        svg.appendChild(p);
        return svg;
    }

    function safeHref(raw) {
        if (typeof raw !== "string") return "/cases";
        const trimmed = raw.trim();
        if (/^\/(?!\/)/.test(trimmed)) return trimmed;
        return "/cases";
    }

    function defangLite(text) {
        if (!text) return "";
        return String(text)
            .replace(/https?:\/\//gi, function (m) {
                return m.toLowerCase().startsWith("https") ? "hxxps://" : "hxxp://";
            })
            .replace(/@/g, "[@]");
    }

    function loadSeenIds() {
        try {
            const raw = window.sessionStorage.getItem(SEEN_STORAGE_KEY);
            const parsed = raw ? JSON.parse(raw) : [];
            return new Set(Array.isArray(parsed) ? parsed : []);
        } catch (_) {
            return new Set();
        }
    }

    function saveSeenIds(seenSet) {
        try {
            const bounded = Array.from(seenSet).slice(-50);
            window.sessionStorage.setItem(SEEN_STORAGE_KEY, JSON.stringify(bounded));
        } catch (_) {
            // ignore storage errors
        }
    }

    function alertToSourceItem(alert) {
        const cls = String(alert.threat_class || "suspicious").toLowerCase();
        const style = CLASS_STYLE[cls] || CLASS_STYLE.suspicious;
        const score = alert.risk_score !== undefined && alert.risk_score !== null ? alert.risk_score : "?";
        const band = alert.risk_band || "Suspicious";
        const label = alert.threat_class_label || alert.threat_class || "Phishing";
        const conf = alert.confidence_level ? String(alert.confidence_level).toUpperCase() : "MEDIUM";
        const ref = alert.case_reference ? `${alert.case_reference} · ` : "Live scan · ";
        const sender = defangLite(alert.sender || "Unknown sender");

        return {
            id: String(alert.id || `${alert.case_id || "live"}-${alert.subject || ""}`),
            publisher: `${label} · ${score}/100 (${band})`,
            title: String(alert.subject || "Suspicious Email Detected"),
            href: safeHref(alert.href || (alert.case_id ? `/cases?case_id=${alert.case_id}` : "/scoring")),
            excerpt: `${ref}From: ${sender} · Confidence: ${conf}`,
            color: style.color,
            short: style.short
        };
    }

    function createSourceStack(mountEl, options) {
        if (!mountEl) return null;
        const opts = options || {};
        const width = opts.width || 348;
        const iconSize = Math.max(22, Math.min(opts.iconSize || 26, 36));
        const overlap = opts.overlap !== undefined ? opts.overlap : 9;
        const step = iconSize - Math.min(iconSize * 0.6, Math.max(0, overlap));

        let sources = [];
        let expanded = false;
        let activeIndex = 0;
        let direction = 1;
        let pulseTimer = 0;

        const root = document.createElement("div");
        root.className = "source-stack";
        root.style.setProperty("--ss-size", `${iconSize}px`);

        const panel = document.createElement("div");
        panel.className = "source-stack__panel";

        const bar = document.createElement("div");
        bar.className = "source-stack__bar";

        const toggleBtn = document.createElement("button");
        toggleBtn.type = "button";
        toggleBtn.className = "source-stack__tap source-stack__toggle";
        const labelSpan = document.createElement("span");
        labelSpan.className = "source-stack__label";
        const chevronSpan = document.createElement("span");
        chevronSpan.className = "source-stack__collapse";
        chevronSpan.appendChild(svgIcon("m6 9 6 6 6-6", 15));
        toggleBtn.appendChild(labelSpan);
        toggleBtn.appendChild(chevronSpan);

        const marksHost = document.createElement("span");
        marksHost.setAttribute("aria-hidden", "true");

        const navWrap = document.createElement("div");
        navWrap.className = "source-stack__navigation";
        const prevBtn = document.createElement("button");
        prevBtn.type = "button";
        prevBtn.className = "source-stack__tap source-stack__arrow";
        prevBtn.setAttribute("aria-label", "Previous alert");
        prevBtn.appendChild(svgIcon("m15 18-6-6 6-6", 15));

        const nextBtn = document.createElement("button");
        nextBtn.type = "button";
        nextBtn.className = "source-stack__tap source-stack__arrow";
        nextBtn.setAttribute("aria-label", "Next alert");
        nextBtn.appendChild(svgIcon("m9 18 6-6-6-6", 15));
        navWrap.appendChild(prevBtn);
        navWrap.appendChild(nextBtn);

        bar.appendChild(toggleBtn);
        bar.appendChild(marksHost);
        bar.appendChild(navWrap);

        const clip = document.createElement("div");
        clip.className = "source-stack__clip";
        clip.id = "pt-source-stack-body";
        const body = document.createElement("div");
        body.className = "source-stack__body";
        const page = document.createElement("div");
        page.className = "source-stack__page";

        const cardLink = document.createElement("a");
        cardLink.className = "source-stack__card";
        cardLink.setAttribute("aria-live", "polite");

        const slideSpan = document.createElement("span");
        slideSpan.className = "source-stack__slide";

        const metaRow = document.createElement("span");
        metaRow.className = "source-stack__meta";
        const metaPub = document.createElement("span");
        const metaCount = document.createElement("span");
        metaCount.className = "source-stack__meta-count";
        metaRow.appendChild(metaPub);
        metaRow.appendChild(metaCount);

        const headlineRow = document.createElement("span");
        headlineRow.className = "source-stack__headline";
        const headlineText = document.createElement("span");
        const extIcon = document.createElement("span");
        extIcon.className = "source-stack__external";
        extIcon.appendChild(svgIcon("M7 17 17 7M7 7h10v10", 15));
        headlineRow.appendChild(headlineText);
        headlineRow.appendChild(extIcon);

        const excerptSpan = document.createElement("span");
        excerptSpan.className = "source-stack__excerpt";

        slideSpan.appendChild(metaRow);
        slideSpan.appendChild(headlineRow);
        slideSpan.appendChild(excerptSpan);
        cardLink.appendChild(slideSpan);
        page.appendChild(cardLink);
        body.appendChild(page);
        clip.appendChild(body);

        panel.appendChild(bar);
        panel.appendChild(clip);
        root.appendChild(panel);
        mountEl.replaceChildren(root);

        function triggerPulse() {
            root.classList.remove("source-stack--pulse");
            void root.offsetWidth;
            root.classList.add("source-stack--pulse");
            if (pulseTimer) window.clearTimeout(pulseTimer);
            pulseTimer = window.setTimeout(function () {
                root.classList.remove("source-stack--pulse");
            }, 2400);
        }

        function animateSlide() {
            const reduced = Boolean(
                window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
            );
            if (reduced || typeof slideSpan.animate !== "function") return;
            slideSpan.animate(
                [
                    { opacity: 0, transform: `translateX(${direction * 22}px)` },
                    { opacity: 1, transform: "translateX(0px)" }
                ],
                { duration: 240, easing: "cubic-bezier(0.22, 1, 0.36, 1)" }
            );
        }

        function render(shouldAnimateSlide) {
            const count = sources.length;
            if (count === 0) {
                expanded = false;
                root.classList.remove("source-stack--open", "source-stack--alert");
                panel.style.width = "148px";
                labelSpan.style.paddingLeft = "24px";
                labelSpan.textContent = "0 Phish Alerts";
                toggleBtn.setAttribute("aria-expanded", "false");
                toggleBtn.setAttribute("aria-label", "No phishing alerts detected");
                toggleBtn.disabled = true;
                clip.setAttribute("aria-hidden", "true");
                navWrap.setAttribute("data-visible", "false");

                const okMark = document.createElement("button");
                okMark.type = "button";
                okMark.className = "source-stack__tap source-stack__mark";
                okMark.disabled = true;
                okMark.tabIndex = -1;
                const okIcon = document.createElement("span");
                okIcon.className = "source-stack__icon";
                okIcon.style.background = "#16a34a";
                okIcon.textContent = "OK";
                okMark.appendChild(okIcon);
                marksHost.replaceChildren(okMark);
                return;
            }

            toggleBtn.disabled = false;
            root.classList.add("source-stack--alert");
            const index = Math.max(0, Math.min(activeIndex, count - 1));
            activeIndex = index;
            const selected = sources[index];
            const limit = Math.min(3, count);
            const first = Math.max(0, Math.min(index - 1, count - limit));
            const closedWidth = iconSize + step * (limit - 1);

            root.classList.toggle("source-stack--open", expanded);
            panel.style.width = expanded ? `${width}px` : `${closedWidth + 132}px`;
            labelSpan.style.paddingLeft = `${closedWidth + 10}px`;
            labelSpan.textContent = count === 1 ? "1 Phish Alert" : `${count} Phish Alerts`;
            toggleBtn.setAttribute("aria-expanded", expanded ? "true" : "false");
            toggleBtn.setAttribute("aria-controls", clip.id);
            toggleBtn.setAttribute("aria-label", expanded ? "Collapse phishing alerts" : `${count} phishing alerts`);
            clip.setAttribute("aria-hidden", expanded ? "false" : "true");
            navWrap.setAttribute("data-visible", expanded && count > 1 ? "true" : "false");

            marksHost.replaceChildren();
            const visibleSlice = sources.slice(first, first + limit);
            visibleSlice.forEach(function (src, i) {
                const n = first + i;
                const chosen = n === index;
                const mBtn = document.createElement("button");
                mBtn.type = "button";
                mBtn.className = "source-stack__tap source-stack__mark";
                mBtn.setAttribute("data-source", String(n));
                mBtn.setAttribute("aria-label", src.publisher);
                mBtn.setAttribute("aria-pressed", chosen ? "true" : "false");
                mBtn.disabled = !expanded;
                mBtn.tabIndex = expanded && chosen ? 0 : -1;
                mBtn.style.zIndex = String(limit - i);
                mBtn.style.pointerEvents = expanded ? "auto" : "none";
                const tx = i * (expanded ? iconSize + 8 : step);
                const sc = expanded && !chosen ? 0.9 : 1;
                mBtn.style.transform = `translateX(${tx}px) scale(${sc})`;
                mBtn.style.opacity = expanded && !chosen ? "0.65" : "1";

                const iconSpan = document.createElement("span");
                iconSpan.className = "source-stack__icon";
                iconSpan.style.background = src.color || "#ef4444";
                iconSpan.textContent = src.short || "!";

                const activeBar = document.createElement("span");
                activeBar.className = "source-stack__active";

                mBtn.appendChild(iconSpan);
                mBtn.appendChild(activeBar);
                mBtn.addEventListener("click", function () {
                    selectIndex(n, Math.sign(n - index) || 1);
                });
                marksHost.appendChild(mBtn);
            });

            cardLink.href = safeHref(selected.href);
            metaPub.textContent = selected.publisher;
            metaCount.textContent = `${index + 1} / ${count}`;
            headlineText.textContent = selected.title;
            excerptSpan.textContent = selected.excerpt || "";

            if (shouldAnimateSlide) {
                animateSlide();
            }
        }

        function setOpen(next) {
            if (sources.length === 0) return;
            expanded = Boolean(next);
            render(false);
        }

        function selectIndex(next, dir) {
            if (sources.length === 0) return;
            const target = (sources.length + next) % sources.length;
            if (target === activeIndex) return;
            direction = dir || 1;
            activeIndex = target;
            render(true);
        }

        toggleBtn.addEventListener("click", function () {
            setOpen(!expanded);
        });
        prevBtn.addEventListener("click", function () {
            selectIndex(activeIndex - 1, -1);
        });
        nextBtn.addEventListener("click", function () {
            selectIndex(activeIndex + 1, 1);
        });

        root.addEventListener("keydown", function (e) {
            if (e.key === "Escape" && expanded) {
                e.preventDefault();
                setOpen(false);
                toggleBtn.focus();
                return;
            }
            if (!expanded || !["ArrowRight", "ArrowLeft", "Home", "End"].includes(e.key)) return;
            e.preventDefault();
            const dir = e.key === "ArrowRight" || e.key === "End" ? 1 : -1;
            const next = e.key === "Home" ? 0 : e.key === "End" ? sources.length - 1 : activeIndex + dir;
            selectIndex(next, dir);
        });

        document.addEventListener("pointerdown", function (e) {
            if (expanded && !root.contains(e.target)) {
                setOpen(false);
            }
        });

        render(false);

        return {
            setAlerts: function (alertList, optsUpdate) {
                const u = optsUpdate || {};
                const mapped = (alertList || []).map(alertToSourceItem);
                const seen = loadSeenIds();
                const hasNew = mapped.some(function (item) {
                    return !seen.has(item.id);
                });

                sources = mapped;
                activeIndex = 0;
                if (u.autoOpen && sources.length > 0) {
                    expanded = true;
                }
                render(false);

                if (hasNew && sources.length > 0) {
                    triggerPulse();
                    mapped.forEach(function (item) {
                        seen.add(item.id);
                    });
                    saveSeenIds(seen);
                }
            },
            prependAlert: function (alertObj, optsPush) {
                const p = optsPush || {};
                const item = alertToSourceItem(alertObj);
                sources = [item].concat(sources.filter(function (s) { return s.id !== item.id; })).slice(0, 10);
                activeIndex = 0;
                if (p.autoOpen !== false) {
                    expanded = true;
                }
                render(true);
                triggerPulse();
            }
        };
    }

    let instance = null;

    async function refreshAlerts(options) {
        if (!instance) return;
        try {
            const res = await fetch("/api/scoring/alerts?min_score=40&limit=10");
            if (!res.ok) return;
            const data = await res.json();
            instance.setAlerts(data.alerts || [], options || {});
        } catch (_) {
            // fail quietly offline
        }
    }

    function notifyFromResult(result) {
        if (!instance || !result || typeof result !== "object") return;

        // Handle risk_assessment directly or nested inside Ingestion/Scoring payloads
        const ra = result.risk_assessment || result;
        if (typeof ra.risk_score === "number") {
            const isThreat = ra.risk_score >= 40 || (ra.threat_class && ra.threat_class !== "benign");
            if (!isThreat) {
                refreshAlerts();
                return;
            }
            instance.prependAlert(
                {
                    id: result.case_id ? `case-${result.case_id}` : `live-${result.raw_sha256 || Date.now()}`,
                    case_id: result.case_id || ra.case_id || null,
                    case_reference: result.case_reference || ra.case_reference || null,
                    subject: result.subject || ra.subject || "New Phishing Detection",
                    sender: result.sender || "Live Triage Scan",
                    risk_score: ra.risk_score,
                    risk_band: ra.risk_band,
                    threat_class: ra.threat_class,
                    threat_class_label: ra.threat_class_label,
                    confidence_level: ra.confidence_level,
                    href: result.case_id || ra.case_id ? `/cases?case_id=${result.case_id || ra.case_id}` : "/scoring"
                },
                { autoOpen: true }
            );
            return;
        }

        // Fallback for Rule Engine or Parser signals when score is not directly in payload
        if (typeof result.rules_matched === "number" && result.rules_matched > 0) {
            instance.prependAlert(
                {
                    id: `rule-${result.raw_sha256 || Date.now()}`,
                    case_id: result.case_id || null,
                    case_reference: result.case_reference || null,
                    subject: result.subject || "Detection Rule Match",
                    sender: result.sender || `${result.rules_matched} rule(s) matched`,
                    risk_score: result.rules_matched >= 3 ? 75 : 50,
                    risk_band: result.rules_matched >= 3 ? "High" : "Suspicious",
                    threat_class: "credential_phish",
                    threat_class_label: "Rule Alert",
                    confidence_level: "medium",
                    href: result.case_id ? `/cases?case_id=${result.case_id}` : "/rules"
                },
                { autoOpen: true }
            );
        }
    }

    function mountHeaderAlerts() {
        if (!document.body || !document.body.classList.contains("workbench-body")) return;
        const mount = document.getElementById("phish-alerts-mount");
        if (!mount) return;
        instance = createSourceStack(mount, { width: 348, iconSize: 26, overlap: 9 });
        refreshAlerts({ autoOpen: false });
        // Refresh periodically so background Gmail IMAP discoveries appear in the alert stack
        window.setInterval(function () {
            refreshAlerts({ autoOpen: false });
        }, 30000);
    }

    window.PhishTriageAlerts = {
        createSourceStack: createSourceStack,
        refresh: refreshAlerts,
        notifyFromResult: notifyFromResult
    };

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", mountHeaderAlerts);
    } else {
        mountHeaderAlerts();
    }
})();
