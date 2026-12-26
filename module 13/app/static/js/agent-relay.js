/**
 * AgentRelay — Vanilla JS Port of React Bits AgentRelay Component
 * Renders an interactive hub-and-wires module router using safe DOM & SVG APIs only.
 */
(function () {
    "use strict";

    const SVG_NS = "http://www.w3.org/2000/svg";
    const SEGMENTS = [0.36, 0.22, 0.11, 0.04];

    const DEFAULT_MODULES = [
        { id: "workbench", name: "Parser", task: "M02 · RFC 5322 & MIME", href: "/workbench", color: "#38bdf8" },
        { id: "ingestion", name: "Ingestion", task: "M04 · MBOX & Samples", href: "/ingestion", color: "#46bfa6" },
        { id: "auth", name: "Auth", task: "M05 · SPF / DKIM / DMARC", href: "/auth", color: "#60a5fa" },
        { id: "urls", name: "URLs", task: "M06 · Defang & Unwrap", href: "/urls", color: "#a689ff" },
        { id: "attachments", name: "Attachments", task: "M07 · Magic & Macros", href: "/attachments", color: "#f472b6" },
        { id: "yara", name: "YARA", task: "M08 · Native Signatures", href: "/yara", color: "#fb7185" },
        { id: "rules", name: "Rules", task: "M09 · YAML Detection", href: "/rules", color: "#fc995c" },
        { id: "iocs", name: "IOCs", task: "M10 · Feeds & Correlation", href: "/iocs", color: "#fbbf24" },
        { id: "scoring", name: "Risk Scoring", task: "M11 · Score & Threat Class", href: "/scoring", color: "#f97316" },
        { id: "escalation", name: "Escalation", task: "M12 · SOC Tiers & Containment", href: "/escalation", color: "#ef4444" },
        { id: "dashboard", name: "Dashboard", task: "M13 · Workbench & Reports", href: "/dashboard", color: "#22d3ee" },
        { id: "cases", name: "Cases", task: "M03 · SQLite History", href: "/cases", color: "#34d399" }
    ];

    function svgEl(tag, attrs) {
        const node = document.createElementNS(SVG_NS, tag);
        if (attrs) {
            for (const [k, v] of Object.entries(attrs)) {
                node.setAttribute(k, String(v));
            }
        }
        return node;
    }

    function createMarkSvg(index) {
        const svg = svgEl("svg", {
            viewBox: "0 0 24 24",
            fill: "currentColor",
            width: "18",
            height: "18",
            "aria-hidden": "true"
        });
        const mod = index % 3;
        if (mod === 0) {
            for (let i = 0; i < 10; i++) {
                svg.appendChild(
                    svgEl("rect", {
                        x: "10.65",
                        y: "1",
                        width: "2.7",
                        height: "7.9",
                        rx: "1.35",
                        transform: `rotate(${i * 36} 12 12)`
                    })
                );
            }
        } else if (mod === 1) {
            svg.appendChild(
                svgEl("path", {
                    d: "M12 12A10 10 0 0 1 2 2h10zm0 0a10 10 0 0 1 10-10v10zm0 0a10 10 0 0 1 10 10H12zm0 0A10 10 0 0 1 2 22V12z"
                })
            );
        } else {
            svg.appendChild(
                svgEl("path", {
                    d: "m1 18 7-13h4l-7 13zm6 0 7-13h4l-7 13zm6 0 5.2-9.6L23 18z"
                })
            );
        }
        return svg;
    }

    function createHubSvg() {
        const svg = svgEl("svg", {
            viewBox: "0 0 28 28",
            width: "26",
            height: "26",
            fill: "none",
            stroke: "currentColor",
            "stroke-width": "2",
            "aria-hidden": "true"
        });
        for (const angle of [0, 90, 180, 270]) {
            svg.appendChild(
                svgEl("path", {
                    d: "M14 14C14 3 19 1 22 4C26 8 20 14 14 14Z",
                    transform: `rotate(${angle} 14 14)`
                })
            );
        }
        return svg;
    }

    function initAgentRelay(mountEl, options) {
        if (!mountEl) return null;
        const opts = options || {};
        const agents = Array.isArray(opts.agents) && opts.agents.length ? opts.agents : DEFAULT_MODULES;
        const label = opts.label !== undefined ? opts.label : "Router";
        const width = opts.width || 376;
        const spacing = opts.spacing !== undefined ? opts.spacing : 7;
        const duration = opts.duration !== undefined ? opts.duration : 720;
        const showTasks = opts.showTasks !== undefined ? opts.showTasks : true;
        const colored = opts.colored !== undefined ? opts.colored : true;
        const disabled = Boolean(opts.disabled);
        const navigateOnClick = opts.navigateOnClick !== false;
        const onSelect = typeof opts.onSelect === "function" ? opts.onSelect : null;

        const available = agents.filter((a) => !a.disabled);
        let selectedId = opts.defaultValue || (available[0] && available[0].id);
        let activeAnimations = [];
        let navTimer = 0;

        const gap = Math.max(0, spacing);
        const rowHeight = showTasks ? 44 : 38;
        const step = rowHeight + gap;
        const total = agents.length * step - gap;

        function wirePath(i) {
            const y = i * step + rowHeight / 2;
            return `M0 ${total / 2} C68 ${total / 2} 52 ${y} 120 ${y}`;
        }

        function currentSelected() {
            return agents.find((a) => a.id === selectedId) || available[0];
        }

        function styleTintFor(agent) {
            return colored && agent && agent.color ? agent.color : "var(--ar-fg)";
        }

        const root = document.createElement("div");
        root.className = "agent-relay";
        root.style.width = `${width}px`;
        root.setAttribute("role", "radiogroup");
        root.setAttribute("aria-label", opts.ariaLabel || "Select PhishTriage module");
        if (disabled) root.setAttribute("aria-disabled", "true");

        // Source hub
        const sourceBox = document.createElement("div");
        sourceBox.className = "agent-relay__source";
        const hubSvg = createHubSvg();
        sourceBox.appendChild(hubSvg);
        if (label) {
            const lbl = document.createElement("span");
            lbl.className = "agent-relay__label";
            lbl.textContent = label;
            sourceBox.appendChild(lbl);
        }
        root.appendChild(sourceBox);

        // SVG wires + animated pulse group
        const wiresSvg = svgEl("svg", {
            class: "agent-relay__wires",
            viewBox: `0 0 120 ${total}`,
            preserveAspectRatio: "none",
            "aria-hidden": "true",
            fill: "none"
        });
        wiresSvg.style.height = `${total}px`;

        agents.forEach(function (_a, i) {
            wiresSvg.appendChild(
                svgEl("path", {
                    d: wirePath(i),
                    stroke: "currentColor",
                    opacity: ".16",
                    "stroke-width": "1.4",
                    "vector-effect": "non-scaling-stroke"
                })
            );
        });

        const activeGroup = svgEl("g", {
            stroke: "var(--ar-tint)",
            "stroke-width": "1.7",
            "stroke-linecap": "round"
        });
        const activeWire = svgEl("path", {
            opacity: ".85",
            "vector-effect": "non-scaling-stroke"
        });
        activeGroup.appendChild(activeWire);

        const pulseGroup = svgEl("g", {});
        const pulsePaths = SEGMENTS.map(function (len, idx) {
            const p = svgEl("path", {
                pathLength: "1",
                "stroke-opacity": idx === 3 ? "0.92" : String(0.34 + idx * 0.25),
                "stroke-width": String(4 - idx * 0.62),
                "stroke-dasharray": `${len} 2`,
                "stroke-dashoffset": ".45",
                opacity: "0",
                "vector-effect": "non-scaling-stroke"
            });
            if (idx === 3) p.setAttribute("stroke", "white");
            pulseGroup.appendChild(p);
            return p;
        });
        activeGroup.appendChild(pulseGroup);
        wiresSvg.appendChild(activeGroup);
        root.appendChild(wiresSvg);

        // Options list
        const listEl = document.createElement("div");
        listEl.className = "agent-relay__list";
        listEl.style.gap = `${gap}px`;

        const buttonRefs = [];
        const markRefs = [];

        function cancelAnimations() {
            activeAnimations.forEach(function (anim) {
                try {
                    anim.cancel();
                } catch (_) {
                    // ignore
                }
            });
            activeAnimations = [];
        }

        function triggerPulse(selectedIndex) {
            const reduced = Boolean(
                window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
            );
            if (reduced || !duration) return;
            const markEl = markRefs[selectedIndex];
            if (!markEl || typeof markEl.animate !== "function") return;

            cancelAnimations();
            const ms = Math.max(100, duration);

            pulsePaths.forEach(function (path, i) {
                const len = SEGMENTS[i];
                if (typeof path.animate === "function") {
                    activeAnimations.push(
                        path.animate(
                            [
                                { strokeDashoffset: String(0.08 + len), opacity: 0 },
                                { strokeDashoffset: String(len - 0.31), opacity: 1, offset: 0.26 },
                                { strokeDashoffset: String(len - 0.94), opacity: 1, offset: 0.72 },
                                { strokeDashoffset: String(len - 1.42), opacity: 0 }
                            ],
                            { duration: ms, easing: "cubic-bezier(.36,0,.26,1)" }
                        )
                    );
                }
            });

            if (typeof hubSvg.animate === "function") {
                activeAnimations.push(
                    hubSvg.animate(
                        [{ transform: "rotate(0deg)" }, { transform: "rotate(90deg)" }],
                        { duration: ms * 0.84, easing: "cubic-bezier(.2,.82,.22,1)" }
                    )
                );
            }

            activeAnimations.push(
                markEl.animate(
                    [
                        { transform: "scale(1)" },
                        { transform: "scale(0.9)", offset: 0.28 },
                        { transform: "scale(1.09)", offset: 0.58 },
                        { transform: "scale(1)" }
                    ],
                    { delay: ms * 0.5, duration: ms * 0.63 }
                )
            );
        }

        function updateVisualState(animate) {
            const sel = currentSelected();
            const selIdx = Math.max(0, agents.indexOf(sel));
            const tint = styleTintFor(sel);
            root.style.setProperty("--ar-tint", tint);

            const d = wirePath(selIdx);
            activeWire.setAttribute("d", d);
            pulsePaths.forEach(function (p) {
                p.setAttribute("d", d);
            });

            buttonRefs.forEach(function (btn, idx) {
                const a = agents[idx];
                const isActive = sel && a.id === sel.id;
                btn.setAttribute("aria-checked", isActive ? "true" : "false");
                btn.tabIndex = isActive || (sel && sel.disabled && available[0] === a) ? 0 : -1;
            });

            if (animate) {
                triggerPulse(selIdx);
            }
        }

        function navigateTo(agent) {
            if (!agent || !agent.href) return;
            const currentPath = window.location.pathname;
            if (agent.href === currentPath) return;

            const reduced = Boolean(
                window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
            );
            const delayMs = reduced ? 0 : Math.min(460, Math.round(duration * 0.62));
            if (navTimer) window.clearTimeout(navTimer);
            navTimer = window.setTimeout(function () {
                const params = new URLSearchParams(window.location.search);
                const cid = params.get("case_id");
                const targetUrl =
                    cid && ["/workbench", "/auth", "/urls", "/attachments", "/yara", "/rules", "/scoring", "/escalation", "/cases"].includes(agent.href)
                        ? `${agent.href}?case_id=${encodeURIComponent(cid)}`
                        : agent.href;
                window.location.href = targetUrl;
            }, delayMs);
        }

        function choose(agent, shouldNavigate) {
            if (disabled || !agent || agent.disabled) return;
            const changed = selectedId !== agent.id;
            selectedId = agent.id;
            updateVisualState(true);
            if (onSelect) onSelect(agent, { changed: changed, navigate: Boolean(shouldNavigate) });
            if (shouldNavigate && navigateOnClick) {
                navigateTo(agent);
            }
        }

        agents.forEach(function (agent, idx) {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = "agent-relay__option";
            btn.setAttribute("role", "radio");
            btn.style.height = `${rowHeight}px`;
            btn.style.setProperty("--ar-tint", styleTintFor(agent));
            if (disabled || agent.disabled) btn.disabled = true;

            const markSpan = document.createElement("span");
            markSpan.className = "agent-relay__mark";
            markSpan.setAttribute("aria-hidden", "true");
            markSpan.appendChild(createMarkSvg(idx));

            const textSpan = document.createElement("span");
            textSpan.className = "agent-relay__text";
            textSpan.appendChild(document.createTextNode(agent.name));
            if (showTasks && agent.task) {
                const taskSpan = document.createElement("span");
                taskSpan.className = "agent-relay__task";
                taskSpan.textContent = agent.task;
                textSpan.appendChild(taskSpan);
            }

            const indicator = document.createElement("span");
            indicator.className = "agent-relay__indicator";
            indicator.setAttribute("aria-hidden", "true");

            btn.appendChild(markSpan);
            btn.appendChild(textSpan);
            btn.appendChild(indicator);

            btn.addEventListener("click", function () {
                choose(agent, true);
            });

            btn.addEventListener("keydown", function (e) {
                if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    choose(agent, true);
                    return;
                }
                const keys = ["ArrowDown", "ArrowRight", "ArrowUp", "ArrowLeft", "Home", "End"];
                if (!keys.includes(e.key)) return;
                e.preventDefault();
                const delta = keys.indexOf(e.key) < 2 ? 1 : -1;
                const availIdx = available.indexOf(agent);
                const next =
                    e.key === "Home"
                        ? available[0]
                        : e.key === "End"
                            ? available[available.length - 1]
                            : available[(availIdx + delta + available.length) % available.length];
                if (!next) return;
                const nextBtn = buttonRefs[agents.indexOf(next)];
                if (nextBtn) nextBtn.focus();
                choose(next, false);
            });

            buttonRefs.push(btn);
            markRefs.push(markSpan);
            listEl.appendChild(btn);
        });

        root.appendChild(listEl);
        mountEl.replaceChildren(root);
        updateVisualState(false);

        return {
            select: function (id, shouldNavigate) {
                const found = agents.find((a) => a.id === id);
                if (found) choose(found, Boolean(shouldNavigate));
            },
            getSelected: currentSelected
        };
    }

    window.PhishTriageAgentRelay = {
        DEFAULT_MODULES: DEFAULT_MODULES,
        init: initAgentRelay
    };
})();
