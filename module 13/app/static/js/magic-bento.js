/* Vanilla JS Port of @react-bits/MagicBento (https://reactbits.dev, MIT License)
 * Provides cursor edge glow, spotlight, click ripple wave, and live bento visuals.
 * Strict safe DOM & SVG APIs only (createElement, createElementNS, textContent).
 */
(function () {
    "use strict";

    const SVG_NS = "http://www.w3.org/2000/svg";
    const MIN_CELL = 150;
    const MIN_PAIR = 200;
    const STAGGER = 65;

    function clamp(v, min, max) {
        return Math.min(max, Math.max(min, v));
    }

    function svgEl(tag, attrs) {
        const node = document.createElementNS(SVG_NS, tag);
        if (attrs) {
            for (const [k, v] of Object.entries(attrs)) {
                node.setAttribute(k, String(v));
            }
        }
        return node;
    }

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function buildCurve(values, width, height) {
        const list = values.length >= 2 ? values : [values[0] || 0, values[0] || 0];
        const top = 6;
        const bottom = 4;
        const low = Math.min(0, ...list);
        const high = Math.max(10, ...list);
        const span = Math.max(1, high - low);
        const pts = list.map((v, i) => [
            (i / (list.length - 1)) * width,
            top + (1 - (v - low) / span) * (height - top - bottom)
        ]);
        let d = `M${pts[0][0].toFixed(2)},${pts[0][1].toFixed(2)}`;
        for (let i = 0; i < pts.length - 1; i++) {
            const [x0, y0] = pts[i];
            const [x1, y1] = pts[i + 1];
            const cx = (x0 + x1) / 2;
            d += ` C${cx.toFixed(2)},${y0.toFixed(2)} ${cx.toFixed(2)},${y1.toFixed(2)} ${x1.toFixed(2)},${y1.toFixed(2)}`;
        }
        const area = `${d} L${width.toFixed(2)},${height.toFixed(2)} L0,${height.toFixed(2)} Z`;
        return { line: d, area: area, pts: pts };
    }

    function renderAnalyticsVisual(cfg) {
        const values = Array.isArray(cfg.series) && cfg.series.length ? cfg.series : [0];
        const labels = Array.isArray(cfg.labels) ? cfg.labels : [];
        const latest = Math.round(values[values.length - 1] || 0);

        const wrap = el("div", "magic-bento__chart");
        const fig = el("div", "magic-bento__figure");
        const valEl = el("span", "magic-bento__figure-value", cfg.headline || `${latest}/100`);
        const noteEl = el("span", "magic-bento__figure-note", cfg.note || "Latest risk");
        fig.append(valEl, noteEl);

        const plot = el("div", "magic-bento__plot");
        const scrub = el("span", "magic-bento__scrub");
        scrub.appendChild(el("span", "magic-bento__scrub-dot"));
        plot.appendChild(scrub);

        let shape = null;
        const draw = () => {
            const w = Math.max(120, plot.clientWidth || 180);
            const h = Math.max(44, plot.clientHeight || 52);
            shape = buildCurve(values, w, h);
            const existingSvg = plot.querySelector("svg");
            if (existingSvg) existingSvg.remove();
            const svg = svgEl("svg", { viewBox: `0 0 ${w} ${h}`, "aria-hidden": "true" });
            svg.appendChild(svgEl("path", { class: "magic-bento__chart-area", d: shape.area }));
            svg.appendChild(svgEl("path", { class: "magic-bento__chart-line", d: shape.line, pathLength: "1" }));
            plot.insertBefore(svg, scrub);
        };

        window.requestAnimationFrame(draw);

        wrap.addEventListener("pointermove", (ev) => {
            if (!shape) return;
            const rect = plot.getBoundingClientRect();
            const x = clamp(ev.clientX - rect.left, 0, rect.width);
            const pos = (x / Math.max(1, rect.width)) * Math.max(0, values.length - 1);
            const idx = Math.round(pos);
            const v = Math.round(values[idx] ?? latest);
            const dot = scrub.firstChild;
            wrap.dataset.scrub = "";
            scrub.style.transform = `translateX(${x.toFixed(1)}px)`;
            if (dot && shape.pts[idx]) {
                dot.style.transform = `translateY(${shape.pts[idx][1].toFixed(1)}px)`;
            }
            valEl.textContent = `${v}/100`;
            noteEl.textContent = labels[idx] ? labels[idx].slice(0, 22) : `Email #${idx + 1}`;
        });
        wrap.addEventListener("pointerleave", () => {
            delete wrap.dataset.scrub;
            valEl.textContent = cfg.headline || `${latest}/100`;
            noteEl.textContent = cfg.note || "Latest risk";
        });

        wrap.append(fig, plot);
        return wrap;
    }

    function renderBarsVisual(cfg) {
        const bars = Array.isArray(cfg.bars) && cfg.bars.length ? cfg.bars : [1, 1, 1, 1];
        const maxVal = Math.max(1, ...bars);

        const wrap = el("div", "magic-bento__bars");
        const fig = el("div", "magic-bento__figure");
        fig.append(
            el("span", "magic-bento__figure-value", cfg.headline || "0"),
            el("span", "magic-bento__figure-note", cfg.note || "")
        );

        const plot = el("div", "magic-bento__bars-plot");
        bars.forEach((v, i) => {
            const bar = el("span", "magic-bento__bar");
            bar.style.setProperty("--h", String(Math.max(0.08, v / maxVal)));
            bar.style.setProperty("--i", String(i));
            if (v === maxVal && v > 0) bar.dataset.peak = "";
            if (cfg.barLabels && cfg.barLabels[i]) bar.title = `${cfg.barLabels[i]}: ${v}`;
            plot.appendChild(bar);
        });

        wrap.append(fig, plot);
        return wrap;
    }

    function renderStepsVisual(cfg) {
        const steps = Array.isArray(cfg.steps) ? cfg.steps : [];
        const ol = el("ol", "magic-bento__steps");
        const rail = el("span", "magic-bento__rail");
        rail.setAttribute("aria-hidden", "true");
        rail.appendChild(el("span", "magic-bento__rail-fill"));
        ol.appendChild(rail);

        steps.forEach((step) => {
            const li = el("li", "magic-bento__step");
            const st = el("span", "magic-bento__status");
            st.appendChild(el("span", "magic-bento__done", "✓"));
            li.appendChild(st);
            li.appendChild(document.createTextNode(String(step.label || "")));
            li.appendChild(el("span", "magic-bento__step-time", step.time || ""));
            ol.appendChild(li);
        });
        return ol;
    }

    function renderHubVisual(cfg) {
        const nodes = Array.isArray(cfg.nodes)
            ? cfg.nodes
            : [
                { label: "IMAP", x: "16%", y: "24%" },
                { label: "Auth", x: "84%", y: "24%" },
                { label: "IOCs", x: "16%", y: "78%" },
                { label: "SOC", x: "84%", y: "78%" }
            ];
        const hub = el("div", "magic-bento__hub");
        const svg = svgEl("svg", {
            class: "magic-bento__hub-links",
            viewBox: "0 0 100 100",
            preserveAspectRatio: "none",
            "aria-hidden": "true"
        });
        nodes.forEach((n) => {
            svg.appendChild(
                svgEl("line", {
                    x1: parseFloat(n.x),
                    y1: parseFloat(n.y),
                    x2: "50",
                    y2: "51",
                    pathLength: "1"
                })
            );
        });
        hub.appendChild(svg);

        nodes.forEach((n, i) => {
            const pkt = el("span", "magic-bento__packet");
            pkt.style.setProperty("--x", n.x);
            pkt.style.setProperty("--y", n.y);
            pkt.style.setProperty("--i", String(i));
            hub.appendChild(pkt);

            const node = el("span", "magic-bento__hub-node", n.label);
            node.style.setProperty("--x", n.x);
            node.style.setProperty("--y", n.y);
            node.style.setProperty("--s", "34px");
            hub.appendChild(node);
        });

        const core = el("span", "magic-bento__hub-node", cfg.centerLabel || "PT");
        core.style.setProperty("--x", "50%");
        core.style.setProperty("--y", "51%");
        core.style.setProperty("--s", "38px");
        hub.appendChild(core);
        return hub;
    }

    function renderSecurityVisual(cfg) {
        const toggles = Array.isArray(cfg.toggles) ? cfg.toggles : [];
        const wrap = el("div", "magic-bento__shield");
        toggles.forEach((t) => {
            const row = el("div", "magic-bento__setting");
            row.appendChild(el("span", "", t.label));
            const sw = el("span", "magic-bento__switch");
            if (!t.enabled) sw.dataset.off = "";
            row.appendChild(sw);
            wrap.appendChild(row);
        });
        return wrap;
    }

    const VISUAL_RENDERERS = {
        analytics: renderAnalyticsVisual,
        bars: renderBarsVisual,
        steps: renderStepsVisual,
        hub: renderHubVisual,
        security: renderSecurityVisual
    };

    function mountMagicBento(mountEl, options) {
        if (!mountEl) return null;
        const opts = options || {};
        const items = Array.isArray(opts.items) ? opts.items : [];
        const columns = Math.max(1, Math.round(opts.columns || 4));
        const rowHeight = opts.rowHeight || 152;
        const gap = opts.gap !== undefined ? opts.gap : 12;
        const reduced = Boolean(
            window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
        );

        const root = el("div", "magic-bento");
        if (!reduced) {
            root.dataset.motion = "";
            root.dataset.intro = "";
        }
        root.style.gap = `${gap}px`;

        function applyColumns() {
            const w = mountEl.clientWidth || 1000;
            const cellW = (count) => (w - gap * (count - 1)) / count;
            const cols = cellW(columns) >= MIN_CELL
                ? columns
                : columns >= 2 && cellW(2) >= MIN_PAIR
                    ? 2
                    : 1;
            root.style.gridTemplateColumns = `repeat(${cols}, minmax(0, 1fr))`;
            root.style.gridAutoRows = cols === 1 ? `minmax(${rowHeight}px, auto)` : `${rowHeight}px`;
            return cols;
        }

        const cells = [];
        const cards = [];
        const activeCols = applyColumns();

        items.forEach((item, index) => {
            const cell = el("div", "magic-bento__cell");
            const colSpan = Math.min(activeCols, Math.max(1, Math.round(item.colSpan || 1)));
            const rowSpan = Math.max(1, Math.round(item.rowSpan || 1));
            cell.style.gridColumn = `span ${colSpan}`;
            cell.style.gridRow = `span ${rowSpan}`;
            cell.style.setProperty("--mb-delay", `${index * STAGGER}ms`);
            cell.dataset.state = "in";

            const card = el(item.href ? "a" : "div", "magic-bento__card");
            if (item.href) card.href = item.href;
            if (item.onClick || item.href) {
                card.dataset.clickable = "";
                if (!item.href) {
                    card.setAttribute("role", "button");
                    card.tabIndex = 0;
                }
            }

            const light = el("span", "magic-bento__light");
            const content = el("div", "magic-bento__content");

            if (item.kicker) {
                const head = el("div", "magic-bento__header");
                head.appendChild(el("span", "", item.kicker));
                content.appendChild(head);
            }

            if (item.visual && VISUAL_RENDERERS[item.visual]) {
                const vis = el("div", "magic-bento__visual");
                vis.appendChild(VISUAL_RENDERERS[item.visual](item));
                content.appendChild(vis);
            }

            if (item.title || item.description) {
                const txt = el("div", "magic-bento__text");
                if (item.title) txt.appendChild(el("h3", "magic-bento__title", item.title));
                if (item.description) txt.appendChild(el("p", "magic-bento__description", item.description));
                content.appendChild(txt);
            }

            const rim = el("span", "magic-bento__rim");
            const border = el("span", "magic-bento__border");
            card.append(light, content, rim, border);

            if (item.onClick) {
                card.addEventListener("click", (ev) => item.onClick(ev, item));
                card.addEventListener("keydown", (ev) => {
                    if (ev.key === "Enter" || ev.key === " ") {
                        ev.preventDefault();
                        card.click();
                    }
                });
            }

            cell.appendChild(card);
            root.appendChild(cell);
            cells.push(cell);
            cards.push(card);
        });

        mountEl.replaceChildren(root);

        // Pointer spotlight, edge light & click wave engine
        let raf = 0;
        let pointerX = -9999;
        let pointerY = -9999;
        let insideRoot = false;
        const wave = { x: 0, y: 0, t: -1, duration: 0.9, reach: 900 };
        let lastTs = performance.now();

        function step(now) {
            raf = 0;
            const dt = Math.min(0.05, (now - lastTs) / 1000 || 0.016);
            lastTs = now;
            let busy = false;

            let waveR = 0;
            let waveA = 0;
            if (wave.t >= 0) {
                wave.t += dt;
                const p = Math.min(1, wave.t / wave.duration);
                waveR = wave.reach * (1 - Math.pow(1 - p, 2.2));
                waveA = Math.pow(1 - p, 1.3);
                if (p >= 1) {
                    wave.t = -1;
                    waveA = 0;
                } else {
                    busy = true;
                }
            }

            cards.forEach((card) => {
                const r = card.getBoundingClientRect();
                const lx = pointerX - r.left;
                const ly = pointerY - r.top;
                const isOver = insideRoot && lx >= 0 && ly >= 0 && lx <= r.width && ly <= r.height;
                if (isOver) card.dataset.active = "";
                else delete card.dataset.active;

                card.style.setProperty("--mb-x", `${lx.toFixed(1)}px`);
                card.style.setProperty("--mb-y", `${ly.toFixed(1)}px`);
                card.style.setProperty("--mb-near", insideRoot ? "1" : "0");
                card.style.setProperty("--mb-hot", isOver ? "1" : "0");
                card.style.setProperty("--mb-wx", `${(wave.x - r.left).toFixed(1)}px`);
                card.style.setProperty("--mb-wy", `${(wave.y - r.top).toFixed(1)}px`);
                card.style.setProperty("--mb-wr", `${waveR.toFixed(1)}px`);
                card.style.setProperty("--mb-wa", waveA.toFixed(3));
            });

            if (busy) raf = window.requestAnimationFrame(step);
        }

        function wake() {
            if (!raf && !reduced) {
                lastTs = performance.now();
                raf = window.requestAnimationFrame(step);
            }
        }

        root.addEventListener("pointermove", (ev) => {
            pointerX = ev.clientX;
            pointerY = ev.clientY;
            insideRoot = true;
            wake();
        });
        root.addEventListener("pointerleave", () => {
            insideRoot = false;
            wake();
        });
        root.addEventListener("click", (ev) => {
            if (reduced) return;
            const bounds = root.getBoundingClientRect();
            wave.x = ev.clientX || bounds.left + bounds.width / 2;
            wave.y = ev.clientY || bounds.top + bounds.height / 2;
            wave.t = 0;
            wave.reach = Math.max(bounds.width, bounds.height) + 120;
            wake();
        });

        if (typeof ResizeObserver === "function") {
            const ro = new ResizeObserver(applyColumns);
            ro.observe(mountEl);
        }

        return { destroy: () => { if (raf) window.cancelAnimationFrame(raf); } };
    }

    window.PhishTriageMagicBento = {
        mount: mountMagicBento
    };
})();
