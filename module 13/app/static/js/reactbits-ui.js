/* Vanilla JS Ports of @react-bits Components (RubberSegment, StatusMark, CountUp)
 * Inspired by https://reactbits.dev (MIT License). Safe DOM & SVG APIs only.
 */
(function () {
    "use strict";

    const SVG_NS = "http://www.w3.org/2000/svg";
    const CHECK_PATH = "M7.5 12.25 10.5 15.25 16.75 8.75";
    const CROSS_PATH = "M8.5 8.5 15.5 15.5M15.5 8.5 8.5 15.5";

    function prefersReducedMotion() {
        return Boolean(
            window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
        );
    }

    function svgEl(tag, attrs) {
        const el = document.createElementNS(SVG_NS, tag);
        if (attrs) {
            for (const [k, v] of Object.entries(attrs)) {
                el.setAttribute(k, String(v));
            }
        }
        return el;
    }

    /**
     * Enhances an existing .wb-segment-track container with a smooth sliding
     * RubberSegment thumb indicator and arrow-key navigation.
     */
    function attachRubberSegment(trackEl) {
        if (!trackEl || trackEl.dataset.rbBound === "true") return null;
        trackEl.dataset.rbBound = "true";
        trackEl.classList.add("rb-segment");

        const thumb = document.createElement("span");
        thumb.className = "rb-segment__thumb";
        thumb.setAttribute("aria-hidden", "true");
        trackEl.insertBefore(thumb, trackEl.firstChild);

        function syncThumb() {
            const active = trackEl.querySelector(".wb-segment-btn.active") ||
                trackEl.querySelector(".wb-segment-btn");
            if (!active || active.offsetWidth === 0) {
                thumb.style.opacity = "0";
                return;
            }
            thumb.style.opacity = "1";
            thumb.style.width = `${active.offsetWidth}px`;
            thumb.style.height = `${active.offsetHeight}px`;
            thumb.style.transform = `translate3d(${active.offsetLeft}px, ${active.offsetTop}px, 0)`;
        }

        trackEl.addEventListener("click", function (event) {
            if (event.target && event.target.closest(".wb-segment-btn")) {
                window.requestAnimationFrame(syncThumb);
            }
        });

        trackEl.addEventListener("keydown", function (event) {
            if (!["ArrowRight", "ArrowLeft", "Home", "End"].includes(event.key)) return;
            const btns = Array.from(trackEl.querySelectorAll(".wb-segment-btn"));
            if (!btns.length) return;
            const idx = btns.indexOf(document.activeElement);
            if (idx === -1) return;
            event.preventDefault();
            const nextIdx = event.key === "Home"
                ? 0
                : event.key === "End"
                    ? btns.length - 1
                    : (idx + (event.key === "ArrowRight" ? 1 : -1) + btns.length) % btns.length;
            btns[nextIdx].focus();
            btns[nextIdx].click();
        });

        if (typeof ResizeObserver === "function") {
            const ro = new ResizeObserver(syncThumb);
            ro.observe(trackEl);
        } else {
            window.addEventListener("resize", syncThumb);
        }

        window.requestAnimationFrame(syncThumb);
        return { refresh: syncThumb };
    }

    /**
     * Mounts an animated @react-bits/StatusMark SVG glyph (`pending` | `running` | `done` | `failed`).
     */
    function createStatusMark(mountEl, options) {
        if (!mountEl) return null;
        const opts = options || {};
        const size = opts.size || 18;
        const stroke = opts.strokeWidth || 2;
        const r = 10 - stroke / 2;

        const root = document.createElement("span");
        root.className = "status-mark";
        root.setAttribute("role", "status");
        root.dataset.status = opts.status || "pending";
        root.style.setProperty("--sm-size", `${size}px`);
        root.style.setProperty("--sm-stroke", String(stroke));

        const svg = svgEl("svg", {
            class: "status-mark__glyph",
            viewBox: "0 0 24 24",
            width: size,
            height: size,
            "aria-hidden": "true"
        });
        svg.appendChild(svgEl("circle", {
            class: "status-mark__track",
            cx: 12,
            cy: 12,
            r: r,
            transform: "rotate(-90 12 12)"
        }));
        svg.appendChild(svgEl("circle", {
            class: "status-mark__ring",
            cx: 12,
            cy: 12,
            r: r,
            transform: "rotate(-90 12 12)"
        }));
        svg.appendChild(svgEl("path", {
            class: "status-mark__check",
            d: CHECK_PATH,
            pathLength: "1"
        }));
        svg.appendChild(svgEl("path", {
            class: "status-mark__cross",
            d: CROSS_PATH,
            pathLength: "1"
        }));

        const textEl = document.createElement("span");
        textEl.className = "status-mark__label";
        textEl.textContent = opts.label || "";

        root.appendChild(svg);
        root.appendChild(textEl);
        mountEl.replaceChildren(root);

        return {
            setState: function (status, label) {
                root.dataset.status = status || "pending";
                if (label !== undefined) {
                    textEl.textContent = label;
                }
            }
        };
    }

    /**
     * Port of @react-bits/CountUp exponential ease-out counter respecting reduced motion.
     */
    function animateCountUp(el, targetValue, options) {
        if (!el) return;
        const opts = options || {};
        const target = Number(targetValue);
        if (!Number.isFinite(target)) {
            el.textContent = String(targetValue);
            return;
        }
        if (prefersReducedMotion()) {
            el.textContent = String(Math.round(target));
            return;
        }

        const prev = Number(el.dataset.rbCountPrev);
        const start = Number.isFinite(prev) ? prev : 0;
        const duration = Math.max(180, opts.duration || 520);
        const t0 = performance.now();
        el.dataset.rbCountPrev = String(target);

        if (el._rbCountRaf) {
            window.cancelAnimationFrame(el._rbCountRaf);
        }

        function tick(now) {
            const elapsed = Math.min(1, (now - t0) / duration);
            // @react-bits CountUp exponential ease-out curve
            const eased = elapsed >= 1 ? 1 : (1 - Math.pow(2, -10 * elapsed)) / (1 - Math.pow(2, -10));
            const current = Math.round(start + (target - start) * eased);
            el.textContent = String(current);
            if (elapsed < 1) {
                el._rbCountRaf = window.requestAnimationFrame(tick);
            } else {
                el._rbCountRaf = 0;
            }
        }

        el._rbCountRaf = window.requestAnimationFrame(tick);
    }

    window.PhishTriageReactBits = {
        attachRubberSegment: attachRubberSegment,
        createStatusMark: createStatusMark,
        animateCountUp: animateCountUp
    };
})();
