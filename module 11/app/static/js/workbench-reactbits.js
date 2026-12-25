/**
 * PhishTriage Non-Home Workbench Interactive UI Layer (React Bits Patterns)
 * - Strictly scoped to body.workbench-body (never alters landing/home page).
 * - Uses safe DOM APIs only (createElement, classList, setProperty).
 * - Honors prefers-reduced-motion and fine-pointer capabilities.
 */
(function () {
    "use strict";

    function isWorkbenchPage() {
        return Boolean(document.body && document.body.classList.contains("workbench-body"));
    }

    function prefersReducedMotion() {
        return Boolean(
            window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches
        );
    }

    function mountDotGridBackdrop() {
        if (document.querySelector(".pt-dotgrid-layer")) return;
        const layer = document.createElement("div");
        layer.className = "pt-dotgrid-layer";
        layer.setAttribute("aria-hidden", "true");
        document.body.insertBefore(layer, document.body.firstChild);
    }

    function initSpotlightCards() {
        if (prefersReducedMotion()) return;
        if (window.matchMedia && !window.matchMedia("(hover: hover) and (pointer: fine)").matches) {
            return;
        }

        const cards = document.querySelectorAll(".workbench-card");
        cards.forEach(function (card) {
            if (card.dataset.ptSpotBound === "true") return;
            card.dataset.ptSpotBound = "true";

            let rafId = 0;
            let nextX = 0;
            let nextY = 0;

            card.addEventListener("pointermove", function (event) {
                const rect = card.getBoundingClientRect();
                nextX = event.clientX - rect.left;
                nextY = event.clientY - rect.top;
                if (rafId) return;
                rafId = window.requestAnimationFrame(function () {
                    rafId = 0;
                    card.style.setProperty("--spot-x", `${nextX.toFixed(1)}px`);
                    card.style.setProperty("--spot-y", `${nextY.toFixed(1)}px`);
                    card.classList.add("pt-spot-active");
                });
            });

            card.addEventListener("pointerleave", function () {
                if (rafId) {
                    window.cancelAnimationFrame(rafId);
                    rafId = 0;
                }
                card.classList.remove("pt-spot-active");
            });
        });
    }

    function initGentleEntrance() {
        if (prefersReducedMotion() || !window.gsap) return;
        const cards = Array.from(document.querySelectorAll("main .workbench-card")).filter(
            function (el) {
                return !el.classList.contains("hidden");
            }
        );
        if (cards.length === 0) return;

        // Subtle entrance keeping content legible on first paint
        window.gsap.fromTo(
            cards,
            { y: 12, opacity: 0.94 },
            {
                y: 0,
                opacity: 1,
                duration: 0.36,
                stagger: 0.04,
                ease: "power2.out",
                clearProps: "transform,opacity"
            }
        );
    }

    function initWorkbenchReactBits() {
        if (!isWorkbenchPage()) return;
        mountDotGridBackdrop();
        initSpotlightCards();
        initGentleEntrance();
    }

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", initWorkbenchReactBits);
    } else {
        initWorkbenchReactBits();
    }
})();
