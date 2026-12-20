/**
 * AnimatedContent - Vanilla JS + GSAP ScrollTrigger Integration
 * Based on React Bits AnimatedContent component
 */

(function () {
  'use strict';

  if (typeof window === 'undefined') return;

  const WIPES = {
    up: 'linear-gradient(to top, #000 calc(var(--ac-wipe) * 140% - 40%), transparent calc(var(--ac-wipe) * 140%))',
    down: 'linear-gradient(to bottom, #000 calc(var(--ac-wipe) * 140% - 40%), transparent calc(var(--ac-wipe) * 140%))',
    left: 'linear-gradient(to left, #000 calc(var(--ac-wipe) * 140% - 40%), transparent calc(var(--ac-wipe) * 140%))',
    right: 'linear-gradient(to right, #000 calc(var(--ac-wipe) * 140% - 40%), transparent calc(var(--ac-wipe) * 140%))',
    center:
      'radial-gradient(farthest-corner at 50% 50%, #000 calc(var(--ac-wipe) * 140% - 40%), transparent calc(var(--ac-wipe) * 140%))'
  };

  function initAnimatedContent() {
    if (!window.gsap) {
      console.warn('[AnimatedContent] GSAP is not loaded.');
      return;
    }

    if (window.ScrollTrigger) {
      gsap.registerPlugin(ScrollTrigger);
    }

    const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const elements = document.querySelectorAll('.animated-content, [data-animated-content]');

    elements.forEach(function (el) {
      if (el.dataset.acInitialized === 'true') return;
      el.dataset.acInitialized = 'true';

      // Parse configuration props from data attributes
      const distance = parseFloat(el.dataset.distance !== undefined ? el.dataset.distance : 100);
      const direction = el.dataset.direction || 'vertical';
      const reverse = el.dataset.reverse === 'true';
      const duration = parseFloat(el.dataset.duration !== undefined ? el.dataset.duration : 0.8);
      const ease = el.dataset.ease || 'power3.out';
      const initialOpacity = parseFloat(el.dataset.initialOpacity !== undefined ? el.dataset.initialOpacity : 0);
      const animateOpacity = el.dataset.animateOpacity !== 'false';
      const scale = parseFloat(el.dataset.scale !== undefined ? el.dataset.scale : 1);
      const blur = parseFloat(el.dataset.blur !== undefined ? el.dataset.blur : 0);
      const rotate = parseFloat(el.dataset.rotate !== undefined ? el.dataset.rotate : 0);
      const tilt = parseFloat(el.dataset.tilt !== undefined ? el.dataset.tilt : 0);
      const wipe = el.dataset.wipe || 'none';
      const threshold = parseFloat(el.dataset.threshold !== undefined ? el.dataset.threshold : 0.1);
      const delay = parseFloat(el.dataset.delay !== undefined ? el.dataset.delay : 0);
      const stagger = parseFloat(el.dataset.stagger !== undefined ? el.dataset.stagger : 0);
      const staggerFrom = el.dataset.staggerFrom || 'start';
      const trigger = el.dataset.trigger || 'scroll';
      const once = el.dataset.once !== 'false';
      const scrubAttr = el.dataset.scrub;
      const scrub = scrubAttr === 'true' ? true : (scrubAttr !== undefined && !isNaN(parseFloat(scrubAttr)) ? parseFloat(scrubAttr) : false);
      const disappearAfter = parseFloat(el.dataset.disappearAfter !== undefined ? el.dataset.disappearAfter : 0);
      const disappearDuration = parseFloat(el.dataset.disappearDuration !== undefined ? el.dataset.disappearDuration : 0.5);
      const disappearEase = el.dataset.disappearEase || 'power3.in';

      const targets = stagger > 0 && el.children.length ? Array.from(el.children) : [el];
      const horizontal = direction === 'horizontal';
      const axis = horizontal ? 'x' : 'y';
      const sign = reverse ? -1 : 1;
      const mask = WIPES[wipe];

      // Make element visible now that GSAP handles initial state
      gsap.set(el, { visibility: 'visible' });

      if (reduce) {
        return;
      }

      const from = {
        [axis]: distance * sign,
        scale: scale,
        opacity: animateOpacity ? initialOpacity : 1
      };

      const to = {
        [axis]: 0,
        scale: 1,
        opacity: 1,
        duration: duration,
        ease: ease
      };

      if (blur > 0) {
        from.filter = `blur(${blur}px)`;
        to.filter = 'blur(0px)';
      }
      if (rotate) {
        from.rotation = rotate * sign;
        to.rotation = 0;
      }
      if (tilt) {
        const tiltAxis = horizontal ? 'rotationY' : 'rotationX';
        from[tiltAxis] = horizontal ? -tilt * sign : tilt * sign;
        to[tiltAxis] = 0;
        from.transformPerspective = 900;
        to.transformPerspective = 900;
      }
      if (mask) {
        gsap.set(targets, { maskImage: mask, webkitMaskImage: mask });
        from['--ac-wipe'] = 0;
        to['--ac-wipe'] = 1;
      }
      if (stagger > 0) {
        to.stagger = { each: stagger, from: staggerFrom };
      }

      const settle = function () {
        if (scrub) return;
        gsap.set(targets, { clearProps: mask ? 'filter,transform,maskImage,webkitMaskImage' : 'filter,transform' });
      };

      const disappear = function () {
        if (disappearAfter <= 0) return;
        const out = {
          [axis]: -distance * sign,
          scale: 0.8,
          opacity: animateOpacity ? initialOpacity : 0,
          delay: disappearAfter,
          duration: disappearDuration,
          ease: disappearEase
        };
        if (blur > 0) out.filter = `blur(${blur}px)`;
        if (stagger > 0) out.stagger = { each: stagger, from: staggerFrom };
        gsap.to(targets, out);
      };

      const tl = gsap.timeline({
        paused: true,
        onComplete: function () {
          settle();
          if (once && !scrub) disappear();
        }
      });

      tl.fromTo(targets, from, to, scrub ? 0 : Math.max(delay, 0));

      if (trigger === 'mount') {
        tl.play();
        return;
      }

      if (!window.ScrollTrigger) {
        tl.play();
        return;
      }

      const start = `top ${(1 - threshold) * 100}%`;

      if (scrub) {
        ScrollTrigger.create({
          trigger: el,
          start: start,
          end: `top ${Math.max((1 - threshold) * 100 - 45, 5)}%`,
          scrub: scrub === true ? true : Math.max(Number(scrub) || 0, 0.01),
          animation: tl
        });
        return;
      }

      ScrollTrigger.create({
        trigger: el,
        start: start,
        once: once,
        onEnter: function () {
          tl.play();
        },
        onLeaveBack: once
          ? undefined
          : function () {
              if (mask) gsap.set(targets, { maskImage: mask, webkitMaskImage: mask });
              tl.reverse();
            }
      });
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initAnimatedContent);
  } else {
    initAnimatedContent();
  }

  window.initAnimatedContent = initAnimatedContent;
})();

