/**
 * StaggeredMenu - Vanilla JavaScript & GSAP Implementation
 * React Bits Staggered Menu Component
 * Multi-layer staggered drawer, rolling text toggle, and animated icon.
 */

(function () {
  'use strict';

  function initStaggeredMenu(containerElement, options = {}) {
    const container = typeof containerElement === 'string'
      ? document.querySelector(containerElement)
      : containerElement;

    if (!container) return null;
    if (typeof gsap === 'undefined') {
      console.error('StaggeredMenu requires GSAP.');
      return null;
    }

    const position = options.position || 'right';
    const rawColors = options.colors && options.colors.length
      ? options.colors.slice(0, 4)
      : ['#070a12', '#0f172a', '#1e3a8a', '#0284c7'];
    
    let layerColors = [...rawColors];
    if (layerColors.length >= 3) {
      const mid = Math.floor(layerColors.length / 2);
      layerColors.splice(mid, 1);
    }

    const items = options.items || [
      { label: 'Home', ariaLabel: 'Go to home page', link: '/' },
      { label: 'Triage Console', ariaLabel: 'Open triage matrix', link: '/dashboard' },
      { label: 'Upload & Scan', ariaLabel: 'Upload suspicious email', link: '/upload' },
      { label: 'Rules Catalog', ariaLabel: 'View detection rules', link: '/rules' }
    ];

    const socialItems = options.socialItems || [
      { label: 'System Online', link: '#' },
      { label: 'Rules Catalog', link: '/rules' },
      { label: 'SOC Console', link: '/dashboard' }
    ];

    const displaySocials = options.displaySocials ?? true;
    const displayItemNumbering = options.displayItemNumbering ?? true;
    const accentColor = options.accentColor || '#38bdf8';
    const menuButtonColor = options.menuButtonColor || '#ffffff';
    const openMenuButtonColor = options.openMenuButtonColor || '#38bdf8';
    const changeMenuColorOnOpen = options.changeMenuColorOnOpen ?? true;
    const closeOnClickAway = options.closeOnClickAway ?? true;
    const onMenuOpen = options.onMenuOpen;
    const onMenuClose = options.onMenuClose;
    const logoUrl = options.logoUrl || null;
    const showLogo = options.showLogo ?? true;
    const brandTitle = options.brandTitle || 'PhishTriage';

    // Build DOM structure inside container
    container.className = 'staggered-menu-wrapper fixed-wrapper';
    container.setAttribute('data-position', position);
    if (accentColor) {
      container.style.setProperty('--sm-accent', accentColor);
    }

    // Prelayers
    const preContainer = document.createElement('div');
    preContainer.className = 'sm-prelayers';
    preContainer.setAttribute('aria-hidden', 'true');
    layerColors.forEach(c => {
      const el = document.createElement('div');
      el.className = 'sm-prelayer';
      el.style.background = c;
      preContainer.appendChild(el);
    });
    container.appendChild(preContainer);

    // Header
    const header = document.createElement('header');
    header.className = 'staggered-menu-header';
    header.setAttribute('aria-label', 'Main navigation header');

    // Logo section
    const logoDiv = document.createElement('div');
    logoDiv.className = 'sm-logo';
    logoDiv.setAttribute('aria-label', 'Logo');

    const logoLink = document.createElement('a');
    logoLink.className = 'sm-logo-link';
    logoLink.href = '/';

    if (logoUrl) {
      const logoImg = document.createElement('img');
      logoImg.src = logoUrl;
      logoImg.alt = brandTitle;
      logoImg.className = 'sm-logo-img';
      logoLink.appendChild(logoImg);
    } else {
      logoLink.innerHTML = `
        <div class="sm-logo-icon">
          <i class="bi bi-shield-fill-check text-white fs-6"></i>
        </div>
        <span class="sm-logo-text">${brandTitle}</span>
      `;
    }
    logoDiv.appendChild(logoLink);
    if (showLogo) {
      header.appendChild(logoDiv);
    } else {
      const spacer = document.createElement('div');
      header.appendChild(spacer);
    }

    // Toggle button
    const toggleBtn = document.createElement('button');
    toggleBtn.className = 'sm-toggle';
    toggleBtn.type = 'button';
    toggleBtn.setAttribute('aria-label', 'Open menu');
    toggleBtn.setAttribute('aria-expanded', 'false');
    toggleBtn.setAttribute('aria-controls', 'staggered-menu-panel');

    const textWrap = document.createElement('span');
    textWrap.className = 'sm-toggle-textWrap';
    textWrap.setAttribute('aria-hidden', 'true');

    const textInner = document.createElement('span');
    textInner.className = 'sm-toggle-textInner';
    textInner.innerHTML = `
      <span class="sm-toggle-line">Menu</span>
      <span class="sm-toggle-line">Close</span>
    `;
    textWrap.appendChild(textInner);
    toggleBtn.appendChild(textWrap);

    const iconSpan = document.createElement('span');
    iconSpan.className = 'sm-icon';
    iconSpan.setAttribute('aria-hidden', 'true');

    const plusH = document.createElement('span');
    plusH.className = 'sm-icon-line';

    const plusV = document.createElement('span');
    plusV.className = 'sm-icon-line sm-icon-line-v';

    iconSpan.appendChild(plusH);
    iconSpan.appendChild(plusV);
    toggleBtn.appendChild(iconSpan);
    header.appendChild(toggleBtn);
    container.appendChild(header);

    // Panel
    const panel = document.createElement('aside');
    panel.id = 'staggered-menu-panel';
    panel.className = 'staggered-menu-panel';
    panel.setAttribute('aria-hidden', 'true');

    const panelInner = document.createElement('div');
    panelInner.className = 'sm-panel-inner';

    const panelList = document.createElement('ul');
    panelList.className = 'sm-panel-list';
    panelList.setAttribute('role', 'list');
    if (displayItemNumbering) {
      panelList.setAttribute('data-numbering', 'true');
    }

    items.forEach((it, idx) => {
      const li = document.createElement('li');
      li.className = 'sm-panel-itemWrap';
      li.innerHTML = `
        <a class="sm-panel-item" href="${it.link}" aria-label="${it.ariaLabel || it.label}" data-index="${idx + 1}">
          <span class="sm-panel-itemLabel">${it.label}</span>
        </a>
      `;
      panelList.appendChild(li);
    });
    panelInner.appendChild(panelList);

    if (displaySocials && socialItems && socialItems.length > 0) {
      const socialsDiv = document.createElement('div');
      socialsDiv.className = 'sm-socials';
      socialsDiv.setAttribute('aria-label', 'Quick links');
      socialsDiv.innerHTML = `
        <h3 class="sm-socials-title">System Status</h3>
        <ul class="sm-socials-list" role="list">
          ${socialItems.map(s => `
            <li class="sm-socials-item">
              <a href="${s.link}" class="sm-socials-link">
                <span class="pulse-dot" style="width: 7px; height: 7px; background: #38bdf8;"></span>
                <span>${s.label}</span>
              </a>
            </li>
          `).join('')}
        </ul>
      `;
      panelInner.appendChild(socialsDiv);
    }

    panel.appendChild(panelInner);
    container.appendChild(panel);

    // State & Animations
    let isOpen = false;
    let busy = false;
    const preLayers = Array.from(preContainer.querySelectorAll('.sm-prelayer'));
    const offscreen = position === 'left' ? -100 : 100;

    gsap.set([panel, ...preLayers], { xPercent: offscreen, opacity: 1 });
    gsap.set(preContainer, { xPercent: 0, opacity: 1 });
    gsap.set(plusH, { transformOrigin: '50% 50%', rotate: 0 });
    gsap.set(plusV, { transformOrigin: '50% 50%', rotate: 90 });
    gsap.set(iconSpan, { rotate: 0, transformOrigin: '50% 50%' });
    gsap.set(textInner, { yPercent: 0 });
    gsap.set(toggleBtn, { color: menuButtonColor });

    let openTimeline = null;
    let closeTween = null;
    let spinTween = null;
    let textCycleTween = null;
    let colorTween = null;

    function buildOpenTimeline() {
      openTimeline?.kill();
      if (closeTween) {
        closeTween.kill();
        closeTween = null;
      }

      const itemEls = Array.from(panel.querySelectorAll('.sm-panel-itemLabel'));
      const numberEls = Array.from(panel.querySelectorAll('.sm-panel-list[data-numbering] .sm-panel-item'));
      const socialTitle = panel.querySelector('.sm-socials-title');
      const socialLinks = Array.from(panel.querySelectorAll('.sm-socials-link'));

      const layerStates = preLayers.map(el => ({ el, start: offscreen }));

      if (itemEls.length) {
        gsap.set(itemEls, { yPercent: 140, rotate: 10 });
      }
      if (numberEls.length) {
        gsap.set(numberEls, { '--sm-num-opacity': 0 });
      }
      if (socialTitle) {
        gsap.set(socialTitle, { opacity: 0 });
      }
      if (socialLinks.length) {
        gsap.set(socialLinks, { y: 25, opacity: 0 });
      }

      const tl = gsap.timeline({ paused: true });

      layerStates.forEach((ls, i) => {
        tl.fromTo(ls.el, { xPercent: ls.start }, { xPercent: 0, duration: 0.5, ease: 'power4.out' }, i * 0.07);
      });

      const lastTime = layerStates.length ? (layerStates.length - 1) * 0.07 : 0;
      const panelInsertTime = lastTime + (layerStates.length ? 0.08 : 0);
      const panelDuration = 0.65;

      tl.fromTo(
        panel,
        { xPercent: offscreen },
        { xPercent: 0, duration: panelDuration, ease: 'power4.out' },
        panelInsertTime
      );

      if (itemEls.length) {
        const itemsStartRatio = 0.15;
        const itemsStart = panelInsertTime + panelDuration * itemsStartRatio;
        tl.to(
          itemEls,
          {
            yPercent: 0,
            rotate: 0,
            duration: 0.9,
            ease: 'power4.out',
            stagger: { each: 0.09, from: 'start' }
          },
          itemsStart
        );

        if (numberEls.length) {
          tl.to(
            numberEls,
            {
              duration: 0.6,
              ease: 'power2.out',
              '--sm-num-opacity': 1,
              stagger: { each: 0.08, from: 'start' }
            },
            itemsStart + 0.1
          );
        }
      }

      if (socialTitle || socialLinks.length) {
        const socialsStart = panelInsertTime + panelDuration * 0.4;
        if (socialTitle) {
          tl.to(socialTitle, { opacity: 1, duration: 0.5, ease: 'power2.out' }, socialsStart);
        }
        if (socialLinks.length) {
          tl.to(
            socialLinks,
            {
              y: 0,
              opacity: 1,
              duration: 0.55,
              ease: 'power3.out',
              stagger: { each: 0.08, from: 'start' },
              onComplete: () => {
                gsap.set(socialLinks, { clearProps: 'opacity' });
              }
            },
            socialsStart + 0.04
          );
        }
      }

      openTimeline = tl;
      return tl;
    }

    function playOpen() {
      if (busy) return;
      busy = true;
      const tl = buildOpenTimeline();
      if (tl) {
        tl.eventCallback('onComplete', () => {
          busy = false;
        });
        tl.play(0);
      } else {
        busy = false;
      }
    }

    function playClose() {
      openTimeline?.kill();
      openTimeline = null;

      const all = [...preLayers, panel];
      closeTween?.kill();
      closeTween = gsap.to(all, {
        xPercent: offscreen,
        duration: 0.32,
        ease: 'power3.in',
        overwrite: 'auto',
        onComplete: () => {
          const itemEls = Array.from(panel.querySelectorAll('.sm-panel-itemLabel'));
          if (itemEls.length) gsap.set(itemEls, { yPercent: 140, rotate: 10 });

          const numberEls = Array.from(panel.querySelectorAll('.sm-panel-list[data-numbering] .sm-panel-item'));
          if (numberEls.length) gsap.set(numberEls, { '--sm-num-opacity': 0 });

          const socialTitle = panel.querySelector('.sm-socials-title');
          const socialLinks = Array.from(panel.querySelectorAll('.sm-socials-link'));
          if (socialTitle) gsap.set(socialTitle, { opacity: 0 });
          if (socialLinks.length) gsap.set(socialLinks, { y: 25, opacity: 0 });
          busy = false;
        }
      });
    }

    function animateIcon(opening) {
      spinTween?.kill();
      if (opening) {
        spinTween = gsap.to(iconSpan, { rotate: 225, duration: 0.8, ease: 'power4.out', overwrite: 'auto' });
      } else {
        spinTween = gsap.to(iconSpan, { rotate: 0, duration: 0.35, ease: 'power3.inOut', overwrite: 'auto' });
      }
    }

    function animateColor(opening) {
      colorTween?.kill();
      if (changeMenuColorOnOpen) {
        const targetColor = opening ? openMenuButtonColor : menuButtonColor;
        colorTween = gsap.to(toggleBtn, {
          color: targetColor,
          delay: 0.18,
          duration: 0.3,
          ease: 'power2.out'
        });
      } else {
        gsap.set(toggleBtn, { color: menuButtonColor });
      }
    }

    function animateText(opening) {
      textCycleTween?.kill();
      const currentLabel = opening ? 'Menu' : 'Close';
      const targetLabel = opening ? 'Close' : 'Menu';
      const cycles = 3;
      const seq = [currentLabel];
      let last = currentLabel;
      for (let i = 0; i < cycles; i++) {
        last = last === 'Menu' ? 'Close' : 'Menu';
        seq.push(last);
      }
      if (last !== targetLabel) seq.push(targetLabel);
      seq.push(targetLabel);

      textInner.innerHTML = seq.map(line => `<span class="sm-toggle-line">${line}</span>`).join('');
      gsap.set(textInner, { yPercent: 0 });

      const lineCount = seq.length;
      const finalShift = ((lineCount - 1) / lineCount) * 100;
      textCycleTween = gsap.to(textInner, {
        yPercent: -finalShift,
        duration: 0.5 + lineCount * 0.07,
        ease: 'power4.out'
      });
    }

    function toggleMenu() {
      const target = !isOpen;
      isOpen = target;
      toggleBtn.setAttribute('aria-expanded', String(isOpen));
      toggleBtn.setAttribute('aria-label', isOpen ? 'Close menu' : 'Open menu');
      panel.setAttribute('aria-hidden', String(!isOpen));
      if (isOpen) {
        container.setAttribute('data-open', 'true');
        onMenuOpen?.();
        playOpen();
      } else {
        container.removeAttribute('data-open');
        onMenuClose?.();
        playClose();
      }
      animateIcon(isOpen);
      animateColor(isOpen);
      animateText(isOpen);
    }

    function closeMenu() {
      if (isOpen) {
        isOpen = false;
        container.removeAttribute('data-open');
        toggleBtn.setAttribute('aria-expanded', 'false');
        toggleBtn.setAttribute('aria-label', 'Open menu');
        panel.setAttribute('aria-hidden', 'true');
        onMenuClose?.();
        playClose();
        animateIcon(false);
        animateColor(false);
        animateText(false);
      }
    }

    toggleBtn.addEventListener('click', toggleMenu);

    if (closeOnClickAway) {
      document.addEventListener('mousedown', function (e) {
        if (!isOpen) return;
        if (!panel.contains(e.target) && !toggleBtn.contains(e.target)) {
          closeMenu();
        }
      });
    }

    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && isOpen) {
        closeMenu();
      }
    });

    return {
      open: () => { if (!isOpen) toggleMenu(); },
      close: closeMenu,
      toggle: toggleMenu,
      destroy: () => {
        toggleBtn.removeEventListener('click', toggleMenu);
        container.innerHTML = '';
      }
    };
  }

  window.initStaggeredMenu = initStaggeredMenu;
})();

