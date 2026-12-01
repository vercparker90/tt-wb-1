/* ==========================================================================
   BATTLESPACE RETRO — site interactions
   No analytics, no third-party requests.
   ========================================================================== */

(function () {
  "use strict";

  function onReady(callback) {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", callback, { once: true });
    } else {
      callback();
    }
  }

  function setFooterYear() {
    var year = String(new Date().getFullYear());
    var nodes = document.querySelectorAll("[data-year]");

    nodes.forEach(function (node) {
      node.textContent = year;
    });
  }

  function initHeaderState() {
    var header = document.querySelector("[data-header]");
    if (!header) {
      return;
    }

    var ticking = false;

    function updateHeader() {
      header.classList.toggle("is-scrolled", window.scrollY > 8);
      ticking = false;
    }

    function requestUpdate() {
      if (ticking) {
        return;
      }

      ticking = true;
      window.requestAnimationFrame(updateHeader);
    }

    updateHeader();
    window.addEventListener("scroll", requestUpdate, { passive: true });
  }

  function initMobileMenu() {
    var toggle = document.querySelector("[data-nav-toggle]");
    var nav = document.querySelector("[data-nav]");
    if (!toggle || !nav) {
      return;
    }

    var label = toggle.querySelector("[data-nav-label]");
    var desktopQuery = window.matchMedia("(min-width: 860px)");

    function setOpen(isOpen) {
      nav.classList.toggle("is-open", isOpen);
      toggle.setAttribute("aria-expanded", String(isOpen));

      if (label) {
        label.textContent = isOpen ? "Chiudi menu" : "Apri menu";
      }
    }

    function closeMenu() {
      if (toggle.getAttribute("aria-expanded") === "true") {
        setOpen(false);
      }
    }

    toggle.addEventListener("click", function () {
      var isOpen = toggle.getAttribute("aria-expanded") === "true";
      setOpen(!isOpen);
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        var wasOpen = toggle.getAttribute("aria-expanded") === "true";
        closeMenu();
        if (wasOpen) {
          toggle.focus();
        }
      }
    });

    document.addEventListener("click", function (event) {
      if (!nav.contains(event.target) && !toggle.contains(event.target)) {
        closeMenu();
      }
    });

    nav.addEventListener("click", function (event) {
      if (event.target.closest("a")) {
        closeMenu();
      }
    });

    function handleDesktopChange(event) {
      if (event.matches) {
        closeMenu();
      }
    }

    if (typeof desktopQuery.addEventListener === "function") {
      desktopQuery.addEventListener("change", handleDesktopChange);
    } else if (typeof desktopQuery.addListener === "function") {
      desktopQuery.addListener(handleDesktopChange);
    }
  }

  function initSmoothScroll() {
    var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

    document.addEventListener("click", function (event) {
      var link = event.target.closest('a[href^="#"]');
      if (!link) {
        return;
      }

      var hash = link.getAttribute("href");
      if (!hash || hash === "#") {
        return;
      }

      var target = document.getElementById(hash.slice(1));
      if (!target) {
        return;
      }

      event.preventDefault();
      target.scrollIntoView({
        behavior: reduceMotion.matches ? "auto" : "smooth",
        block: "start"
      });

      try {
        if (window.history && typeof window.history.pushState === "function") {
          window.history.pushState(null, "", hash);
        }
      } catch (error) {
        // file:// previews can block history updates; scrolling still works.
      }

      if (!target.hasAttribute("tabindex")) {
        target.setAttribute("tabindex", "-1");
      }
      target.focus({ preventScroll: true });
    });
  }

  function initInAppBrowserHint() {
    var hint = document.querySelector("[data-inapp-hint]");
    if (!hint) {
      return;
    }

    var userAgent = navigator.userAgent || "";
    var isInAppBrowser = /FBAN|FBAV|FB_IAB|Instagram/i.test(userAgent);
    if (!isInAppBrowser) {
      return;
    }

    hint.hidden = false;

    var openButton = hint.querySelector("[data-open-browser]");
    if (openButton) {
      openButton.addEventListener("click", function () {
        window.open(window.location.href, "_blank");
      });
    }
  }

  function initPlayLinks() {
    var links = document.querySelectorAll("[data-play-link]");
    if (!links.length) {
      return;
    }

    var packageId = links[0].getAttribute("data-package-id") || "";
    var packagePattern = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/;
    var isValidPackage = packagePattern.test(packageId);
    var warning = document.querySelector("[data-package-warning]");

    if (!isValidPackage) {
      links.forEach(function (link) {
        link.removeAttribute("href");
        link.setAttribute("aria-disabled", "true");
        link.setAttribute("tabindex", "-1");
        link.classList.add("is-disabled");
      });

      if (warning) {
        warning.hidden = false;
      }

      return;
    }

    links.forEach(function (link) {
      link.href = "https://play.google.com/store/apps/details?id=" + packageId;
    });
  }

  onReady(function () {
    setFooterYear();
    initHeaderState();
    initMobileMenu();
    initSmoothScroll();
    initInAppBrowserHint();
    initPlayLinks();
  });
})();
