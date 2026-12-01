/* ============================================================================
   Landing CTAs (old design)
   • href="get.html" works without JavaScript
   • with JS, ad identifiers are carried over to get.html
   • inside Facebook / Instagram / Android WebView the get page is forced
     into an external browser with intent:// — no in-webview fallback
   ========================================================================== */

(function () {
  'use strict';

  var CFG = window.APP_CONFIG || {};
  var config = {
    apkUrl: String(CFG.apkUrl || '').trim(),
    downloadPage: CFG.downloadPage === undefined ? 'get.html' : String(CFG.downloadPage).trim(),
    inAppFallback: CFG.inAppFallback !== false,
    inAppBrowserPackage: CFG.inAppBrowserPackage !== undefined ? String(CFG.inAppBrowserPackage) : ''
  };

  var inApp = (function () {
    var ua = navigator.userAgent || '';
    var social = /FBAN|FBAV|FB_IAB|FB4A|FBIOS|Instagram|Messenger|Line\/|TikTok|musical_ly|Snapchat|Pinterest|Twitter/i.test(ua);
    var webview = /;\s*wv\)/i.test(ua) || /\bwv\b/i.test(ua);
    return {
      active: social || webview,
      social: social,
      webview: webview,
      android: /Android/i.test(ua),
      ios: /iPhone|iPad|iPod/i.test(ua)
    };
  })();

  // Same list as sport-tv-it. URLSearchParams.get() is used instead of
  // forEach() so older Android WebViews keep the parameters as well.
  var TRACKING_KEYS = ['fbclid', 'gclid', 'utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term', 'utm_id'];
  var STORAGE_KEY = 'tt18_tracking_v1';

  function readUrlTracking() {
    var out = {};
    try {
      var query = new URLSearchParams(window.location.search);
      TRACKING_KEYS.forEach(function (key) {
        var value = query.get(key);
        if (value) out[key] = value;
      });
    } catch (e) { /* ignore */ }
    return out;
  }

  function readStoredTracking() {
    try {
      var raw = window.sessionStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : {};
    } catch (e) {
      return {};
    }
  }

  function saveTracking(values) {
    try {
      if (values && Object.keys(values).length) {
        window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(values));
      }
    } catch (e) { /* ignore */ }
  }

  // URL wins. A session copy covers reloads/redirects that drop the query;
  // it is never mixed with a new, different ad URL.
  function getTracking() {
    var fromUrl = readUrlTracking();
    if (Object.keys(fromUrl).length) {
      saveTracking(fromUrl);
      return fromUrl;
    }
    return readStoredTracking();
  }

  function withTracking(url) {
    try {
      var out = new URL(url, window.location.href);
      var tracking = getTracking();
      TRACKING_KEYS.forEach(function (key) {
        var value = tracking[key];
        if (value && !out.searchParams.has(key)) out.searchParams.set(key, value);
      });
      return out.href;
    } catch (e) {
      return url;
    }
  }

  function landingTarget() {
    return config.downloadPage || config.apkUrl;
  }

  function buildIntent(url) {
    var u;
    try { u = new URL(url, window.location.href); } catch (e) { return url; }

    if (/(^|\.)play\.google\.com$/i.test(u.hostname)) {
      var appId = u.searchParams.get('id');
      if (appId) return 'market://details?id=' + appId;
    }

    var pkg = config.inAppBrowserPackage;
    return 'intent://' + u.host + u.pathname + u.search +
      '#Intent;scheme=' + u.protocol.replace(':', '') +
      (pkg ? ';package=' + pkg : '') +
      ';end';
  }

  function launchIntent(intent) {
    // QA / partner hook: an embedded shell can route intent:// itself.
    if (typeof window.__TT18_LAUNCH_INTENT === 'function') {
      window.__TT18_LAUNCH_INTENT(intent);
      return;
    }
    window.location.href = intent;
  }

  function bind() {
    var target = landingTarget();
    if (!target) return;

    var href = withTracking(target);
    var links = document.querySelectorAll('#downloadBtn, #downloadBtn2, [data-download]');

    Array.prototype.forEach.call(links, function (link) {
      // Merge into the current href instead of overwriting it with a bare
      // get.html. This keeps parameters applied by the wrapper.
      var current = link.getAttribute('href') || target;
      var tracked = withTracking(current);
      if (tracked) link.setAttribute('href', tracked);

      link.addEventListener('click', function (e) {
        if (!config.inAppFallback || !inApp.active) return;

        e.preventDefault();
        var clickHref = link.getAttribute('href') || href;
        var intent = buildIntent(clickHref);
        console.info('[TT18 landing] opening get.html in external browser:', intent);
        try {
          launchIntent(intent);
        } catch (err) {
          console.info('[TT18 landing] this webview refused intent://');
        }
      });
    });

    console.info('[TT18 landing] ready', {
      target: href,
      tracking: getTracking(),
      inApp: inApp.active,
      webview: inApp.webview
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', bind);
  } else {
    bind();
  }

  window.LandingApp = {
    config: config,
    isInApp: function () { return inApp; },
    landingTarget: landingTarget,
    withTracking: withTracking,
    getTracking: getTracking,
    buildIntent: buildIntent
  };
})();
