/* ============================================================================
   get.html
   • APK button reads apkUrl from js/config.js
   • exactly one Lead per APK click (only when leadTracking.onDownloadPage)
   • compact "Apri nel browser" hint only inside a social webview
   • app card values come from APP_CONFIG
   ========================================================================== */

(function () {
  'use strict';

  var CFG = window.APP_CONFIG || {};
  var apkUrl = String(CFG.apkUrl || '').trim();
  var tagApkUrl = CFG.tagApkUrl !== false;
  var inAppFallback = CFG.inAppFallback !== false;
  var browserPkg = CFG.inAppBrowserPackage !== undefined ? String(CFG.inAppBrowserPackage) : '';
  var leadTracking = Object.assign({ onLanding: false, onDownloadPage: true, sendUtm: true }, CFG.leadTracking || {});

  var UTM_KEYS = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term', 'utm_id'];
  var STORE_KEY = 'tt18_tracking_v1';

  var $ = function (sel) { return document.querySelector(sel); };

  var inApp = (function () {
    var ua = navigator.userAgent || '';
    var social = /FBAN|FBAV|FB_IAB|FB4A|FBIOS|Instagram|Messenger/i.test(ua);
    var other = !social && /Line\/|TikTok|musical_ly|Snapchat|Pinterest|Twitter/i.test(ua);
    return {
      active: social || other,
      social: social,
      android: /Android/i.test(ua),
      ios: /iPhone|iPad|iPod/i.test(ua)
    };
  })();

  function isPlaceholder(url) {
    return !url || url === '#' || /example\.(com|org|net)/i.test(url);
  }

  function absolute(url) {
    try { return new URL(url, window.location.href).href; } catch (e) { return url; }
  }

  // Same as sport-tv-it: UTM + fbclid go into the APK URL as well, so the
  // file/CDN request carries the campaign labels.
  function collectParams() {
    var out = {};
    try {
      var stored = JSON.parse(window.sessionStorage.getItem(STORE_KEY) || '{}');
      UTM_KEYS.concat(['fbclid']).forEach(function (key) {
        if (stored[key]) out[key] = stored[key];
      });
    } catch (e) { /* private mode */ }

    try {
      var query = new URLSearchParams(window.location.search);
      UTM_KEYS.concat(['fbclid']).forEach(function (key) {
        var value = query.get(key);
        if (value) out[key] = value;
      });
    } catch (e) { /* ignore */ }

    try {
      window.sessionStorage.setItem(STORE_KEY, JSON.stringify(out));
    } catch (e) { /* private mode */ }
    return out;
  }

  function withParams(url) {
    if (!tagApkUrl) return url;
    try {
      var out = new URL(url, window.location.href);
      var params = collectParams();
      Object.keys(params).forEach(function (key) {
        if (!out.searchParams.has(key)) out.searchParams.set(key, params[key]);
      });
      return out.href;
    } catch (e) {
      return url;
    }
  }

  function buildIntent(url) {
    var u;
    try { u = new URL(url, window.location.href); } catch (e) { return url; }

    if (/(^|\.)play\.google\.com$/i.test(u.hostname)) {
      var appId = u.searchParams.get('id');
      if (appId) return 'market://details?id=' + appId;
    }

    return 'intent://' + u.host + u.pathname + u.search +
      '#Intent;scheme=' + u.protocol.replace(':', '') +
      (browserPkg ? ';package=' + browserPkg : '') +
      ';S.browser_fallback_url=' + encodeURIComponent(u.href) + ';end';
  }

  function openExternal(url) {
    var abs = absolute(url);
    if (!/^https?:/i.test(abs)) { window.location.href = abs; return; }

    var intent = buildIntent(abs);
    console.info('[TT18 get] Android intent:', intent);
    try {
      if (typeof window.__TT18_LAUNCH_INTENT === 'function') window.__TT18_LAUNCH_INTENT(intent);
      else window.location.href = intent;
    } catch (e) {
      console.info('[TT18 get] intent rejected by this webview.');
    }
  }

  function setMeta() {
    var values = {
      '[data-app-name]': CFG.appName || 'TikTok 18+',
      '[data-app-version]': 'v' + (CFG.appVersion || '1.7.3'),
      '[data-app-size]': CFG.appSize || '8.31 MB',
      '[data-app-android]': CFG.minAndroid || 'Android 11+'
    };

    Object.keys(values).forEach(function (sel) {
      var el = $(sel);
      if (el) el.textContent = values[sel];
    });

    var note = $('#apk-note');
    if (note) {
      note.textContent = 'APK file · ' + values['[data-app-size]'] + ' · ' + values['[data-app-version]'];
    }
  }

  function updateLink(link) {
    var ready = !isPlaceholder(apkUrl);
    link.setAttribute('href', ready ? withParams(apkUrl) : '#');
    if (ready) link.removeAttribute('aria-disabled');
    else link.setAttribute('aria-disabled', 'true');
    return ready;
  }

  function boot() {
    var year = $('#year');
    if (year) year.textContent = new Date().getFullYear();

    setMeta();

    var link = $('#apk-link');
    var note = $('#apk-note');
    var ready = link ? updateLink(link) : false;

    if (link) {
      link.addEventListener('click', function (e) {
        if (isPlaceholder(apkUrl)) {
          e.preventDefault();
          if (note) note.textContent = 'APK link is not configured yet (js/config.js → apkUrl).';
          console.info('[TT18 get] apkUrl is a placeholder; download blocked.');
          return;
        }

        if (leadTracking.onDownloadPage && window.TT18Lead) {
          window.TT18Lead.track('download-page');
        }

        if (inAppFallback && inApp.active) {
          e.preventDefault();
          openExternal(link.getAttribute('href') || withParams(apkUrl));
        }
      });
    }

    var hint = $('#inapp-hint');
    if (hint && inAppFallback && inApp.social) {
      hint.hidden = false;
      var open = $('#open-browser');
      if (open) {
        open.addEventListener('click', function () {
          openExternal(window.location.href);
        });
      }
    }

    if (hint && inApp.ios) {
      var p = hint.querySelector('p');
      if (p) {
        p.textContent = 'The app is Android-only. Open this page in the browser of an Android phone, then tap Download APK again.';
      }
    }

    console.info('[TT18 get] ready', {
      apk: ready ? withParams(apkUrl) : 'placeholder',
      tracking: collectParams(),
      inApp: inApp.active,
      social: inApp.social
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot);
  } else {
    boot();
  }

  window.TT18Get = {
    isInApp: function () { return inApp; },
    isReady: function () { return !isPlaceholder(apkUrl); },
    buildIntent: buildIntent,
    openExternal: openExternal,
    setApkUrl: function (url) {
      apkUrl = String(url || '');
      var link = $('#apk-link');
      if (link) updateLink(link);
    }
  };
})();
