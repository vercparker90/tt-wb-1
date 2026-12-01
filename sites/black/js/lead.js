/* ============================================================================
   Lead — one shared conversion event for Meta Pixel and dataLayer.
   Called only by the APK button handler in js/get.js.
   ========================================================================== */

(function () {
  'use strict';

  var CFG = window.APP_CONFIG || {};
  var defaults = {
    name: 'Lead',
    params: {
      content_name: 'TikTok 18+ — Android APK',
      content_category: 'download',
      content_type: 'product'
    },
    value: 0,
    currency: 'EUR',
    addToCart: false
  };

  var cfg = Object.assign({}, defaults, CFG.leadEvent || {});
  cfg.params = Object.assign({}, defaults.params, (CFG.leadEvent && CFG.leadEvent.params) || {});
  var leadTracking = Object.assign({ onLanding: false, onDownloadPage: true, sendUtm: true }, CFG.leadTracking || {});

  function fbqReady() {
    return typeof window.fbq === 'function';
  }

  // Same approach as sport-tv-it: merge the session copy with the current
  // URL, then put UTM labels into the Lead payload and dataLayer.
  var UTM_KEYS = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_content', 'utm_term', 'utm_id'];
  var STORAGE_KEY = 'tt18_tracking_v1';

  function readUtm() {
    var out = {};

    try {
      var stored = JSON.parse(window.sessionStorage.getItem(STORAGE_KEY) || '{}');
      UTM_KEYS.forEach(function (key) {
        if (stored[key]) out[key] = stored[key];
      });
    } catch (e) { /* private mode */ }

    try {
      var query = new URLSearchParams(window.location.search);
      UTM_KEYS.forEach(function (key) {
        var value = query.get(key);
        if (value) out[key] = value;
      });
    } catch (e) { /* ignore */ }

    try {
      window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(out));
    } catch (e) { /* private mode */ }
    return out;
  }

  function track(source) {
    var params = Object.assign({}, cfg.params);

    if (leadTracking.sendUtm !== false) {
      var utm = readUtm();
      UTM_KEYS.forEach(function (key) {
        if (utm[key]) params[key] = utm[key];
      });
    }

    if (cfg.value) {
      params.value = cfg.value;
      if (cfg.currency) params.currency = cfg.currency;
    }

    var payload = {
      event: cfg.name || 'Lead',
      params: params,
      source: source || 'button',
      at: new Date().toISOString()
    };

    if (fbqReady()) {
      try {
        if (cfg.addToCart) window.fbq('track', 'AddToCart', params);
        window.fbq('track', cfg.name || 'Lead', params, {
          eventID: 'lead_' + Date.now() + '_' + Math.random().toString(36).slice(2, 7)
        });
      } catch (e) {
        console.warn('[TT18 lead] pixel error', e);
      }
    } else {
      console.info('[TT18 lead] pixel is not connected; event payload:', payload);
    }

    window.dataLayer = window.dataLayer || [];
    window.dataLayer.push({
      event: 'lead',
      lead_source: payload.source,
      lead_event: payload.event,
      lead_params: params,
      utm_source: params.utm_source || '',
      utm_medium: params.utm_medium || '',
      utm_campaign: params.utm_campaign || '',
      utm_content: params.utm_content || ''
    });
    document.dispatchEvent(new CustomEvent('app:lead', { detail: payload }));
    return payload;
  }

  window.TT18Lead = { track: track, event: cfg, readUtm: readUtm };
})();
