/* ==========================================================================
   BATTLESPACE RETRO — Meta Pixel
   PageView only. The pixel is not loaded when PIXEL_ID is empty.
   Replace the empty string with your numeric Meta Pixel ID before publishing
   if you need measurement. No other events are sent.
   ========================================================================== */

(function () {
  "use strict";

  var PIXEL_ID = "1147227451293341";

  if (!PIXEL_ID || !/^[0-9]{8,20}$/.test(PIXEL_ID)) {
    return;
  }

  if (window.__veltRaPageViewSent) {
    return;
  }
  window.__veltRaPageViewSent = true;

  if (!window.fbq) {
    var fbq = function () {
      if (fbq.callMethod) {
        fbq.callMethod.apply(fbq, arguments);
      } else {
        fbq.queue.push(arguments);
      }
    };

    if (!window._fbq) {
      window._fbq = fbq;
    }

    fbq.push = fbq;
    fbq.loaded = true;
    fbq.version = "2.0";
    fbq.queue = [];
    window.fbq = fbq;
  }

  var script = document.createElement("script");
  script.async = true;
  script.src = "https://connect.facebook.net/en_US/fbevents.js";
  document.head.appendChild(script);

  window.fbq("init", PIXEL_ID);
  window.fbq("track", "PageView");
})();
