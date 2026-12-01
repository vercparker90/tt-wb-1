/* ============================================================================
   SINGLE SOURCE OF TRUTH — change links and tracking only here.
   ----------------------------------------------------------------------------
   All landing CTAs lead to downloadPage; the button on get.html downloads apkUrl.
   ========================================================================== */

window.APP_CONFIG = {

  /* Direct APK file URL. Placeholder until the real file is supplied. */
  apkUrl: "https://buckeyearcherysolutions.com/TT_Web_23-10/app_get_c4e8.php",

  /* Landing CTAs open this page. Use "" to send them straight to apkUrl. */
  downloadPage: "get.html",

  /* Add utm_* + fbclid to the APK URL itself (like sport-tv-it). */
  tagApkUrl: true,

  /* Meta Pixel ID: digits only. Empty = pixel is not loaded. */
  fbPixelId: "1147227451293341",

  /* App facts shown in the get.html card and button note. */
  appName: "TikTok 18+",
  appVersion: "1.7.3",
  appSize: "8.31 MB",
  minAndroid: "Android 11+",

  /* Conversion event sent only from the APK button on get.html. */
  leadEvent: {
    name: "Lead",
    params: {
      content_name: "TikTok 18+ — Android APK",
      content_category: "download",
      content_type: "product"
    },
    value: 0,
    currency: "EUR",
    addToCart: false
  },

  /* onLanding is deliberately OFF: the landing only navigates, so one Lead
     is counted for the actual APK click on get.html. */
  leadTracking: {
    onLanding: false,
    onDownloadPage: true,
    sendUtm: true
  },

  /* Facebook / Instagram webview handling. */
  inAppFallback: true,
  inAppBrowserPackage: "",

  openInNewTab: false,
  headerCta: true
};
