/**
 * content.js — TrustLens Content Script
 *
 * STRICT SIZE BUDGET: Must remain under 5KB.
 * RULES:
 *   - NEVER inject anything into the page DOM
 *   - NEVER modify page styles or content
 *   - Only reads window.location.hostname
 *   - Posts hostname to background on page load
 *   - Listens for ping from popup so popup can get hostname
 */

(function () {
  'use strict';

  const hostname = window.location.hostname;
  if (!hostname) return; // Ignore empty (e.g., new tab page)

  // Notify background that this tab's hostname is known.
  // Background can use this to pre-warm the cache if desired.
  chrome.runtime.sendMessage({
    type: 'PAGE_HOSTNAME',
    hostname,
    href: window.location.href,
  }).catch(() => {
    // Ignore — background may not be awake yet, popup will query directly
  });

  // Listen for hostname queries from popup.js
  // Popup sends { type: 'GET_HOSTNAME' } and awaits the response.
  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg.type === 'GET_HOSTNAME') {
      sendResponse({
        hostname: window.location.hostname,
        href: window.location.href,
        protocol: window.location.protocol,
      });
      return true; // Keep channel open for async (though this is sync)
    }
  });
}());
