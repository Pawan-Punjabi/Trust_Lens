/**
 * background.js — TrustLens Service Worker
 *
 * Responsibilities:
 *   1. Live connectivity check (fetch with 4s timeout + redirect detection)
 *   2. Cache management (chrome.storage.session, 5-min TTL)
 *   3. Badge text + color update after scan
 *   4. Message routing — popup sends SCAN request, background runs checks
 *      and returns results. Popup can also request CACHED results.
 *
 * MV3 rules obeyed:
 *   - No persistent listeners (activates on demand)
 *   - No setInterval / long-lived processes
 *   - All async operations use Promise.allSettled()
 */

import { checkDNS }            from './utils/dns.js';
import { checkSSL, checkDomainStructure } from './utils/certificate.js';
import { checkTLD }            from './utils/tldCheck.js';
import { checkDomainAge }      from './utils/domainAge.js';
import { checkSafeBrowsing }   from './utils/safeBrowsing.js';
import { computeScore }        from './utils/scoreEngine.js';

// ── Cache constants ──────────────────────────────────────────────────────────
const CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes

/** Build the cache key for a domain */
function cacheKey(domain) {
  return `cache_${domain}`;
}

/**
 * Read a cached scan result from chrome.storage.session.
 * Returns null if cache miss or TTL expired.
 * @param {string} domain
 */
async function readCache(domain) {
  try {
    const data = await chrome.storage.session.get(cacheKey(domain));
    const entry = data[cacheKey(domain)];
    if (!entry) return null;

    const age = Date.now() - entry.timestamp;
    if (age > CACHE_TTL_MS) {
      // Stale — remove it
      await chrome.storage.session.remove(cacheKey(domain));
      return null;
    }
    return entry.results;
  } catch {
    return null;
  }
}

/**
 * Write scan results to chrome.storage.session with a timestamp.
 * @param {string} domain
 * @param {Object} results
 */
async function writeCache(domain, results) {
  try {
    await chrome.storage.session.set({
      [cacheKey(domain)]: { results, timestamp: Date.now() },
    });
  } catch {
    // Storage write failure is non-fatal
  }
}

// ── Live Connectivity Check ──────────────────────────────────────────────────

/**
 * Fetch the domain's root URL with a 4-second timeout.
 * Detects redirect chains by comparing the final URL's hostname
 * to the original domain.
 *
 * @param {string} url - full URL including protocol
 * @param {string} originalDomain - hostname we expect to land on
 * @returns {Promise<{ status, label, detail, raw }>}
 */
async function checkLiveConnectivity(url, originalDomain) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 4000);

  try {
    const res = await fetch(url, {
      signal: controller.signal,
      method: 'HEAD',           // Lightweight — don't download the body
      redirect: 'follow',       // Follow redirects so we can detect chains
      cache: 'no-store',
      credentials: 'omit',
    });
    clearTimeout(timer);

    // Check final URL after redirects
    const finalUrl = res.url;
    let finalHostname = '';
    try {
      finalHostname = new URL(finalUrl).hostname;
    } catch {
      finalHostname = originalDomain;
    }

    const wasRedirected = finalHostname !== originalDomain;

    if (wasRedirected) {
      return {
        status: 'warn',
        label: 'Live Check',
        detail: `Site redirects to a different domain: "${finalHostname}". Original: "${originalDomain}". Could be legitimate CDN or suspicious redirect.`,
        raw: { originalDomain, finalHostname, finalUrl, statusCode: res.status },
      };
    }

    return {
      status: 'pass',
      label: 'Live Check',
      detail: `Site is reachable (HTTP ${res.status}). No cross-domain redirect detected.`,
      raw: { originalDomain, finalHostname, statusCode: res.status },
    };

  } catch (err) {
    clearTimeout(timer);
    const isTimeout = err.name === 'AbortError';
    return {
      status: 'fail',
      label: 'Live Check',
      detail: isTimeout
        ? 'Site did not respond within 4 seconds — possibly offline or blocking.'
        : `Site unreachable: ${err.message}`,
      raw: { error: err.message, timeout: isTimeout },
    };
  }
}

// ── Badge Update ─────────────────────────────────────────────────────────────

/**
 * Update the extension toolbar badge with the trust score.
 * @param {number} score
 * @param {string} color - hex colour string
 * @param {number} tabId
 */
async function updateBadge(score, color, tabId) {
  try {
    await chrome.action.setBadgeText({
      text: score.toString(),
      tabId,
    });
    await chrome.action.setBadgeBackgroundColor({
      color,
      tabId,
    });
  } catch {
    // Badge update failure is non-fatal (tab may have closed)
  }
}

// ── Main Scan Orchestrator ───────────────────────────────────────────────────

/**
 * Run all analysis modules in parallel.
 * Fast Mode skips network-heavy checks (live, dns, ssl, safe browsing).
 *
 * @param {Object} opts
 * @param {string}  opts.url      - full URL
 * @param {string}  opts.hostname - bare hostname
 * @param {boolean} opts.fastMode - if true, run only local checks
 * @param {number}  opts.tabId    - chrome tab ID for SSL check
 * @returns {Promise<Object>} - all module results keyed by module id
 */
async function runScan({ url, hostname, fastMode, tabId }) {
  // ── Always-run modules (Fast Mode) ──────────────────────────────────────
  const fastPromises = {
    tld:    checkTLD(hostname),
    domain: checkDomainStructure(hostname),
    age:    checkDomainAge(hostname),
  };

  // ── Full Scan additional modules ─────────────────────────────────────────
  const fullPromises = fastMode ? {} : {
    live: checkLiveConnectivity(url, hostname),
    dns:  checkDNS(hostname),
    ssl:  checkSSL(tabId, hostname, null),
    sb:   checkSafeBrowsing(url),
  };

  const allPromises = { ...fastPromises, ...fullPromises };

  // Run all in parallel — never await sequentially
  const keys = Object.keys(allPromises);
  const settled = await Promise.allSettled(Object.values(allPromises));

  const results = {};
  keys.forEach((key, i) => {
    const outcome = settled[i];
    if (outcome.status === 'fulfilled') {
      results[key] = outcome.value;
    } else {
      // Module threw an unexpected error — treat as warn
      results[key] = {
        status: 'warn',
        label: key,
        detail: `Module error: ${outcome.reason?.message ?? 'Unknown error'}`,
        raw: { error: outcome.reason?.message },
      };
    }
  });

  // For fast mode, inject placeholder results for skipped modules
  if (fastMode) {
    const skipped = { status: 'skip', detail: 'Not run in Fast Mode.' };
    results.live = results.live ?? { ...skipped, label: 'Live Check' };
    results.dns  = results.dns  ?? { ...skipped, label: 'DNS Lookup' };
    results.ssl  = results.ssl  ?? { ...skipped, label: 'SSL Certificate' };
    results.sb   = results.sb   ?? { ...skipped, label: 'Safe Browsing' };
  }

  return results;
}

// ── Message Listener ──────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {

  // ── SCAN request from popup ──────────────────────────────────────────────
  if (msg.type === 'SCAN') {
    const { url, hostname, fastMode, tabId, forceRefresh } = msg;

    (async () => {
      // Check session cache first (unless force refresh requested)
      if (!forceRefresh) {
        const cached = await readCache(hostname);
        if (cached) {
          sendResponse({ success: true, results: cached, fromCache: true });
          return;
        }
      }

      // Run fresh scan
      let results;
      try {
        results = await runScan({ url, hostname, fastMode, tabId });
      } catch (err) {
        sendResponse({ success: false, error: err.message });
        return;
      }

      // Compute trust score
      const scoreResult = computeScore(results);
      results._score = scoreResult;

      // Cache results
      await writeCache(hostname, results);

      // Update badge
      await updateBadge(scoreResult.score, scoreResult.color, tabId);

      sendResponse({ success: true, results, fromCache: false });
    })();

    return true; // Keep message channel open for async response
  }

  // ── CLEAR_CACHE request from options page ────────────────────────────────
  if (msg.type === 'CLEAR_CACHE') {
    chrome.storage.session.clear().then(() => {
      sendResponse({ success: true });
    }).catch(() => {
      sendResponse({ success: false });
    });
    return true;
  }

  // ── PAGE_HOSTNAME from content script — no-op, just acknowledge ──────────
  if (msg.type === 'PAGE_HOSTNAME') {
    // Could pre-warm cache here in future
    return false;
  }
});
