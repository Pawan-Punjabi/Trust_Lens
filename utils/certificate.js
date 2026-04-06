/**
 * certificate.js
 * Exports two modules:
 *
 * 1. checkSSL(tabId, hostname)
 *    — Queries chrome.tabs for security state info (protocol, cert details)
 *    — Checks: HTTPS, self-signed, domain mismatch, cert expiry
 *
 * 2. checkDomainStructure(hostname)
 *    — Parses the URL using the native URL API
 *    — Detects: deep subdomain nesting, homograph (non-ASCII) chars,
 *      brand names embedded as subdomains of unrelated apex domains
 */

// ════════════════════════════════════════════════════════════════════
// MODULE 1 — SSL Certificate Check
// ════════════════════════════════════════════════════════════════════

/**
 * Attempt to retrieve certificate information for the active tab.
 * Chrome extensions can access Security info via chrome.tabs.
 * However, direct cert access from MV3 is limited; we use what's available.
 *
 * Since chrome.tabs.get() SecurityState is available for the active tab,
 * and chrome.webRequest can capture securityInfo in background, we handle
 * the scenario where cert data may come from background (prefetched) or
 * we fall back to URL-protocol inspection.
 *
 * @param {number} tabId
 * @param {string} hostname
 * @param {Object|null} securityInfo - optional pre-fetched cert info from background
 * @returns {Promise<{ status, label, detail, raw }>}
 */
export async function checkSSL(tabId, hostname, securityInfo = null) {
  // ── Fallback: check if site uses HTTPS at minimum ─────────────────────────
  // If no securityInfo is available (can't always get cert detail in MV3),
  // we use the tab's URL protocol as a baseline.
  try {
    const tab = await chrome.tabs.get(tabId);
    const url = tab.url || '';
    const isHTTPS = url.startsWith('https://');
    const isHTTP  = url.startsWith('http://');

    // If no detailed cert info from background, use protocol only
    if (!securityInfo) {
      if (!isHTTPS && !isHTTP) {
        return {
          status: 'warn',
          label: 'SSL Certificate',
          detail: 'Page is loaded via a non-HTTP/S protocol — full SSL check not applicable.',
          raw: { protocol: url.split(':')[0], source: 'url-check' },
        };
      }

      if (isHTTP) {
        return {
          status: 'fail',
          label: 'SSL Certificate',
          detail: 'Site uses plain HTTP — no SSL/TLS encryption. All data is transmitted in clear text.',
          raw: { protocol: 'http', encrypted: false, source: 'url-check' },
        };
      }

      // HTTPS confirmed but no cert detail available
      return {
        status: 'pass',
        label: 'SSL Certificate',
        detail: 'Connection is encrypted via HTTPS. Detailed certificate information could not be retrieved.',
        raw: { protocol: 'https', source: 'url-check' },
      };
    }

    // ── Detailed cert analysis (when securityInfo is available) ───────────
    const { state, details } = securityInfo;

    // state: 'secure', 'insecure', 'broken', 'mixed'
    if (state === 'insecure' || state === 'broken') {
      return {
        status: 'fail',
        label: 'SSL Certificate',
        detail: `SSL security state is "${state}". The connection is not properly encrypted.`,
        raw: securityInfo,
      };
    }

    if (!details) {
      return {
        status: isHTTPS ? 'pass' : 'fail',
        label: 'SSL Certificate',
        detail: isHTTPS
          ? 'HTTPS confirmed. Certificate details unavailable in this context.'
          : 'No SSL detected.',
        raw: { state, source: 'security-state' },
      };
    }

    const certDetails = details.certificate;
    const issues = [];

    // Check 1: Domain mismatch
    const sanNames = certDetails?.subjectAlternativeNames ?? [];
    const certSubject = certDetails?.subject ?? '';
    const hostnameMatches = sanNames.some(san =>
      san.name === hostname ||
      (san.name.startsWith('*.') && hostname.endsWith(san.name.slice(1)))
    ) || certSubject.includes(hostname);

    if (!hostnameMatches && sanNames.length > 0) {
      issues.push('Certificate domain mismatch — cert is not issued for this hostname');
    }

    // Check 2: Self-signed (issuer == subject)
    const issuer = certDetails?.issuer ?? '';
    const subject = certDetails?.subject ?? '';
    if (issuer && subject && issuer === subject) {
      issues.push('Self-signed certificate — not issued by a trusted CA');
    }

    // Check 3: Expiry within 30 days
    let expiryStr = 'Unknown';
    let daysUntilExpiry = Infinity;
    if (certDetails?.validityPeriod?.end) {
      const expiry = new Date(certDetails.validityPeriod.end * 1000);
      expiryStr = expiry.toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });
      daysUntilExpiry = Math.floor((expiry - new Date()) / (1000 * 60 * 60 * 24));
      if (daysUntilExpiry < 0) {
        issues.push('Certificate has expired');
      } else if (daysUntilExpiry < 30) {
        issues.push(`Certificate expires soon — ${daysUntilExpiry} day(s) remaining`);
      }
    }

    if (issues.length > 0) {
      const isCritical = issues.some(i => i.includes('Self-signed') || i.includes('mismatch') || i.includes('expired'));
      return {
        status: isCritical ? 'fail' : 'warn',
        label: 'SSL Certificate',
        detail: issues.join(' · ') + (issuer ? ` · Issuer: ${issuer}` : '') + ` · Expires: ${expiryStr}`,
        raw: { issuer, expiryStr, daysUntilExpiry, issues, sanNames: sanNames.map(s => s.name) },
      };
    }

    return {
      status: 'pass',
      label: 'SSL Certificate',
      detail: `Valid HTTPS certificate${issuer ? ` issued by ${issuer}` : ''}. Expires: ${expiryStr}.`,
      raw: { issuer, expiryStr, daysUntilExpiry, issues: [] },
    };

  } catch (err) {
    return {
      status: 'warn',
      label: 'SSL Certificate',
      detail: 'SSL check encountered an error — possibly restricted page (chrome://, about:).',
      raw: { error: err.message },
    };
  }
}


// ════════════════════════════════════════════════════════════════════
// MODULE 2 — Domain & Subdomain Structure Analysis
// ════════════════════════════════════════════════════════════════════

/**
 * A non-exhaustive list of well-known brand names that, if found as
 * subdomains of unrelated apex domains, indicate subdomain spoofing.
 * E.g. "paypal.hacker.com" — "paypal" is a brand, apex is "hacker.com"
 */
const BRAND_NAMES = new Set([
  'paypal', 'google', 'facebook', 'apple', 'amazon', 'microsoft',
  'netflix', 'instagram', 'twitter', 'linkedin', 'whatsapp', 'youtube',
  'gmail', 'outlook', 'office365', 'dropbox', 'icloud', 'bankofamerica',
  'chase', 'wellsfargo', 'citibank', 'barclays', 'hsbc', 'sbi', 'hdfc',
  'icici', 'paytm', 'phonepe', 'gpay', 'ebay', 'shopify', 'stripe',
  'coinbase', 'binance', 'crypto',
]);

/**
 * Check if a string contains non-ASCII (homograph / IDN spoofing) characters.
 * Attackers use Unicode chars that look like ASCII (e.g. Cyrillic "а" = U+0430
 * vs Latin "a" = U+0061) to impersonate legitimate domains.
 * @param {string} str
 * @returns {boolean}
 */
function hasNonASCII(str) {
  // eslint-disable-next-line no-control-regex
  return /[^\x00-\x7F]/.test(str);
}

/**
 * Extract registrable domain (apex) from a hostname.
 * Simplified approach: last two labels unless second-to-last is known SLD.
 * @param {string[]} parts - hostname split by '.'
 * @returns {string}
 */
function getApexDomain(parts) {
  // Known second-level domains (SLDs) that pair with country codes
  const knownSLDs = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac']);
  if (
    parts.length >= 3 &&
    knownSLDs.has(parts[parts.length - 2]) &&
    parts[parts.length - 1].length === 2
  ) {
    // e.g. example.co.uk → apex = "example.co.uk" (last 3 parts)
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

/**
 * Main module export — analyses domain/subdomain structure.
 * @param {string} hostname - e.g. "secure.paypal.com.hacker.net"
 * @returns {Promise<{ status, label, detail, raw }>}
 */
export async function checkDomainStructure(hostname) {
  const parts = hostname.toLowerCase().split('.');
  const apex = getApexDomain(parts);
  const subdomainParts = parts.slice(0, parts.length - apex.split('.').length);
  const subdomainDepth = subdomainParts.length;

  const issues = [];
  const flags = {};

  // ── Check 1: Non-ASCII / Homograph characters ─────────────────────────────
  // Attackers register lookalike domains (e.g. pаypal.com with Cyrillic "а")
  if (hasNonASCII(hostname)) {
    issues.push('Non-ASCII characters detected — possible homograph/IDN spoofing attack');
    flags.homograph = true;
  }

  // ── Check 2: Excessive subdomain depth ───────────────────────────────────
  // Real sites rarely need more than 3 subdomain labels (e.g. mail.corp.example.com)
  // Deep nesting like secure.login.paypal.com.example.xyz is a phishing tactic
  if (subdomainDepth > 3) {
    issues.push(`Unusually deep subdomain nesting (${subdomainDepth} levels) — typical of URL padding attacks`);
    flags.deepNesting = true;
  }

  // ── Check 3: Brand name embedded in subdomain of unrelated apex ───────────
  // e.g. hostname = "paypal.verify.evil.com" → subdomains include "paypal"
  // but apex is "evil.com" — spoofing PayPal
  const embeddedBrands = subdomainParts.filter(part => BRAND_NAMES.has(part));
  if (embeddedBrands.length > 0) {
    // Only flag if the apex domain itself is NOT the brand (e.g., paypal.com is fine)
    const apexRoot = apex.split('.')[0];
    const falseBrands = embeddedBrands.filter(b => b !== apexRoot);
    if (falseBrands.length > 0) {
      issues.push(`Brand name "${falseBrands[0]}" used as subdomain of unrelated apex "${apex}" — likely spoofing`);
      flags.brandSpoofing = true;
    }
  }

  // ── Build result ──────────────────────────────────────────────────────────
  let status, detail;

  if (flags.homograph || flags.brandSpoofing) {
    status = 'fail';
    detail = issues.join(' · ');
  } else if (flags.deepNesting) {
    status = 'warn';
    detail = issues.join(' · ');
  } else {
    status = 'pass';
    detail = `Domain structure looks normal. Apex: "${apex}"${subdomainDepth > 0 ? `, subdomain depth: ${subdomainDepth}` : ', no subdomains'}.`;
  }

  return {
    status,
    label: 'Domain Structure',
    detail,
    raw: {
      hostname,
      apex,
      subdomains: subdomainParts,
      subdomainDepth,
      flags,
    },
  };
}
