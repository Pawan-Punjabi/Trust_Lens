/**
 * tldCheck.js
 * Classifies the Top-Level Domain of a given hostname as:
 *   fail  → known high-risk / free-abuse TLDs
 *   pass  → established trusted TLDs
 *   warn  → unrecognised / unlisted TLD
 *
 * No network calls required — purely local data.
 */

// High-risk TLDs frequently abused for phishing, malware, and spam
const HIGH_RISK_TLDS = new Set([
  '.tk', '.ml', '.ga', '.cf', '.gq',       // Freenom free domains — massively abused
  '.xyz', '.top', '.click', '.loan',        // SEO/spam/phishing favourites
  '.work', '.download', '.stream',          // Piracy and drive-by download vectors
  '.gdn', '.win', '.buzz', '.rest',         // Low-cost, high-abuse TLDs
  '.fun', '.icu',                           // Commonly found in phishing kits
  '.pw', '.biz', '.bar', '.vip',           // Additional risky TLDs
  '.life', '.live', '.online', '.site',     // Commonly used in phishing
]);

// Established, trusted TLDs with strong registrar oversight
const TRUSTED_TLDS = new Set([
  '.com', '.org', '.net', '.edu', '.gov',  // Legacy trusted TLDs
  '.in', '.co.uk', '.io', '.co', '.us',   // Country-codes with oversight
  '.ca', '.de', '.fr', '.au', '.uk',       // Major country TLDs
  '.jp', '.br', '.it', '.es', '.nl',       // Other reputable country TLDs
  '.eu', '.ch', '.se', '.no', '.dk',       // European TLDs
  '.nz', '.sg', '.hk', '.za',             // Asia-Pacific / Africa
  '.mil', '.int',                           // Restricted-use TLDs
  '.dev', '.app', '.page',                 // Google-operated TLDs (HSTS required)
  '.health', '.bank',                       // Highly regulated TLDs
]);

/**
 * Extract the effective TLD from a hostname.
 * Handles multi-part TLDs like .co.uk correctly.
 * @param {string} hostname
 * @returns {string} TLD with leading dot, e.g. ".com" or ".co.uk"
 */
function extractTLD(hostname) {
  // Remove trailing dot if present (FQDN)
  const host = hostname.replace(/\.$/, '').toLowerCase();
  const parts = host.split('.');

  if (parts.length < 2) return `.${host}`;

  // Check for known two-part TLDs first (e.g. co.uk, com.au)
  const twoPartSuffix = `.${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (TRUSTED_TLDS.has(twoPartSuffix)) return twoPartSuffix;

  return `.${parts[parts.length - 1]}`;
}

/**
 * Main module export — runs TLD risk classification.
 * @param {string} hostname - e.g. "sub.example.co.uk"
 * @returns {Promise<{ status, label, detail, raw }>}
 */
export async function checkTLD(hostname) {
  const tld = extractTLD(hostname);

  let status, detail;

  if (HIGH_RISK_TLDS.has(tld)) {
    // High-risk: fail immediately
    status = 'fail';
    detail = `The TLD "${tld}" is associated with free/low-cost domains widely abused for phishing and malware distribution.`;
  } else if (TRUSTED_TLDS.has(tld)) {
    // Known trusted TLD
    status = 'pass';
    detail = `"${tld}" is a well-established TLD with strong registrar oversight and low abuse rates.`;
  } else {
    // Unlisted — treat as caution, not fail
    status = 'warn';
    detail = `"${tld}" is not on the trusted list. Exercise caution — uncommon TLDs carry higher risk.`;
  }

  return {
    status,
    label: 'TLD Risk',
    detail,
    raw: { tld, hostname },
  };
}
