/**
 * dns.js
 * DNS lookup via Google's DNS-over-HTTPS (DoH) API.
 *
 * Checks:
 *   1. A records  — if none exist, domain doesn't resolve → fail
 *   2. MX records — missing MX on a "business" site is suspicious → warn
 *
 * Endpoint: https://dns.google/resolve?name=DOMAIN&type=A
 */

const DOH_BASE = 'https://dns.google/resolve';
const TIMEOUT_MS = 6000;

/**
 * Query Google DoH for a specific record type.
 * Returns the API JSON response, or null on failure.
 * @param {string} domain
 * @param {string} type - e.g. "A", "MX"
 * @returns {Promise<Object|null>}
 */
async function queryDNS(domain, type) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);

  try {
    const url = `${DOH_BASE}?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(type)}`;
    const res = await fetch(url, {
      signal: controller.signal,
      headers: { Accept: 'application/dns-json' },
    });
    clearTimeout(timer);
    if (!res.ok) return null;
    return await res.json();
  } catch {
    clearTimeout(timer);
    return null;
  }
}

/**
 * Main module export — runs DNS A + MX checks.
 * @param {string} hostname - bare hostname (no protocol)
 * @returns {Promise<{ status, label, detail, raw }>}
 */
export async function checkDNS(hostname) {
  // Run A and MX queries in parallel — never sequentially
  const [aData, mxData] = await Promise.all([
    queryDNS(hostname, 'A'),
    queryDNS(hostname, 'MX'),
  ]);

  // ── A Record analysis ─────────────────────────────────────────────────────
  // RCODE 0 = NOERROR, Answer array contains the resolved records
  const aRecords = aData?.Answer?.filter(r => r.type === 1) ?? []; // type 1 = A
  const resolvedIPs = aRecords.map(r => r.data);

  // ── MX Record analysis ────────────────────────────────────────────────────
  // Legitimate organisations almost always have at least one MX record.
  // Absence doesn't confirm phishing, but it's a yellow flag.
  const mxRecords = mxData?.Answer?.filter(r => r.type === 15) ?? []; // type 15 = MX
  const hasMX = mxRecords.length > 0;

  // ── Determine status ──────────────────────────────────────────────────────
  let status, detail;

  if (resolvedIPs.length === 0) {
    // Domain doesn't resolve at all — strong fail signal
    status = 'fail';
    detail = 'DNS returned no A records — the domain does not resolve to any IP address.';
  } else if (!hasMX) {
    // Resolves but no mail infrastructure — suspicious for a real website
    status = 'warn';
    detail = `Resolves to ${resolvedIPs[0]}${resolvedIPs.length > 1 ? ` (+${resolvedIPs.length - 1} more)` : ''}. No MX records found — legitimate sites typically have mail infrastructure.`;
  } else {
    status = 'pass';
    detail = `Resolves to ${resolvedIPs[0]}${resolvedIPs.length > 1 ? ` (+${resolvedIPs.length - 1} more)` : ''}. MX records present.`;
  }

  return {
    status,
    label: 'DNS Lookup',
    detail,
    raw: {
      aRecords: resolvedIPs,
      mxRecords: mxRecords.map(r => r.data),
      aQueryStatus: aData?.Status,
      mxQueryStatus: mxData?.Status,
    },
  };
}
