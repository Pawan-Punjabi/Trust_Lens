/**
 * scoreEngine.js
 * Aggregates all module results into a single Trust Score (0–100).
 *
 * Module weights (total = 100):
 *   Safe Browsing   → 20
 *   SSL Certificate → 20
 *   Domain Age      → 15
 *   DNS Lookup      → 15
 *   Live Check      → 12
 *   Domain Structure→ 10
 *   TLD Risk        →  8
 *
 * Per-module scoring:
 *   pass  → full weight
 *   warn  → half weight
 *   fail  → 0
 *   skip  → excluded from denominator (weight removed from total)
 */

const WEIGHTS = {
  sb:     20,  // Google Safe Browsing
  ssl:    20,  // SSL Certificate
  age:    15,  // Domain Age
  dns:    15,  // DNS Lookup
  live:   12,  // Live Connectivity
  domain: 10,  // Domain Structure
  tld:     8,  // TLD Risk
};

/**
 * Compute a score from an object of module results.
 * @param {Object} results - keyed by module id, each value has { status }
 * @returns {{ score: number, band: string, color: string, breakdown: Array }}
 */
export function computeScore(results) {
  let earned = 0;
  let possible = 0;
  const breakdown = [];

  for (const [key, weight] of Object.entries(WEIGHTS)) {
    const result = results[key];

    // If module wasn't run or errored, treat as skip
    const status = result?.status ?? 'skip';

    let points = 0;
    if (status === 'pass') {
      points = weight;
    } else if (status === 'warn') {
      points = weight * 0.5;
    } else if (status === 'fail') {
      points = 0;
    } else {
      // 'skip' — exclude from denominator entirely
      breakdown.push({ key, weight, status, points: null, label: result?.label ?? key });
      continue;
    }

    earned += points;
    possible += weight;

    breakdown.push({
      key,
      weight,
      status,
      points,
      label: result?.label ?? key,
      detail: result?.detail ?? '',
    });
  }

  // Protect against all-skip edge case
  const score = possible > 0 ? Math.round((earned / possible) * 100) : 0;

  // Band classification
  let band, color;
  if (score >= 80) {
    band = 'Trusted';
    color = '#00e5ff'; // electric cyan
  } else if (score >= 50) {
    band = 'Caution';
    color = '#ffb300'; // amber
  } else {
    band = 'Dangerous';
    color = '#ff3b3b'; // red
  }

  return { score, band, color, breakdown };
}
