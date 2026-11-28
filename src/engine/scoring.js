/**
 * @module scoring
 * @description Maps the zxcvbn-ts 0–4 score to a user-facing 0–100 display
 * index with named category bands. Caps the score when the password matches
 * the common-password blocklist.
 *
 * Score mapping:  0 → 0 | 1 → 25 | 2 → 50 | 3 → 75 | 4 → 100
 * Blocklist cap:  If matched, Math.min(mapped, 15)
 *
 * Category bands:
 *   0–19   Very Weak
 *   20–39  Weak
 *   40–59  Medium
 *   60–79  Strong
 *   80–100 Very Strong
 *
 * Owner: Member 4
 */

// ── Score mapping table ───────────────────────────────────────────────
const SCORE_MAP = {
  0: 0,
  1: 25,
  2: 50,
  3: 75,
  4: 100,
};

// ── Blocklist cap ─────────────────────────────────────────────────────
const BLOCKLIST_CAP = 15;

/**
 * Derive the string category label from a 0–100 display score.
 *
 * @param {number} score — integer 0–100
 * @returns {string}
 */
export function getCategory(score) {
  if (score <= 19) return 'Very Weak';
  if (score <= 39) return 'Weak';
  if (score <= 59) return 'Medium';
  if (score <= 79) return 'Strong';
  return 'Very Strong';
}

/**
 * Convert the estimator's 0–4 score into a 0–100 display score plus
 * a human-readable category, optionally capping for blocklist hits.
 *
 * @param {number}  estimatorScore    — 0–4 from zxcvbn-ts
 * @param {boolean} blocklistMatched  — true if the password hit the blocklist
 * @returns {{ score: number, category: string }}
 */
export function toDisplayScore(estimatorScore, blocklistMatched = false) {
  // Safe lookup with fallback
  let score = SCORE_MAP[estimatorScore] ?? 0;

  // Cap when the password is in the common-password blocklist
  if (blocklistMatched) {
    score = Math.min(score, BLOCKLIST_CAP);
  }

  return {
    score,
    category: getCategory(score),
  };
}

/**
 * Compute model-estimated guess information in bits.
 * NOTE: This is NOT Shannon entropy — it is log₂(guesses) from the
 * zxcvbn-ts pattern model.
 *
 * @param {number} guesses
 * @returns {number}
 */
export function toEstimatedGuessBits(guesses) {
  if (!guesses || guesses <= 0) return 0;
  return Math.round(Math.log2(guesses) * 10) / 10;
}
