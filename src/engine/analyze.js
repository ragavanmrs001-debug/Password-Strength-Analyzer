/**
 * @module analyze
 * @description Integration hub — calls the estimator, blocklist, pattern
 * detector, scorer, and recommendation engine, then returns the single
 * clean Final Result Object to the Web Worker / main thread.
 *
 * PRIVACY: The raw password is NEVER included in the returned result.
 *
 * Owner: Member 5 (Team Leader)
 */

import { estimatePassword } from './estimator.js';
import { checkBlocklist } from './blocklist.js';
import { detectCustomPatterns } from './patternDetector.js';
import { toDisplayScore, toEstimatedGuessBits } from './scoring.js';
import { buildWarnings, buildRecommendations } from './recommendations.js';

/**
 * Run all analysis modules and produce the Final Result Object.
 *
 * @param {string} password — the raw user input, UNCHANGED.
 * @returns {Promise<object>} — the Final Result Object (never contains raw password).
 */
export async function analyzePassword(password) {
  // ── Guard: empty / non-string input ─────────────────────────────────
  if (typeof password !== 'string' || password.length === 0) {
    return {
      score: 0,
      category: 'Very Weak',
      estimator: { score: 0, guesses: 0, guessesLog10: 0 },
      crackTimes: {
        onlineThrottled: '',
        onlineNoThrottling: '',
        offlineSlowHash: '',
        offlineFastHash: '',
      },
      blocklist: { matched: false, matchType: null },
      patterns: [],
      warnings: [],
      suggestions: [],
      guessBits: 0,
    };
  }

  // ── 1. Core estimator (Member 2) ────────────────────────────────────
  const est = estimatePassword(password);

  // ── 2. Blocklist lookup (Member 3) — graceful degradation ───────────
  let bl;
  try {
    bl = await checkBlocklist(password);
  } catch {
    bl = { matched: false, matchType: null };
  }

  // ── 3. Custom pattern detection (Member 3) ──────────────────────────
  const customPatterns = detectCustomPatterns(password);

  // ── 4. Display score & category (Member 4) ──────────────────────────
  const { score, category } = toDisplayScore(est.score, bl.matched);

  // ── 5. Warnings — deduplicated (Member 4) ───────────────────────────
  const warnings = buildWarnings(est.feedback, customPatterns, bl);

  // ── 6. Recommendations (Member 4) ───────────────────────────────────
  const suggestions = buildRecommendations({
    score,
    blocklist: bl,
    patterns: customPatterns,
    estimatorFeedback: est.feedback,
    passwordLength: password.length,
  });

  // ── 7. Compose Final Result Object ──────────────────────────────────
  return {
    score,
    category,
    estimator: {
      score: est.score,
      guesses: est.guesses,
      guessesLog10: est.guessesLog10,
    },
    crackTimes: est.crackTimes,
    blocklist: {
      matched: bl.matched,
      matchType: bl.matchType ?? null,
    },
    patterns: customPatterns,
    warnings,
    suggestions,
    guessBits: toEstimatedGuessBits(est.guesses),
  };
}
