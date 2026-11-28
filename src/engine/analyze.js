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

import { estimatePassword, MAX_ESTIMATOR_CODEPOINTS } from './estimator.js';
import { checkBlocklist } from './blocklist.js';
import { detectCustomPatterns } from './patternDetector.js';
import {
  toDisplayScore,
  toEstimatedGuessBits,
  computeCompositionMetrics,
  evaluateLegacyPolicy,
  evaluateNistCompliance,
  EMPTY_COMPOSITION,
} from './scoring.js';
import { buildWarnings, buildRecommendations } from './recommendations.js';

/**
 * Build contiguous half-open [start, end) masked segment descriptors
 * from sanitized estimator sequence metadata.
 *
 * @param {Array<object>} sequence
 * @param {number} totalCodePoints
 * @param {number|null} truncatedAt
 * @returns {Array<object>}
 */
function buildPatternBreakdown(sequence, totalCodePoints, truncatedAt) {
  const breakdown = [];
  let cursor = 0;

  for (let i = 0; i < sequence.length; i++) {
    const item = sequence[i];
    const len = Math.max(0, item.length ?? 0);
    const start = cursor;
    const end = cursor + len;
    cursor = end;

    breakdown.push({
      index: i,
      pattern: item.pattern ?? 'unknown',
      length: len,
      span: [start, end],
      dictionaryName: item.dictionaryName ?? null,
      isLeet: Boolean(item.isLeet),
      leetSubstitutions: item.leetSubstitutionCount ?? 0,
      isReversed: Boolean(item.isReversed),
      graph: item.graph ?? null,
      turns: item.turns ?? null,
      repeatCount: item.repeatCount ?? null,
      sequenceName: item.sequenceName ?? null,
      ascending: typeof item.ascending === 'boolean' ? item.ascending : null,
      regexName: item.regexName ?? null,
      guessesLog10: item.guessesLog10 ?? null,
    });
  }

  if (truncatedAt !== null && totalCodePoints > cursor) {
    breakdown.push({
      index: breakdown.length,
      pattern: 'not-analyzed-tail',
      length: totalCodePoints - cursor,
      span: [cursor, totalCodePoints],
      dictionaryName: null,
      isLeet: false,
      leetSubstitutions: 0,
      isReversed: false,
      graph: null,
      turns: null,
      repeatCount: null,
      sequenceName: null,
      ascending: null,
      regexName: null,
      guessesLog10: null,
    });
  }

  return breakdown;
}

/**
 * Run all analysis modules and produce the Final Result Object.
 *
 * @param {string} password — the raw user input, UNCHANGED.
 * @returns {Promise<object>} — the Final Result Object (never contains raw password).
 */
export async function analyzePassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    const emptyComposition = { ...EMPTY_COMPOSITION };
    return {
      score: 0,
      category: 'Very Weak',
      estimator: {
        score: 0,
        guesses: 0,
        guessesLog10: 0,
        truncatedAt: null,
      },
      crackTimes: {
        onlineThrottled: '',
        onlineNoThrottling: '',
        offlineSlowHash: '',
        offlineFastHash: '',
      },
      blocklist: { matched: false, matchType: null, unavailable: false },
      patterns: [],
      warnings: [],
      suggestions: [],
      guessBits: 0,
      composition: emptyComposition,
      legacyAudit: evaluateLegacyPolicy(emptyComposition, 0, false),
      nist: evaluateNistCompliance(0, false),
      patternBreakdown: [],
    };
  }

  // ── 1. Core estimator (Member 2) ────────────────────────────────────
  const est = estimatePassword(password);

  // ── 2. Blocklist lookup (Member 3) — graceful degradation ───────────
  let bl;
  try {
    bl = await checkBlocklist(password);
  } catch {
    bl = { matched: false, matchType: null, unavailable: true };
  }

  // ── 3. Custom pattern detection (Member 3) ──────────────────────────
  const customPatterns = detectCustomPatterns(password);

  // ── 4. Display score, category & contextual analytics (Member 4) ────
  const { score, category } = toDisplayScore(est.score, bl.matched);
  const guessBits = toEstimatedGuessBits(est.guesses);
  const composition = computeCompositionMetrics(password, guessBits);
  const legacyAudit = evaluateLegacyPolicy(composition, score, bl.matched);
  const nist = evaluateNistCompliance(composition.length, bl.matched);

  // ── 5. Warnings & recommendations (Member 4) ────────────────────────
  const warnings = buildWarnings(est.feedback, customPatterns, bl);
  const suggestions = buildRecommendations({
    score,
    blocklist: bl,
    patterns: customPatterns,
    estimatorFeedback: est.feedback,
    passwordLength: composition.length,
  });

  // ── 6. Safe masked pattern breakdown ────────────────────────────────
  const patternBreakdown = buildPatternBreakdown(
    est.sequence,
    composition.length,
    est.truncatedAt ?? (composition.length > MAX_ESTIMATOR_CODEPOINTS ? MAX_ESTIMATOR_CODEPOINTS : null),
  );

  // ── 7. Compose Final Result Object (NEVER contains raw password) ────
  return {
    score,
    category,
    estimator: {
      score: est.score,
      guesses: est.guesses,
      guessesLog10: est.guessesLog10,
      truncatedAt: est.truncatedAt ?? null,
    },
    crackTimes: est.crackTimes,
    blocklist: {
      matched: bl.matched,
      matchType: bl.matchType ?? null,
      unavailable: Boolean(bl.unavailable),
    },
    patterns: customPatterns,
    warnings,
    suggestions,
    guessBits,
    composition,
    legacyAudit,
    nist,
    patternBreakdown,
  };
}
