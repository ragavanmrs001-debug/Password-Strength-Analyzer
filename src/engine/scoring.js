/**
 * @module scoring
 * @description Maps the zxcvbn-ts 0–4 score to a user-facing 0–100 display
 * index with named category bands, computes contextual character composition
 * and naive-vs-effective entropy comparison, and evaluates Legacy Complexity
 * vs. NIST SP 800-63B-4 alignment.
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

const SCORE_MAP = {
  0: 0,
  1: 25,
  2: 50,
  3: 75,
  4: 100,
};

const BLOCKLIST_CAP = 15;

export const EMPTY_COMPOSITION = Object.freeze({
  length: 0,
  wordCount: 0,
  hasLower: false,
  hasUpper: false,
  hasDigit: false,
  hasSymbol: false,
  hasWhitespace: false,
  hasUnicode: false,
  charsetPoolSize: 0,
  naiveEntropyBits: 0,
  effectiveBits: 0,
  overestimationBits: 0,
});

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
  let score = SCORE_MAP[estimatorScore] ?? 0;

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

/**
 * Compute contextual character metrics and naive charset entropy vs.
 * pattern-aware effective guess bits.
 *
 * @param {string} password
 * @param {number} effectiveBits
 * @returns {object}
 */
export function computeCompositionMetrics(password, effectiveBits = 0) {
  if (typeof password !== 'string' || password.length === 0) {
    return { ...EMPTY_COMPOSITION };
  }

  const length = [...password].length;
  const trimmed = password.trim();
  const wordCount = trimmed.length === 0 ? 0 : trimmed.split(/\s+/).length;

  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /[0-9]/.test(password);
  // Exclude Unicode letters/numbers/whitespace so Cyrillic or accented chars are not counted as symbols
  const hasSymbol = /[^\p{L}\p{N}\s]/u.test(password);
  const hasWhitespace = /\s/.test(password);
  const hasUnicode = /[^\x00-\x7F]/.test(password);

  let charsetPoolSize = 0;
  if (hasLower) charsetPoolSize += 26;
  if (hasUpper) charsetPoolSize += 26;
  if (hasDigit) charsetPoolSize += 10;
  if (hasSymbol) charsetPoolSize += 32;
  if (hasWhitespace) charsetPoolSize += 1;
  if (hasUnicode) charsetPoolSize += 128;

  const naiveEntropyBits =
    charsetPoolSize > 0
      ? Math.round(length * Math.log2(charsetPoolSize) * 10) / 10
      : 0;

  const roundedEffective = Math.round(effectiveBits * 10) / 10;
  const overestimationBits = Math.max(
    0,
    Math.round((naiveEntropyBits - roundedEffective) * 10) / 10,
  );

  return {
    length,
    wordCount,
    hasLower,
    hasUpper,
    hasDigit,
    hasSymbol,
    hasWhitespace,
    hasUnicode,
    charsetPoolSize,
    naiveEntropyBits,
    effectiveBits: roundedEffective,
    overestimationBits,
  };
}

/**
 * Compare traditional character-class rules against pattern-aware NIST strength.
 * Exposes both "false-strong" traps (e.g. P@ssw0rd1!) and "false-weak" rejections
 * (e.g. long lowercase passphrases).
 *
 * @param {object} composition
 * @param {number} displayScore
 * @param {boolean} blocklistMatched
 * @returns {object}
 */
export function evaluateLegacyPolicy(
  composition = EMPTY_COMPOSITION,
  displayScore = 0,
  blocklistMatched = false,
) {
  const rules = [
    { id: 'min-length-8', label: '8+ characters', passed: composition.length >= 8 },
    { id: 'lowercase', label: 'Lowercase (a–z)', passed: Boolean(composition.hasLower) },
    { id: 'uppercase', label: 'Uppercase (A–Z)', passed: Boolean(composition.hasUpper) },
    { id: 'digit', label: 'Number (0–9)', passed: Boolean(composition.hasDigit) },
    { id: 'symbol', label: 'Symbol (!@#…)', passed: Boolean(composition.hasSymbol) },
  ];

  const passedCount = rules.filter((r) => r.passed).length;
  const passesLegacyPolicy = passedCount === rules.length;

  let mismatchType = 'moderate';
  let verdict = 'Moderate Pattern Resilience';
  let divergenceMessage =
    'Passes some checks, but unpredictable length (15+ chars) provides much stronger protection.';

  if (composition.length === 0) {
    verdict = 'Not Evaluated';
    divergenceMessage = 'Enter a password to compare legacy rules with modern NIST analysis.';
  } else if (passesLegacyPolicy && (blocklistMatched || displayScore < 50)) {
    mismatchType = 'false-strong';
    verdict = 'False Sense of Security';
    divergenceMessage =
      'Passes all 5 legacy complexity rules, yet predictable patterns or common substitutions let attackers crack it quickly.';
  } else if (!passesLegacyPolicy && displayScore >= 60 && !blocklistMatched) {
    mismatchType = 'false-weak';
    verdict = 'Unfairly Rejected by Legacy Rules';
    divergenceMessage =
      'Traditional checklists reject this for missing character classes, yet NIST-aligned analysis rates it Strong due to unpredictable length.';
  } else if (!passesLegacyPolicy && (blocklistMatched || displayScore < 40)) {
    mismatchType = 'aligned-weak';
    verdict = 'Both Legacy & Modern Agree: Weak';
    divergenceMessage =
      'Short length, common-password exposure, or predictable structure leaves this vulnerable under both standards.';
  } else if (passesLegacyPolicy && displayScore >= 60 && !blocklistMatched) {
    mismatchType = 'aligned-strong';
    verdict = 'Both Legacy & Modern Agree: Strong';
    divergenceMessage =
      'Combines strong unpredictable length with clean blocklist and pattern resilience.';
  }

  return {
    passesLegacyPolicy,
    passedCount,
    totalRules: rules.length,
    rules,
    mismatchType,
    verdict,
    divergenceMessage,
  };
}

/**
 * Evaluate NIST SP 800-63B-4 length & blocklist compliance tiers.
 *
 * @param {number} length — Unicode code-point length
 * @param {boolean} blocklistMatched
 * @returns {object}
 */
export function evaluateNistCompliance(length = 0, blocklistMatched = false) {
  let benchmarkTier = 'below-mfa-min';
  if (length >= 64) {
    benchmarkTier = 'long-passphrase';
  } else if (length >= 15) {
    benchmarkTier = 'single-factor-ready';
  } else if (length >= 8) {
    benchmarkTier = 'mfa-only-length';
  }

  return {
    meetsMfaMin8: length >= 8,
    meetsSingleFactorMin15: length >= 15,
    meetsLong64Plus: length >= 64,
    supportsLong64Plus: true,
    passesBlocklist: !blocklistMatched,
    benchmarkTier,
  };
}
