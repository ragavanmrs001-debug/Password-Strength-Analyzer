/**
 * @module recommendations
 * @description Builds deduplicated, human-readable warnings and
 * NIST SP 800-63B-4 aligned recommendations from the analysis outputs
 * of the estimator (Member 2), blocklist (Member 3), and scorer (Member 4).
 *
 * Key principles:
 *   • Never penalise missing character types (uppercase / digit / symbol)
 *   • Encourage length & uniqueness over complexity rules
 *   • Deduplicate overlapping warnings so the user is never double-penalised
 *   • Never include the raw password in any output string
 *
 * Owner: Member 4
 */

// ── De-duplication helpers ────────────────────────────────────────────
const COMMON_PW_KEYWORDS = [
  'common password',
  'commonly used',
  'top-10',
  'top-100',
  'very common',
  'too common',
  'frequently used',
];

const KEYBOARD_KEYWORDS = [
  'keyboard',
  'straight row',
  'spatial',
  'adjacent keys',
];

const REPEAT_KEYWORDS = ['repeats', 'repeated', 'repeat'];

const SEQUENCE_KEYWORDS = ['sequence', 'sequential', 'in a row'];

function textMatchesAny(text, keywords) {
  const lower = (text ?? '').toLowerCase();
  return keywords.some((kw) => lower.includes(kw));
}

// ── Warnings ──────────────────────────────────────────────────────────

/**
 * Build a deduplicated array of human-readable warning strings.
 *
 * @param {{ warning?: string, suggestions?: string[] }}  estimatorFeedback
 * @param {Array<{ id: string, severity: string, message: string }>} customFindings
 * @param {{ matched: boolean, matchType?: string | null }}           blocklistResult
 * @returns {string[]}
 */
export function buildWarnings(
  estimatorFeedback = {},
  customFindings = [],
  blocklistResult = {},
) {
  const warnings = [];
  const coveredTopics = new Set(); // tracks what has already been warned

  // ── 1. Blocklist hit (highest priority) ─────────────────────────────
  if (blocklistResult?.matched) {
    if (blocklistResult.matchType === 'exact') {
      warnings.push(
        'This password appears in a list of the 10,000 most common passwords. Attackers try these first.',
      );
    } else {
      warnings.push(
        'This closely matches a very common password (different capitalisation detected).',
      );
    }
    coveredTopics.add('common-password');
  }

  // ── 2. Custom pattern findings (Member 3) ───────────────────────────
  for (const finding of customFindings ?? []) {
    if (finding.id === 'keyboard-walk' && !coveredTopics.has('keyboard-walk')) {
      warnings.push(finding.message);
      coveredTopics.add('keyboard-walk');
    } else if (
      finding.id === 'repeated-chars' &&
      !coveredTopics.has('repeated-chars')
    ) {
      warnings.push(finding.message);
      coveredTopics.add('repeated-chars');
    } else if (
      finding.id === 'sequential-run' &&
      !coveredTopics.has('sequential-run')
    ) {
      warnings.push(finding.message);
      coveredTopics.add('sequential-run');
    } else if (
      finding.id === 'single-char' &&
      !coveredTopics.has('single-char')
    ) {
      warnings.push(finding.message);
      coveredTopics.add('single-char');
    }
  }

  // ── 3. Estimator feedback warning (deduplicated) ────────────────────
  const estWarning = estimatorFeedback?.warning;
  if (estWarning && estWarning.length > 0) {
    const isCommonDup =
      coveredTopics.has('common-password') &&
      textMatchesAny(estWarning, COMMON_PW_KEYWORDS);
    const isKeyboardDup =
      coveredTopics.has('keyboard-walk') &&
      textMatchesAny(estWarning, KEYBOARD_KEYWORDS);
    const isRepeatDup =
      coveredTopics.has('repeated-chars') &&
      textMatchesAny(estWarning, REPEAT_KEYWORDS);
    const isSeqDup =
      coveredTopics.has('sequential-run') &&
      textMatchesAny(estWarning, SEQUENCE_KEYWORDS);

    if (!isCommonDup && !isKeyboardDup && !isRepeatDup && !isSeqDup) {
      warnings.push(estWarning);
    }
  }

  return warnings;
}

// ── Recommendations ───────────────────────────────────────────────────

/**
 * Build a prioritised, deduplicated array of practical recommendation strings.
 *
 * @param {{
 *   score?: number,
 *   blocklist?: { matched: boolean, matchType?: string | null },
 *   patterns?: Array<{ id: string }>,
 *   estimatorFeedback?: { suggestions?: string[] },
 *   passwordLength?: number,
 * }} findings
 * @returns {string[]}
 */
export function buildRecommendations(findings = {}) {
  const recs = [];
  const seen = new Set(); // exact-string dedup

  function addUnique(text) {
    if (!seen.has(text)) {
      seen.add(text);
      recs.push(text);
    }
  }

  const {
    score = 0,
    blocklist = {},
    patterns = [],
    estimatorFeedback = {},
    passwordLength = 0,
  } = findings;

  const patternIds = new Set(patterns.map((p) => p.id));

  // ── 1. Blocklist match → immediate replacement ─────────────────────
  if (blocklist?.matched) {
    addUnique(
      'Stop using this password immediately — it is on common attack lists and can be cracked almost instantly.',
    );
  }

  // ── 2. Pattern-specific advice ─────────────────────────────────────
  if (
    patternIds.has('keyboard-walk') ||
    patternIds.has('repeated-chars') ||
    patternIds.has('sequential-run') ||
    patternIds.has('single-char')
  ) {
    addUnique(
      'Avoid keyboard patterns, repeated characters, and simple sequences like "1234" or "abcd".',
    );
  }

  // ── 3. Estimator suggestions (filtered for NIST alignment) ─────────
  for (const suggestion of estimatorFeedback?.suggestions ?? []) {
    // Skip suggestions that force arbitrary character-class rules
    const lower = suggestion.toLowerCase();
    if (
      lower.includes('add another word') ||
      lower.includes('capitalization') ||
      lower.includes('uncommon') ||
      lower.includes('avoid repeated') ||
      lower.includes('avoid sequences')
    ) {
      // Allow through — these are genuinely helpful
      addUnique(suggestion);
    } else if (
      lower.includes('must include') ||
      lower.includes('need a symbol') ||
      lower.includes('need a number') ||
      lower.includes('need an uppercase')
    ) {
      // Skip forced character-class rules (not NIST-aligned)
    } else {
      addUnique(suggestion);
    }
  }

  // ── 4. Length-based advice ──────────────────────────────────────────
  if (score < 60 || passwordLength < 15) {
    addUnique(
      'Use a longer passphrase of 15+ characters made of 4 or more unrelated words (e.g., "purple mango river cloud").',
    );
  }

  // ── 5. Universal good-practice closing tip ─────────────────────────
  if (score < 80) {
    addUnique(
      'Use a unique password for every account and store it in a trusted password manager.',
    );
  }

  return recs;
}
