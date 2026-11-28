/**
 * @module patternDetector
 * @description Custom pattern detector for keyboard walks, repeated characters,
 * and sequential runs. Returns clean, human-readable findings.
 *
 * PRIVACY: The raw password is NEVER included in findings or logs.
 *
 * Owner: Member 3
 */

import keyboardPatternsData from '../../public/data/keyboard-patterns.json' with { type: 'json' };

// ── QWERTY keyboard walks (loaded from /public/data/keyboard-patterns.json) ──
const KEYBOARD_PATTERNS = [
  ...(keyboardPatternsData?.patterns ?? []),
  'qwerty',
  'asdf',
  'zxcv',
  '1234',
];

// Pre-compute reversed patterns for detection
const ALL_KEYBOARD_PATTERNS = [
  ...KEYBOARD_PATTERNS,
  ...KEYBOARD_PATTERNS.map((p) => p.split('').reverse().join('')),
];

// Minimum substring length to trigger a keyboard-walk finding
const MIN_WALK_LENGTH = 4;

/**
 * Detect custom patterns in the given password.
 *
 * @param {string} password — the raw user input, UNCHANGED.
 * @returns {Array<{ id: string, severity: 'low' | 'medium' | 'high', message: string }>}
 */
export function detectCustomPatterns(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return [];
  }

  const findings = [];
  const lower = password.toLowerCase();

  // ── 1. Keyboard walk detection ──────────────────────────────────────
  let hasKeyboardWalk = false;
  for (const pattern of ALL_KEYBOARD_PATTERNS) {
    if (pattern.length < MIN_WALK_LENGTH) continue;

    // Check all substrings of the pattern that are >= MIN_WALK_LENGTH
    for (let len = Math.min(lower.length, pattern.length); len >= MIN_WALK_LENGTH; len--) {
      for (let start = 0; start <= pattern.length - len; start++) {
        const sub = pattern.slice(start, start + len);
        if (lower.includes(sub)) {
          hasKeyboardWalk = true;
          break;
        }
      }
      if (hasKeyboardWalk) break;
    }
    if (hasKeyboardWalk) break;
  }

  if (hasKeyboardWalk) {
    findings.push({
      id: 'keyboard-walk',
      severity: 'medium',
      message:
        'Contains a keyboard walk pattern (like "qwerty" or "asdf"). ' +
        'Attackers test these patterns early in an attack.',
    });
  }

  // ── 2. Repeated character run (4+ identical in a row) ───────────────
  const repeatRegex = /(.)\1{3,}/;
  if (repeatRegex.test(password)) {
    findings.push({
      id: 'repeated-chars',
      severity: 'medium',
      message:
        'Contains 4 or more identical characters in a row. ' +
        'Repeated characters add very little unpredictability.',
    });
  }

  // ── 3. Sequential run (4+ ascending or descending) ──────────────────
  if (!hasKeyboardWalk && hasSequentialRun(password, 4)) {
    findings.push({
      id: 'sequential-run',
      severity: 'medium',
      message:
        'Contains a predictable sequential pattern (like "abcd" or "4321"). ' +
        'Sequential characters are easy to guess.',
    });
  }

  // ── 4. All-same-character password ──────────────────────────────────
  if (password.length >= 4 && new Set([...password]).size === 1) {
    // Only add if not already covered by repeated-chars
    if (!findings.some((f) => f.id === 'repeated-chars')) {
      findings.push({
        id: 'single-char',
        severity: 'high',
        message:
          'The entire password is one repeated character, making it trivially guessable.',
      });
    }
  }

  return findings;
}

// ── Helper: detect ascending or descending char-code sequences ────────
function hasSequentialRun(str, minLen) {
  if (str.length < minLen) return false;

  let ascCount = 1;
  let descCount = 1;

  for (let i = 1; i < str.length; i++) {
    const diff = str.charCodeAt(i) - str.charCodeAt(i - 1);

    if (diff === 1) {
      ascCount++;
      descCount = 1;
    } else if (diff === -1) {
      descCount++;
      ascCount = 1;
    } else {
      ascCount = 1;
      descCount = 1;
    }

    if (ascCount >= minLen || descCount >= minLen) {
      return true;
    }
  }

  return false;
}
