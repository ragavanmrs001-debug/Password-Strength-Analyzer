/**
 * @module patternDetector
 * @description Custom pattern detector for keyboard walks, repeated characters,
 * and sequential runs. Returns clean, human-readable findings.
 *
 * PRIVACY: The raw password is NEVER included in findings or logs.
 *
 * Owner: Member 3
 */

// ── QWERTY keyboard walks (verified in tests against /public/data/keyboard-patterns.json) ──
const KEYBOARD_PATTERNS = [
  'qwertyuiop',
  'asdfghjkl',
  'zxcvbnm',
  '1234567890',
  'qazwsx',
  'wsxedc',
  'edcrfv',
  'rfvtgb',
  'tgbyhn',
  'yhnujm',
  '1qaz2wsx',
  '2wsx3edc',
  'qweasd',
  'asdqwe',
  'zxcasd',
  '!@#$%^&*()',
  'qwerty',
  'asdf',
  'zxcv',
  '1234',
];

// Pre-compute reversed patterns for bidirectional detection
const ALL_KEYBOARD_PATTERNS = [
  ...KEYBOARD_PATTERNS,
  ...KEYBOARD_PATTERNS.map((p) => p.split('').reverse().join('')),
];

const MIN_WALK_LENGTH = 4;

/**
 * Find keyboard walk match spans (0-based half-open code-point ranges).
 *
 * @param {string} lower
 * @returns {Array<[number, number]>}
 */
function findKeyboardWalkSpans(lower) {
  const spans = [];
  for (const pattern of ALL_KEYBOARD_PATTERNS) {
    if (pattern.length < MIN_WALK_LENGTH) continue;

    for (let len = Math.min(lower.length, pattern.length); len >= MIN_WALK_LENGTH; len--) {
      for (let start = 0; start <= pattern.length - len; start++) {
        const sub = pattern.slice(start, start + len);
        let idx = lower.indexOf(sub);
        while (idx !== -1) {
          spans.push([idx, idx + sub.length]);
          idx = lower.indexOf(sub, idx + 1);
        }
      }
    }
  }
  return spans;
}

/**
 * Detect ascending or descending code-point sequences outside keyboard walk spans,
 * allowing passwords like "qwertyabcd" to flag both keyboard walk and sequence
 * while avoiding double-flagging numeric row walks like "1234567890".
 *
 * @param {string} str
 * @param {number} minLen
 * @param {Array<[number, number]>} keyboardSpans
 * @returns {boolean}
 */
function hasSequentialRunOutsideWalks(str, minLen, keyboardSpans) {
  const chars = [...str];
  if (chars.length < minLen) return false;

  const isInsideKeyboardSpan = (startIdx, endIdx) =>
    keyboardSpans.some(([ks, ke]) => startIdx >= ks && endIdx <= ke);

  let ascCount = 1;
  let descCount = 1;

  for (let i = 1; i < chars.length; i++) {
    const diff = chars[i].codePointAt(0) - chars[i - 1].codePointAt(0);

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

    if (ascCount >= minLen) {
      const runStart = i - ascCount + 1;
      if (!isInsideKeyboardSpan(runStart, i + 1)) return true;
    }
    if (descCount >= minLen) {
      const runStart = i - descCount + 1;
      if (!isInsideKeyboardSpan(runStart, i + 1)) return true;
    }
  }

  return false;
}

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
  const keyboardSpans = findKeyboardWalkSpans(lower);
  const hasKeyboardWalk = keyboardSpans.length > 0;

  if (hasKeyboardWalk) {
    findings.push({
      id: 'keyboard-walk',
      severity: 'medium',
      message:
        'Contains a keyboard walk pattern (like "qwerty" or "asdf"). ' +
        'Attackers test these patterns early in an attack.',
    });
  }

  // ── 2. Repeated character run (4+ identical code points in a row) ───
  const repeatRegex = /(.)\1{3,}/u;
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
  if (hasSequentialRunOutsideWalks(password, 4, keyboardSpans)) {
    findings.push({
      id: 'sequential-run',
      severity: 'medium',
      message:
        'Contains a predictable sequential pattern (like "abcd" or "4321"). ' +
        'Sequential characters are easy to guess.',
    });
  }

  // ── 4. All-same-character password ──────────────────────────────────
  const codePoints = [...password];
  if (codePoints.length >= 4 && new Set(codePoints).size === 1) {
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
