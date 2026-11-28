/**
 * @file integration.test.js
 * @description End-to-end integration tests for the full analysis pipeline,
 * worker request controller, UI dashboard/renderer, dataset-failure handling,
 * CSPRNG generator integration, CSP checks, and static privacy guarantees.
 * Owner: Member 5 (Team Leader)
 */

import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect, beforeEach, vi } from 'vitest';
import { analyzePassword } from '../src/engine/analyze.js';
import {
  setBlocklistForTesting,
  simulateLoadFailure,
  resetBlocklistCache,
} from '../src/engine/blocklist.js';
import { createAnalysisController } from '../src/main.js';
import { initDashboard } from '../src/ui/dashboard.js';
import { renderAnalysis, renderNeutralState, renderErrorState } from '../src/ui/renderer.js';

const TEST_BLOCKLIST = [
  '123456',
  'password',
  'qwerty',
  'abc123',
  'letmein',
  'monkey',
  'dragon',
  'master',
  'iloveyou',
  'trustno1',
  'password123',
];

describe('analyzePassword — Integration', () => {
  beforeEach(() => {
    resetBlocklistCache();
    setBlocklistForTesting(TEST_BLOCKLIST);
  });

  it('returns neutral result with well-formed defaults for empty string', async () => {
    const result = await analyzePassword('');
    expect(result.score).toBe(0);
    expect(result.category).toBe('Very Weak');
    expect(result.warnings).toEqual([]);
    expect(result.suggestions).toEqual([]);
    expect(result.blocklist.unavailable).toBe(false);
    expect(result.estimator.truncatedAt).toBeNull();
    expect(result.composition.length).toBe(0);
    expect(result.legacyAudit.passedCount).toBe(0);
    expect(result.nist.benchmarkTier).toBe('below-mfa-min');
    expect(result.patternBreakdown).toEqual([]);
  });

  it('returns neutral result for null', async () => {
    const result = await analyzePassword(null);
    expect(result.score).toBe(0);
    expect(result.composition.length).toBe(0);
  });

  it('detects common password and caps score at ≤15', async () => {
    const result = await analyzePassword('password123');
    expect(result.blocklist.matched).toBe(true);
    expect(result.score).toBeLessThanOrEqual(15);
    expect(result.category).toBe('Very Weak');
    expect(result.warnings.length).toBeGreaterThan(0);
  });

  it('detects exact blocklist match for 123456', async () => {
    const result = await analyzePassword('123456');
    expect(result.blocklist.matched).toBe(true);
    expect(result.blocklist.matchType).toBe('exact');
    expect(result.score).toBeLessThanOrEqual(15);
  });

  it('exposes false-strong trap on P@ssw0rd1! with significant entropy collapse', async () => {
    const result = await analyzePassword('P@ssw0rd1!');
    expect(result.legacyAudit.passesLegacyPolicy).toBe(true);
    expect(result.legacyAudit.mismatchType).toBe('false-strong');
    expect(result.composition.overestimationBits).toBeGreaterThan(20);
  });

  it('exposes false-weak rejection on long lowercase passphrase', async () => {
    const result = await analyzePassword('correct horse battery staple coffee');
    expect(result.score).toBeGreaterThanOrEqual(75);
    expect(result.legacyAudit.passesLegacyPolicy).toBe(false);
    expect(result.legacyAudit.mismatchType).toBe('false-weak');
    expect(result.nist.meetsSingleFactorMin15).toBe(true);
  });

  it('detects keyboard walk pattern (qwertyuiop)', async () => {
    const result = await analyzePassword('qwertyuiop');
    expect(result.patterns.some((p) => p.id === 'keyboard-walk')).toBe(true);
  });

  it('handles 64+ and 300+ character input with contiguous patternBreakdown spans', async () => {
    const longInput = 'the quick brown fox jumps over the lazy dog near the river bank sunset glow';
    expect(longInput.length).toBeGreaterThan(64);
    const result = await analyzePassword(longInput);
    expect(result.nist.meetsLong64Plus).toBe(true);
    expect(result.nist.benchmarkTier).toBe('long-passphrase');

    const over300 = 'm'.repeat(100) + 'k'.repeat(100) + 'z'.repeat(100);
    const res300 = await analyzePassword(over300);
    expect(res300.estimator.truncatedAt).toBe(256);
    expect(res300.composition.length).toBe(300);
    const lastSeg = res300.patternBreakdown[res300.patternBreakdown.length - 1];
    expect(lastSeg.pattern).toBe('not-analyzed-tail');
    expect(lastSeg.span).toEqual([256, 300]);
  });

  it('handles Unicode and emoji without crashing', async () => {
    const result = await analyzePassword('🔐 безопасный пароль 🔐 café');
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.composition.hasUnicode).toBe(true);
  });

  it('propagates blocklist.unavailable === true when dataset fails to load', async () => {
    resetBlocklistCache();
    simulateLoadFailure();
    const result = await analyzePassword('correct horse battery staple coffee');
    expect(result.blocklist.matched).toBe(false);
    expect(result.blocklist.unavailable).toBe(true);
    expect(result.score).toBeGreaterThanOrEqual(60);
    expect(result.crackTimes.onlineThrottled).toBeTruthy();
  });

  it('score is always 0–100 integer and category is valid', async () => {
    const validCategories = ['Very Weak', 'Weak', 'Medium', 'Strong', 'Very Strong'];
    const inputs = ['', 'a', '123456', 'P@ssw0rd1!', 'correct horse battery staple coffee'];
    for (const input of inputs) {
      const result = await analyzePassword(input);
      expect(result.score).toBeGreaterThanOrEqual(0);
      expect(result.score).toBeLessThanOrEqual(100);
      expect(Number.isInteger(result.score)).toBe(true);
      expect(validCategories).toContain(result.category);
    }
  });

  it('never leaks raw password or matched substrings anywhere in the result object', async () => {
    for (const pw of ['SuperSecret_Test_Value_12345!', 'P@ssw0rd1!']) {
      const result = await analyzePassword(pw);
      const json = JSON.stringify(result);
      expect(json).not.toContain(pw);
      expect(json).not.toContain('P@ssw0rd');
    }
  });

  it('produces contiguous half-open spans summing to composition.length', async () => {
    const result = await analyzePassword('testing-crack-times-99');
    let expectedCursor = 0;
    for (const seg of result.patternBreakdown) {
      expect(seg.span[0]).toBe(expectedCursor);
      expect(seg.span[1] - seg.span[0]).toBe(seg.length);
      expectedCursor = seg.span[1];
    }
    expect(expectedCursor).toBe(result.composition.length);
  });
});

// ═══════════════════════════════════════════════════════════════════════
// Worker Controller — Rapid Typing & Stale Request Protection
// ═══════════════════════════════════════════════════════════════════════
describe('createAnalysisController — Stale Request Handling', () => {
  it('debounces rapid typing and ignores stale worker responses', () => {
    vi.useFakeTimers();

    const posted = [];
    const results = [];
    const errors = [];
    let neutralCalls = 0;

    const controller = createAnalysisController({
      postMessage: (msg) => posted.push(msg),
      onResult: (res) => results.push(res),
      onError: (code) => errors.push(code),
      onNeutral: () => { neutralCalls += 1; },
      debounceMs: 100,
    });

    controller.requestAnalysis('p');
    controller.requestAnalysis('pa');
    controller.requestAnalysis('pass');

    vi.advanceTimersByTime(100);
    expect(posted).toHaveLength(1);
    expect(posted[0]).toEqual({ type: 'ANALYZE', requestId: 1, password: 'pass' });

    controller.requestAnalysis('purple mango river cloud');
    vi.advanceTimersByTime(100);
    expect(posted).toHaveLength(2);
    expect(posted[1].requestId).toBe(2);

    controller.handleWorkerMessage({
      type: 'RESULT',
      requestId: 1,
      result: { score: 0, category: 'Very Weak' },
    });
    expect(results).toHaveLength(0);

    controller.handleWorkerMessage({
      type: 'RESULT',
      requestId: 2,
      result: { score: 100, category: 'Very Strong' },
    });
    expect(results).toHaveLength(1);
    expect(results[0].score).toBe(100);

    controller.requestAnalysis('');
    expect(neutralCalls).toBe(1);
    expect(errors).toHaveLength(0);

    vi.useRealTimers();
  });
});

// ═══════════════════════════════════════════════════════════════════════
// Dashboard & Renderer — DOM Integration
// ═══════════════════════════════════════════════════════════════════════
describe('Dashboard & Renderer DOM Integration', () => {
  beforeEach(() => {
    const html = fs.readFileSync(
      path.resolve(process.cwd(), 'index.html'),
      'utf-8',
    );
    document.documentElement.innerHTML = html;
  });

  it('starts in neutral state and handles show/hide, clear, demo presets, generator, and untrimmed long input', () => {
    const capturedInputs = [];
    initDashboard({
      requestAnalysis: (pw) => capturedInputs.push(pw),
    });

    const input = document.getElementById('password-input');
    const toggleBtn = document.getElementById('toggle-visibility');
    const clearBtn = document.getElementById('clear-btn');
    const emptyState = document.getElementById('empty-state');
    const lengthPill = document.getElementById('input-length-pill');

    expect(emptyState.classList.contains('hidden')).toBe(false);
    expect(input.type).toBe('password');
    expect(lengthPill.textContent).toBe('0 chars');

    // Toggle show/hide
    toggleBtn.click();
    expect(input.type).toBe('text');
    expect(toggleBtn.getAttribute('aria-pressed')).toBe('true');

    toggleBtn.click();
    expect(input.type).toBe('password');
    expect(toggleBtn.getAttribute('aria-pressed')).toBe('false');

    // 1-Click Demo Preset triggers analysis immediately
    const trapBtn = document.querySelector('[data-preset="P@ssw0rd1!"]');
    trapBtn.click();
    expect(input.value).toBe('P@ssw0rd1!');
    expect(capturedInputs[0]).toBe('P@ssw0rd1!');
    expect(lengthPill.textContent).toContain('10 chars');

    // Type a 68-char password with leading/trailing spaces (must NOT trim!)
    const longWithSpaces = '  ' + 'a'.repeat(64) + '  ';
    input.value = longWithSpaces;
    input.dispatchEvent(new Event('input'));
    expect(capturedInputs[1]).toBe(longWithSpaces);
    expect(lengthPill.textContent).toContain('68 chars');
    expect(clearBtn.classList.contains('hidden')).toBe(false);

    // Local CSPRNG Passphrase Generator generates & tests in analyzer
    document.getElementById('gen-words-5').click();
    document.getElementById('gen-btn').click();
    const preview = document.getElementById('gen-preview').textContent;
    expect(preview.split(' ')).toHaveLength(5);
    document.getElementById('gen-test-btn').click();
    expect(input.value).toBe(preview);

    // Clear resets to neutral
    clearBtn.click();
    expect(input.value).toBe('');
    expect(lengthPill.textContent).toBe('0 chars');
    expect(emptyState.classList.contains('hidden')).toBe(false);
  });

  it('renders Legacy vs NIST, Entropy Collapse, Masked X-Ray, deduplicates warnings, and escapes HTML', () => {
    renderAnalysis({
      score: 15,
      category: 'Very Weak',
      estimator: { score: 0, guesses: 120, guessesLog10: 2.08, truncatedAt: null },
      crackTimes: {
        onlineThrottled: 'minutes',
        onlineNoThrottling: 'seconds',
        offlineSlowHash: 'less than a second',
        offlineFastHash: 'less than a second',
      },
      blocklist: { matched: true, matchType: 'exact', unavailable: false },
      patterns: [{ id: 'keyboard-walk', severity: 'medium', message: 'Keyboard <script>alert(1)</script>' }],
      warnings: [
        'This password appears in a list of the 10,000 most common passwords. Attackers try these first.',
        'Keyboard <script>alert(1)</script>',
        'Unique extra warning',
      ],
      suggestions: ['Use a 15+ char passphrase'],
      guessBits: 6.9,
      composition: {
        length: 10,
        wordCount: 1,
        hasLower: true,
        hasUpper: true,
        hasDigit: true,
        hasSymbol: true,
        hasWhitespace: false,
        hasUnicode: false,
        charsetPoolSize: 94,
        naiveEntropyBits: 65.5,
        effectiveBits: 6.9,
        overestimationBits: 58.6,
      },
      legacyAudit: {
        passesLegacyPolicy: true,
        passedCount: 5,
        totalRules: 5,
        rules: [{ id: 'min-length-8', label: '8+ characters', passed: true }],
        mismatchType: 'false-strong',
        verdict: 'False Sense of Security',
        divergenceMessage: 'Passes legacy rules but fails pattern checks.',
      },
      nist: {
        meetsMfaMin8: true,
        meetsSingleFactorMin15: false,
        meetsLong64Plus: false,
        supportsLong64Plus: true,
        passesBlocklist: false,
        benchmarkTier: 'mfa-only-length',
      },
      patternBreakdown: [
        { index: 0, pattern: 'dictionary', dictionaryName: 'passwords', length: 8, span: [0, 8], isLeet: true, leetSubstitutions: 2 },
        { index: 1, pattern: 'bruteforce', dictionaryName: null, length: 2, span: [8, 10], isLeet: false, leetSubstitutions: 0 },
      ],
    });

    expect(document.getElementById('score-value').textContent).toBe('15');
    expect(document.getElementById('score-category').textContent).toBe('Very Weak');
    expect(document.getElementById('legacy-verdict').textContent).toBe('False Sense of Security');
    expect(document.getElementById('entropy-delta-badge').textContent).toContain('58.6');
    expect(document.getElementById('pattern-xray-bar').children).toHaveLength(2);
    // Deduplication: blocklist & pattern finding messages already shown must NOT repeat in #warning-list
    expect(document.getElementById('warning-list').children).toHaveLength(1);
    expect(document.getElementById('warning-list').children[0].textContent).toBe('Unique extra warning');
    expect(document.getElementById('pattern-findings').querySelectorAll('script').length).toBe(0);

    renderErrorState('ANALYSIS_UNAVAILABLE');
    expect(document.getElementById('error-state').classList.contains('hidden')).toBe(false);

    renderNeutralState();
    expect(document.getElementById('empty-state').classList.contains('hidden')).toBe(false);
  });
});

// ═══════════════════════════════════════════════════════════════════════
// Static Privacy & CSP Audit Across src/ and index.html
// ═══════════════════════════════════════════════════════════════════════
describe('Static Privacy & CSP Audit', () => {
  function getJsFiles(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    let files = [];
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        files = files.concat(getJsFiles(fullPath));
      } else if (entry.name.endsWith('.js')) {
        files.push(fullPath);
      }
    }
    return files;
  }

  it('contains zero storage APIs, cookies, console.log, or external URLs in src/', () => {
    const srcFiles = getJsFiles(path.resolve(process.cwd(), 'src'));
    expect(srcFiles.length).toBeGreaterThanOrEqual(9);

    const forbiddenPatterns = [
      /localStorage/,
      /sessionStorage/,
      /indexedDB/i,
      /document\.cookie/,
      /console\.log\s*\(/,
      /https?:\/\//,
    ];

    for (const filePath of srcFiles) {
      const content = fs.readFileSync(filePath, 'utf-8');
      for (const pattern of forbiddenPatterns) {
        expect(content, `Forbidden pattern ${pattern} found in ${filePath}`).not.toMatch(pattern);
      }
    }
  });

  it('contains zero external font requests in index.html', () => {
    const html = fs.readFileSync(path.resolve(process.cwd(), 'index.html'), 'utf-8');
    expect(html).not.toContain('fonts.googleapis.com');
    expect(html).not.toContain('fonts.gstatic.com');
    expect(html).toContain("font-src 'self'");
  });
});
