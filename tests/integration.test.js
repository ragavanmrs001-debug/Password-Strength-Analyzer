/**
 * @file integration.test.js
 * @description End-to-end integration tests for the full analysis pipeline,
 * worker request controller, UI dashboard/renderer, dataset-failure handling,
 * and static privacy guarantees.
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

// ── Test blocklist subset ─────────────────────────────────────────────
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

  // ── 1. Empty input ──────────────────────────────────────────────────
  it('returns neutral result for empty string', async () => {
    const result = await analyzePassword('');
    expect(result.score).toBe(0);
    expect(result.category).toBe('Very Weak');
    expect(result.warnings).toEqual([]);
    expect(result.suggestions).toEqual([]);
  });

  it('returns neutral result for null', async () => {
    const result = await analyzePassword(null);
    expect(result.score).toBe(0);
  });

  // ── 2. Common password → blocklist match + score cap ───────────────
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

  // ── 3. Keyboard pattern ─────────────────────────────────────────────
  it('detects keyboard walk pattern (qwertyuiop)', async () => {
    const result = await analyzePassword('qwertyuiop');
    const hasKeyboardFinding = result.patterns.some(
      (p) => p.id === 'keyboard-walk',
    );
    expect(hasKeyboardFinding).toBe(true);
  });

  // ── 4. Long passphrase → high score ─────────────────────────────────
  it('gives high score for a long unique passphrase', async () => {
    const result = await analyzePassword(
      'correct horse battery staple purple',
    );
    expect(result.score).toBeGreaterThanOrEqual(60);
    expect(result.blocklist.matched).toBe(false);
  });

  // ── 5. 64+ characters and Unicode ───────────────────────────────────
  it('handles 64+ character input cleanly', async () => {
    const longInput = 'the quick brown fox jumps over the lazy dog near the river bank sunset glow';
    expect(longInput.length).toBeGreaterThan(64);
    const result = await analyzePassword(longInput);
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeLessThanOrEqual(100);
    expect(result.category).toBeTruthy();
  });

  it('handles Unicode and emoji without crashing', async () => {
    const result = await analyzePassword('🔐 безопасный пароль 🔐 café');
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.category).toBeTruthy();
  });

  // ── 6. Dataset load failure resilience ──────────────────────────────
  it('still completes analysis cleanly when blocklist dataset fails to load', async () => {
    resetBlocklistCache();
    simulateLoadFailure();
    const result = await analyzePassword('correct horse battery staple coffee');
    expect(result.blocklist.matched).toBe(false);
    expect(result.score).toBeGreaterThanOrEqual(60);
    expect(result.crackTimes.onlineThrottled).toBeTruthy();
  });

  // ── 7. Score always 0–100 integer with valid category ──────────────
  it('score is always 0–100 integer', async () => {
    const inputs = ['a', 'password', 'correct horse battery', '!@#Str0ng_P@ss'];
    for (const input of inputs) {
      const result = await analyzePassword(input);
      expect(result.score).toBeGreaterThanOrEqual(0);
      expect(result.score).toBeLessThanOrEqual(100);
      expect(Number.isInteger(result.score)).toBe(true);
    }
  });

  it('category is always one of the five valid labels', async () => {
    const validCategories = [
      'Very Weak',
      'Weak',
      'Medium',
      'Strong',
      'Very Strong',
    ];
    const inputs = ['', '123456', 'hello', 'C0mpl3x!Pass', 'correct horse battery staple coffee'];
    for (const input of inputs) {
      const result = await analyzePassword(input);
      expect(validCategories).toContain(result.category);
    }
  });

  // ── 8. No raw password in result ────────────────────────────────────
  it('never includes the raw password in the result object', async () => {
    const testPassword = 'SuperSecret_Test_Value_12345!';
    const result = await analyzePassword(testPassword);
    const json = JSON.stringify(result);
    expect(json).not.toContain(testPassword);
  });

  // ── 9. Contract shape ───────────────────────────────────────────────
  it('returns all required fields in the Final Result Object', async () => {
    const result = await analyzePassword('test-integration-shape');
    expect(result).toHaveProperty('score');
    expect(result).toHaveProperty('category');
    expect(result).toHaveProperty('estimator');
    expect(result).toHaveProperty('estimator.score');
    expect(result).toHaveProperty('estimator.guesses');
    expect(result).toHaveProperty('estimator.guessesLog10');
    expect(result).toHaveProperty('crackTimes');
    expect(result).toHaveProperty('crackTimes.onlineThrottled');
    expect(result).toHaveProperty('crackTimes.onlineNoThrottling');
    expect(result).toHaveProperty('crackTimes.offlineSlowHash');
    expect(result).toHaveProperty('crackTimes.offlineFastHash');
    expect(result).toHaveProperty('blocklist');
    expect(result).toHaveProperty('blocklist.matched');
    expect(result).toHaveProperty('blocklist.matchType');
    expect(result).toHaveProperty('patterns');
    expect(result).toHaveProperty('warnings');
    expect(result).toHaveProperty('suggestions');
    expect(Array.isArray(result.patterns)).toBe(true);
    expect(Array.isArray(result.warnings)).toBe(true);
    expect(Array.isArray(result.suggestions)).toBe(true);
  });

  // ── 10. Crack times & guess bits ────────────────────────────────────
  it('crack times are populated for non-empty passwords', async () => {
    const result = await analyzePassword('testing-crack-times');
    expect(result.crackTimes.onlineThrottled).toBeTruthy();
    expect(result.crackTimes.offlineFastHash).toBeTruthy();
  });

  it('guessBits is computed for non-empty passwords', async () => {
    const result = await analyzePassword('compute-guess-bits-test');
    expect(result.guessBits).toBeGreaterThan(0);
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

    // Simulate rapid typing before debounce completes
    controller.requestAnalysis('p');
    controller.requestAnalysis('pa');
    controller.requestAnalysis('pass');

    vi.advanceTimersByTime(100);
    expect(posted).toHaveLength(1);
    expect(posted[0]).toEqual({ type: 'ANALYZE', requestId: 1, password: 'pass' });

    // Simulate a second newer request
    controller.requestAnalysis('purple mango river cloud');
    vi.advanceTimersByTime(100);
    expect(posted).toHaveLength(2);
    expect(posted[1].requestId).toBe(2);

    // Stale response (requestId: 1) arrives late → must be ignored!
    controller.handleWorkerMessage({
      type: 'RESULT',
      requestId: 1,
      result: { score: 0, category: 'Very Weak' },
    });
    expect(results).toHaveLength(0);

    // Current response (requestId: 2) arrives → must be accepted!
    controller.handleWorkerMessage({
      type: 'RESULT',
      requestId: 2,
      result: { score: 100, category: 'Very Strong' },
    });
    expect(results).toHaveLength(1);
    expect(results[0].score).toBe(100);

    // Empty input cancels pending work and resets to neutral immediately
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

  it('starts in neutral state and handles show/hide, clear, and long input without trimming', () => {
    const capturedInputs = [];
    initDashboard({
      requestAnalysis: (pw) => capturedInputs.push(pw),
    });

    const input = document.getElementById('password-input');
    const toggleBtn = document.getElementById('toggle-visibility');
    const clearBtn = document.getElementById('clear-btn');
    const emptyState = document.getElementById('empty-state');

    expect(emptyState.classList.contains('hidden')).toBe(false);
    expect(input.type).toBe('password');

    // Toggle show/hide
    toggleBtn.click();
    expect(input.type).toBe('text');
    expect(toggleBtn.getAttribute('aria-pressed')).toBe('true');

    toggleBtn.click();
    expect(input.type).toBe('password');
    expect(toggleBtn.getAttribute('aria-pressed')).toBe('false');

    // Type a 68-char password with leading/trailing spaces (must NOT trim!)
    const longWithSpaces = '  ' + 'a'.repeat(64) + '  ';
    input.value = longWithSpaces;
    input.dispatchEvent(new Event('input'));
    expect(capturedInputs[0]).toBe(longWithSpaces);
    expect(clearBtn.classList.contains('hidden')).toBe(false);

    // Clear resets to neutral
    clearBtn.click();
    expect(input.value).toBe('');
    expect(emptyState.classList.contains('hidden')).toBe(false);
  });

  it('renders analysis result and escapes HTML safely via textContent', () => {
    renderAnalysis({
      score: 15,
      category: 'Very Weak',
      estimator: { score: 0, guesses: 120, guessesLog10: 2.08 },
      crackTimes: {
        onlineThrottled: 'minutes',
        onlineNoThrottling: 'seconds',
        offlineSlowHash: 'less than a second',
        offlineFastHash: 'less than a second',
      },
      blocklist: { matched: true, matchType: 'exact' },
      patterns: [{ id: 'keyboard-walk', severity: 'medium', message: 'Keyboard <script>alert(1)</script>' }],
      warnings: ['Common password warning'],
      suggestions: ['Use a 15+ char passphrase'],
      guessBits: 6.9,
    });

    expect(document.getElementById('score-value').textContent).toBe('15');
    expect(document.getElementById('score-category').textContent).toBe('Very Weak');
    expect(document.getElementById('blocklist-alert').classList.contains('hidden')).toBe(false);
    expect(document.getElementById('pattern-findings').querySelectorAll('script').length).toBe(0);

    renderErrorState('ANALYSIS_UNAVAILABLE');
    expect(document.getElementById('error-state').classList.contains('hidden')).toBe(false);

    renderNeutralState();
    expect(document.getElementById('empty-state').classList.contains('hidden')).toBe(false);
  });
});

// ═══════════════════════════════════════════════════════════════════════
// Static Privacy Audit Across src/
// ═══════════════════════════════════════════════════════════════════════
describe('Static Privacy Audit', () => {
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
    expect(srcFiles.length).toBeGreaterThanOrEqual(8);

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
});
