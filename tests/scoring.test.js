/**
 * @file scoring.test.js
 * @description Unit tests for display score mapping, category bands,
 * blocklist cap, warning deduplication, and recommendations.
 * Owner: Member 4
 */

import { describe, it, expect } from 'vitest';
import { toDisplayScore, getCategory, toEstimatedGuessBits } from '../src/engine/scoring.js';
import { buildWarnings, buildRecommendations } from '../src/engine/recommendations.js';

// ═══════════════════════════════════════════════════════════════════════
// toDisplayScore
// ═══════════════════════════════════════════════════════════════════════
describe('toDisplayScore', () => {
  it('maps estimator score 0 → display score 0', () => {
    expect(toDisplayScore(0, false)).toEqual({ score: 0, category: 'Very Weak' });
  });

  it('maps estimator score 1 → display score 25', () => {
    expect(toDisplayScore(1, false)).toEqual({ score: 25, category: 'Weak' });
  });

  it('maps estimator score 2 → display score 50', () => {
    expect(toDisplayScore(2, false)).toEqual({ score: 50, category: 'Medium' });
  });

  it('maps estimator score 3 → display score 75', () => {
    expect(toDisplayScore(3, false)).toEqual({ score: 75, category: 'Strong' });
  });

  it('maps estimator score 4 → display score 100', () => {
    expect(toDisplayScore(4, false)).toEqual({ score: 100, category: 'Very Strong' });
  });

  // ── Blocklist cap ──────────────────────────────────────────────────
  it('caps score at 15 when blocklist matched (score 0)', () => {
    expect(toDisplayScore(0, true)).toEqual({ score: 0, category: 'Very Weak' });
  });

  it('caps score at 15 when blocklist matched (score 2 → 50 capped to 15)', () => {
    expect(toDisplayScore(2, true)).toEqual({ score: 15, category: 'Very Weak' });
  });

  it('caps score at 15 when blocklist matched (score 4 → 100 capped to 15)', () => {
    expect(toDisplayScore(4, true)).toEqual({ score: 15, category: 'Very Weak' });
  });

  // ── Edge cases ─────────────────────────────────────────────────────
  it('handles undefined estimator score', () => {
    expect(toDisplayScore(undefined, false)).toEqual({ score: 0, category: 'Very Weak' });
  });

  it('handles null estimator score', () => {
    expect(toDisplayScore(null, false)).toEqual({ score: 0, category: 'Very Weak' });
  });
});

// ═══════════════════════════════════════════════════════════════════════
// getCategory
// ═══════════════════════════════════════════════════════════════════════
describe('getCategory', () => {
  it('0 → Very Weak', () => expect(getCategory(0)).toBe('Very Weak'));
  it('19 → Very Weak', () => expect(getCategory(19)).toBe('Very Weak'));
  it('20 → Weak', () => expect(getCategory(20)).toBe('Weak'));
  it('39 → Weak', () => expect(getCategory(39)).toBe('Weak'));
  it('40 → Medium', () => expect(getCategory(40)).toBe('Medium'));
  it('59 → Medium', () => expect(getCategory(59)).toBe('Medium'));
  it('60 → Strong', () => expect(getCategory(60)).toBe('Strong'));
  it('79 → Strong', () => expect(getCategory(79)).toBe('Strong'));
  it('80 → Very Strong', () => expect(getCategory(80)).toBe('Very Strong'));
  it('100 → Very Strong', () => expect(getCategory(100)).toBe('Very Strong'));
});

// ═══════════════════════════════════════════════════════════════════════
// toEstimatedGuessBits
// ═══════════════════════════════════════════════════════════════════════
describe('toEstimatedGuessBits', () => {
  it('returns 0 for 0 guesses', () => {
    expect(toEstimatedGuessBits(0)).toBe(0);
  });

  it('returns 0 for null', () => {
    expect(toEstimatedGuessBits(null)).toBe(0);
  });

  it('returns ~10 for 1024 guesses', () => {
    expect(toEstimatedGuessBits(1024)).toBe(10);
  });

  it('returns positive for large guess counts', () => {
    expect(toEstimatedGuessBits(1e10)).toBeGreaterThan(30);
  });
});

// ═══════════════════════════════════════════════════════════════════════
// buildWarnings
// ═══════════════════════════════════════════════════════════════════════
describe('buildWarnings', () => {
  it('adds blocklist warning for exact match', () => {
    const warnings = buildWarnings({}, [], { matched: true, matchType: 'exact' });
    expect(warnings.length).toBeGreaterThanOrEqual(1);
    expect(warnings[0]).toContain('10,000');
  });

  it('adds blocklist warning for case-variant', () => {
    const warnings = buildWarnings({}, [], { matched: true, matchType: 'case-variant' });
    expect(warnings.length).toBeGreaterThanOrEqual(1);
    expect(warnings[0]).toContain('capitalisation');
  });

  it('includes custom pattern findings', () => {
    const findings = [
      { id: 'keyboard-walk', severity: 'medium', message: 'Keyboard walk detected.' },
    ];
    const warnings = buildWarnings({}, findings, { matched: false });
    expect(warnings).toContain('Keyboard walk detected.');
  });

  it('deduplicates blocklist warning and estimator common-password warning', () => {
    const warnings = buildWarnings(
      { warning: 'This is a very common password.' },
      [],
      { matched: true, matchType: 'exact' },
    );
    // Should have only 1 common-password warning, not 2
    const commonCount = warnings.filter((w) =>
      w.toLowerCase().includes('common'),
    ).length;
    expect(commonCount).toBe(1);
  });

  it('deduplicates keyboard finding with keyboard estimator warning', () => {
    const findings = [
      { id: 'keyboard-walk', severity: 'medium', message: 'Keyboard walk.' },
    ];
    const warnings = buildWarnings(
      { warning: 'Straight rows of keys are easy to guess.' },
      findings,
      { matched: false },
    );
    // Should have the custom keyboard-walk + NOT duplicate from estimator
    const keyboardCount = warnings.length;
    expect(keyboardCount).toBe(1);
  });

  it('returns empty array when no issues found', () => {
    const warnings = buildWarnings({}, [], { matched: false });
    expect(warnings).toEqual([]);
  });
});

// ═══════════════════════════════════════════════════════════════════════
// buildRecommendations
// ═══════════════════════════════════════════════════════════════════════
describe('buildRecommendations', () => {
  it('recommends replacing a blocklist-matched password first', () => {
    const recs = buildRecommendations({
      score: 15,
      blocklist: { matched: true, matchType: 'exact' },
      patterns: [],
    });
    expect(recs[0]).toContain('Stop using');
  });

  it('recommends longer passphrase for short weak passwords', () => {
    const recs = buildRecommendations({
      score: 25,
      passwordLength: 6,
      patterns: [],
      blocklist: { matched: false },
    });
    expect(recs.some((r) => r.includes('15+'))).toBe(true);
  });

  it('does NOT demand mandatory symbols for a strong passphrase', () => {
    const recs = buildRecommendations({
      score: 85,
      passwordLength: 30,
      patterns: [],
      blocklist: { matched: false },
    });
    const forcedSymbol = recs.some(
      (r) => r.toLowerCase().includes('must include') || r.toLowerCase().includes('need a symbol'),
    );
    expect(forcedSymbol).toBe(false);
  });

  it('suggests password manager for moderate scores', () => {
    const recs = buildRecommendations({
      score: 50,
      passwordLength: 10,
      patterns: [],
      blocklist: { matched: false },
    });
    expect(recs.some((r) => r.includes('password manager'))).toBe(true);
  });

  it('never returns duplicate suggestions', () => {
    const recs = buildRecommendations({
      score: 15,
      blocklist: { matched: true },
      patterns: [{ id: 'keyboard-walk' }],
      estimatorFeedback: { suggestions: ['Avoid repeated words or characters.'] },
      passwordLength: 5,
    });
    const unique = new Set(recs);
    expect(unique.size).toBe(recs.length);
  });
});
