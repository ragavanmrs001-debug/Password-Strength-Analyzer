/**
 * @file estimator.test.js
 * @description Unit tests for the zxcvbn-ts estimator wrapper.
 * Owner: Member 2
 */

import { describe, it, expect } from 'vitest';
import { estimatePassword } from '../src/engine/estimator.js';

describe('estimatePassword', () => {
  // ── Empty / invalid input ───────────────────────────────────────────
  it('returns neutral result for empty string', () => {
    const result = estimatePassword('');
    expect(result.score).toBe(0);
    expect(result.guesses).toBe(0);
    expect(result.guessesLog10).toBe(0);
    expect(result.crackTimes.onlineThrottled).toBe('');
    expect(result.feedback.warning).toBe('');
    expect(result.feedback.suggestions).toEqual([]);
    expect(result.sequence).toEqual([]);
  });

  it('returns neutral result for non-string input', () => {
    const result = estimatePassword(null);
    expect(result.score).toBe(0);
  });

  it('returns neutral result for undefined input', () => {
    const result = estimatePassword(undefined);
    expect(result.score).toBe(0);
  });

  // ── Weak passwords ─────────────────────────────────────────────────
  it('gives a low score for a common English word', () => {
    const result = estimatePassword('password');
    expect(result.score).toBeLessThanOrEqual(1);
    expect(result.guesses).toBeGreaterThan(0);
    expect(result.crackTimes.onlineThrottled).not.toBe('');
  });

  it('gives a low score for sequential digits', () => {
    const result = estimatePassword('123456789');
    expect(result.score).toBeLessThanOrEqual(1);
  });

  it('detects repeated character patterns', () => {
    const result = estimatePassword('aaaaaaaaaa');
    expect(result.score).toBeLessThanOrEqual(1);
  });

  it('detects keyboard patterns', () => {
    const result = estimatePassword('qwertyuiop');
    expect(result.score).toBeLessThanOrEqual(2);
  });

  // ── Strong passwords ───────────────────────────────────────────────
  it('gives a high score for a long passphrase with spaces', () => {
    const result = estimatePassword('correct horse battery staple coffee');
    expect(result.score).toBeGreaterThanOrEqual(3);
    expect(result.guessesLog10).toBeGreaterThan(5);
  });

  // ── Input preservation ─────────────────────────────────────────────
  it('preserves whitespace (no trim)', () => {
    const withSpaces = estimatePassword('   pass   ');
    const without = estimatePassword('pass');
    // These should differ because spaces add entropy
    expect(withSpaces.guesses).not.toBe(without.guesses);
  });

  it('handles 64+ character input without crashing', () => {
    const longPassword = 'a'.repeat(70) + 'B!2@xyz';
    const result = estimatePassword(longPassword);
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeLessThanOrEqual(4);
    expect(result.crackTimes).toBeDefined();
  });

  it('handles Unicode and emoji input without crashing', () => {
    const result = estimatePassword('🔐安全な密码🔐');
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeLessThanOrEqual(4);
  });

  // ── Determinism ─────────────────────────────────────────────────────
  it('returns identical results for the same input', () => {
    const a = estimatePassword('test-fixture-99!');
    const b = estimatePassword('test-fixture-99!');
    expect(a.score).toBe(b.score);
    expect(a.guesses).toBe(b.guesses);
    expect(a.guessesLog10).toBe(b.guessesLog10);
  });

  // ── Contract shape ──────────────────────────────────────────────────
  it('returns all required fields in the contract', () => {
    const result = estimatePassword('hunter2');
    expect(result).toHaveProperty('score');
    expect(result).toHaveProperty('guesses');
    expect(result).toHaveProperty('guessesLog10');
    expect(result).toHaveProperty('crackTimes');
    expect(result).toHaveProperty('crackTimes.onlineThrottled');
    expect(result).toHaveProperty('crackTimes.onlineNoThrottling');
    expect(result).toHaveProperty('crackTimes.offlineSlowHash');
    expect(result).toHaveProperty('crackTimes.offlineFastHash');
    expect(result).toHaveProperty('feedback');
    expect(result).toHaveProperty('feedback.warning');
    expect(result).toHaveProperty('feedback.suggestions');
    expect(result).toHaveProperty('sequence');
    expect(Array.isArray(result.sequence)).toBe(true);
  });

  it('never includes raw password token in sequence metadata', () => {
    const result = estimatePassword('password123');
    for (const item of result.sequence) {
      expect(item).not.toHaveProperty('token');
      expect(item).not.toHaveProperty('i');
      expect(item).not.toHaveProperty('j');
      expect(item).not.toHaveProperty('subs');
      expect(item).not.toHaveProperty('subDisplay');
      expect(item).not.toHaveProperty('matchedWord');
      expect(typeof item.length).toBe('number');
    }
  });

  // ── 256 code-point DoS guard & safe l33t metadata ──────────────────
  it('bounds estimator input at 256 code points and exposes truncatedAt', () => {
    const exact256 = 'a'.repeat(256);
    const over256 = 'x'.repeat(300);

    expect(estimatePassword(exact256).truncatedAt).toBeNull();
    const resOver = estimatePassword(over256);
    expect(resOver.truncatedAt).toBe(256);
    const sumLen = resOver.sequence.reduce((acc, s) => acc + s.length, 0);
    expect(sumLen).toBe(256);
  });

  it('slices long Unicode emoji strings on code-point boundaries without splitting surrogates', () => {
    const emojis = '🔐'.repeat(260);
    const result = estimatePassword(emojis);
    expect(result.truncatedAt).toBe(256);
    const sumLen = result.sequence.reduce((acc, s) => acc + s.length, 0);
    expect(sumLen).toBe(256);
  });

  it('exposes safe l33t metadata for P@ssw0rd1! without revealing substitutions', () => {
    const result = estimatePassword('P@ssw0rd1!');
    expect(result.score).toBeLessThanOrEqual(2);
    const leetSeg = result.sequence.find((s) => s.isLeet);
    expect(leetSeg).toBeDefined();
    expect(leetSeg.leetSubstitutionCount).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(result.sequence)).not.toContain('P@ssw0rd');
  });
});
