/**
 * @file patterns.test.js
 * @description Unit tests for custom pattern detection (keyboard walks,
 * repeated characters, sequential runs).
 * Owner: Member 3
 */

import fs from 'node:fs';
import path from 'node:path';
import { describe, it, expect } from 'vitest';
import { detectCustomPatterns } from '../src/engine/patternDetector.js';

describe('detectCustomPatterns', () => {
  // ── Empty / invalid input ──────────────────────────────────────────
  it('returns empty array for empty string', () => {
    expect(detectCustomPatterns('')).toEqual([]);
  });

  it('returns empty array for null input', () => {
    expect(detectCustomPatterns(null)).toEqual([]);
  });

  it('returns empty array for undefined input', () => {
    expect(detectCustomPatterns(undefined)).toEqual([]);
  });

  // ── Keyboard walks ─────────────────────────────────────────────────
  it('detects forward keyboard walk (qwerty)', () => {
    const findings = detectCustomPatterns('myqwerty99');
    const walk = findings.find((f) => f.id === 'keyboard-walk');
    expect(walk).toBeDefined();
    expect(walk.severity).toBe('medium');
    expect(walk.message).toContain('keyboard');
  });

  it('detects reverse keyboard walk (ytrewq)', () => {
    const findings = detectCustomPatterns('ytrewq2024');
    const walk = findings.find((f) => f.id === 'keyboard-walk');
    expect(walk).toBeDefined();
  });

  it('detects asdf keyboard walk', () => {
    const findings = detectCustomPatterns('asdfpass');
    const walk = findings.find((f) => f.id === 'keyboard-walk');
    expect(walk).toBeDefined();
  });

  it('detects vertical keyboard walk (qazwsx)', () => {
    const findings = detectCustomPatterns('qazwsx123');
    const walk = findings.find((f) => f.id === 'keyboard-walk');
    expect(walk).toBeDefined();
  });

  // ── Repeated characters ─────────────────────────────────────────────
  it('detects 4+ identical characters in a row', () => {
    const findings = detectCustomPatterns('helloaaaa!');
    const repeat = findings.find((f) => f.id === 'repeated-chars');
    expect(repeat).toBeDefined();
    expect(repeat.severity).toBe('medium');
  });

  it('does NOT flag 3 identical characters (below threshold)', () => {
    const findings = detectCustomPatterns('hellaaa!');
    const repeat = findings.find((f) => f.id === 'repeated-chars');
    expect(repeat).toBeUndefined();
  });

  // ── Sequential runs ─────────────────────────────────────────────────
  it('detects ascending sequential run (abcd)', () => {
    const findings = detectCustomPatterns('pass1abcdef');
    const seq = findings.find((f) => f.id === 'sequential-run');
    expect(seq).toBeDefined();
  });

  it('detects descending sequential run (dcba)', () => {
    const findings = detectCustomPatterns('xdcba99');
    const seq = findings.find((f) => f.id === 'sequential-run');
    expect(seq).toBeDefined();
  });

  // ── Normal passphrase — no findings ─────────────────────────────────
  it('returns no findings for a strong passphrase', () => {
    const findings = detectCustomPatterns('purple mango river cloud');
    expect(findings).toEqual([]);
  });

  // ── No duplicates ───────────────────────────────────────────────────
  it('never emits duplicate finding IDs', () => {
    const findings = detectCustomPatterns('qwertyqwertyqwerty');
    const walkCount = findings.filter((f) => f.id === 'keyboard-walk').length;
    expect(walkCount).toBeLessThanOrEqual(1);
  });

  // ── Contract shape ──────────────────────────────────────────────────
  it('findings have the correct shape (id, severity, message)', () => {
    const findings = detectCustomPatterns('qwertyaaaa1234');
    for (const f of findings) {
      expect(f).toHaveProperty('id');
      expect(f).toHaveProperty('severity');
      expect(f).toHaveProperty('message');
      expect(['low', 'medium', 'high']).toContain(f.severity);
      expect(typeof f.message).toBe('string');
    }
  });

  it('detects repeated surrogate-pair Unicode emoji runs as repeated-chars', () => {
    const findings = detectCustomPatterns('🔐🔐🔐🔐');
    expect(findings.some((f) => f.id === 'repeated-chars')).toBe(true);
    expect(findings.some((f) => f.id === 'single-char')).toBe(false);
  });

  it('detects both keyboard-walk and sequential-run when distinct segments appear', () => {
    const findings = detectCustomPatterns('qwertyabcd');
    expect(findings.some((f) => f.id === 'keyboard-walk')).toBe(true);
    expect(findings.some((f) => f.id === 'sequential-run')).toBe(true);
  });

  it('stays in sync with every pattern documented in public/data/keyboard-patterns.json', () => {
    const raw = fs.readFileSync(
      path.resolve(process.cwd(), 'public/data/keyboard-patterns.json'),
      'utf-8',
    );
    const json = JSON.parse(raw);
    for (const pat of json.patterns) {
      const findings = detectCustomPatterns(pat);
      expect(
        findings.some((f) => f.id === 'keyboard-walk'),
        `Pattern "${pat}" from keyboard-patterns.json must trigger keyboard-walk`,
      ).toBe(true);
    }
  });
});
