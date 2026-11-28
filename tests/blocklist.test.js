/**
 * @file blocklist.test.js
 * @description Unit tests for the local common-password blocklist.
 * Uses the testing helpers to inject a known list (no fetch required).
 * Owner: Member 3
 */

import { describe, it, expect, beforeEach } from 'vitest';
import {
  checkBlocklist,
  setBlocklistForTesting,
  simulateLoadFailure,
  resetBlocklistCache,
} from '../src/engine/blocklist.js';

// Known test list (subset of real data)
const TEST_LIST = [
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
];

describe('checkBlocklist', () => {
  beforeEach(() => {
    resetBlocklistCache();
    setBlocklistForTesting(TEST_LIST);
  });

  // ── Empty / invalid input ──────────────────────────────────────────
  it('returns no match for empty string', async () => {
    const result = await checkBlocklist('');
    expect(result.matched).toBe(false);
    expect(result.matchType).toBeNull();
  });

  it('returns no match for non-string input', async () => {
    const result = await checkBlocklist(null);
    expect(result.matched).toBe(false);
  });

  // ── Exact match ────────────────────────────────────────────────────
  it('detects exact common password match', async () => {
    const result = await checkBlocklist('123456');
    expect(result.matched).toBe(true);
    expect(result.matchType).toBe('exact');
  });

  it('detects another exact match', async () => {
    const result = await checkBlocklist('password');
    expect(result.matched).toBe(true);
    expect(result.matchType).toBe('exact');
  });

  // ── Case-variant match ─────────────────────────────────────────────
  it('detects case-variant match', async () => {
    const result = await checkBlocklist('Password');
    expect(result.matched).toBe(true);
    expect(result.matchType).toBe('case-variant');
  });

  it('detects all-uppercase case-variant', async () => {
    const result = await checkBlocklist('QWERTY');
    expect(result.matched).toBe(true);
    expect(result.matchType).toBe('case-variant');
  });

  // ── No match ───────────────────────────────────────────────────────
  it('returns no match for a strong unique passphrase', async () => {
    const result = await checkBlocklist('correct horse battery staple coffee');
    expect(result.matched).toBe(false);
    expect(result.matchType).toBeNull();
  });

  it('returns no match for Unicode/emoji input', async () => {
    const result = await checkBlocklist('correct horse 🐎');
    expect(result.matched).toBe(false);
    expect(result.matchType).toBeNull();
  });

  // ── Load failure graceful degradation ──────────────────────────────
  it('degrades gracefully when dataset fails to load', async () => {
    resetBlocklistCache();
    simulateLoadFailure();
    const result = await checkBlocklist('123456');
    expect(result.matched).toBe(false);
    expect(result.matchType).toBeNull();
  });

  // ── Privacy: no password in return object ──────────────────────────
  it('never returns the password in the result object', async () => {
    const result = await checkBlocklist('password');
    const json = JSON.stringify(result);
    expect(json).not.toContain('"password"'); // as a value
    expect(result).not.toHaveProperty('password');
  });
});
