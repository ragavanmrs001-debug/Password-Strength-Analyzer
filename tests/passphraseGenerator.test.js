/**
 * @file passphraseGenerator.test.js
 * @description Unit tests for the 100% local Web Crypto Diceware generator.
 * Owner: Member 4 / Member 5
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { generatePassphrase } from '../src/engine/passphraseGenerator.js';
import { analyzePassword } from '../src/engine/analyze.js';
import { setBlocklistForTesting, resetBlocklistCache } from '../src/engine/blocklist.js';

describe('generatePassphrase', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('generates 4 lowercase EFF diceware words by default', () => {
    const res = generatePassphrase();
    const words = res.passphrase.split(' ');
    expect(res.wordCount).toBe(4);
    expect(res.wordlistSize).toBe(7776);
    expect(words).toHaveLength(4);
    for (const w of words) {
      expect(w.length).toBeGreaterThan(0);
    }
    expect(res.entropyBits).toBe(Math.round(4 * Math.log2(7776) * 10) / 10);
  });

  it('clamps wordCount between 4 and 8', () => {
    expect(generatePassphrase({ wordCount: 1 }).wordCount).toBe(4);
    expect(generatePassphrase({ wordCount: 5 }).wordCount).toBe(5);
    expect(generatePassphrase({ wordCount: 99 }).wordCount).toBe(8);
  });

  it('supports custom separator', () => {
    const res = generatePassphrase({ wordCount: 5, separator: '-' });
    expect(res.passphrase.split('-')).toHaveLength(5);
  });

  it('uses rejection sampling so values at or above limit are retried without modulo bias', () => {
    const limit = 0x100000000 - (0x100000000 % 7776);
    const mockGetRandomValues = vi.fn((arr) => {
      // Return out-of-range value on first call, valid values thereafter
      arr[0] = mockGetRandomValues.mock.calls.length === 1 ? limit : 0;
      return arr;
    });

    vi.stubGlobal('crypto', { getRandomValues: mockGetRandomValues });
    const res = generatePassphrase({ wordCount: 4 });
    // 4 words + 1 rejected sample = 5 calls
    expect(mockGetRandomValues).toHaveBeenCalledTimes(5);
    expect(res.passphrase.split(' ')).toHaveLength(4);
  });

  it('fails closed with CSPRNG_UNAVAILABLE when crypto.getRandomValues is absent', () => {
    vi.stubGlobal('crypto', {});
    expect(() => generatePassphrase()).toThrow('CSPRNG_UNAVAILABLE');
  });

  it('generated 4-word passphrase achieves Strong/Very Strong and NIST 15+ readiness', async () => {
    resetBlocklistCache();
    setBlocklistForTesting(['123456', 'password']);
    const { passphrase } = generatePassphrase({ wordCount: 4 });
    const analysis = await analyzePassword(passphrase);
    expect(analysis.score).toBeGreaterThanOrEqual(75);
    expect(analysis.nist.meetsSingleFactorMin15).toBe(true);
    expect(analysis.legacyAudit.mismatchType).toBe('false-weak');
  });
});
