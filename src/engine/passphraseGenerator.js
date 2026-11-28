/**
 * @module passphraseGenerator
 * @description 100% client-side CSPRNG passphrase generator using the
 * EFF Long Diceware Wordlist (7,776 clean words) bundled in
 * @zxcvbn-ts/language-common.
 *
 * SECURITY:
 *   • Uses Web Crypto API crypto.getRandomValues() with strict rejection
 *     sampling to eliminate modulo bias.
 *   • Fail-closed: throws 'CSPRNG_UNAVAILABLE' if Web Crypto is missing;
 *     never falls back to Math.random().
 *   • Ephemeral in-memory return only — never stores or logs anything.
 *
 * Owner: Member 4 / Member 5
 */

import * as zxcvbnCommonPackage from '@zxcvbn-ts/language-common';

const DICEWARE_WORDS = zxcvbnCommonPackage.dictionary?.diceware ?? [];
const WORDLIST_SIZE = DICEWARE_WORDS.length;
const UINT32_RANGE = 0x100000000;

/**
 * Draw one unbiased random integer in [0, maxExclusive) using rejection sampling.
 *
 * @param {number} maxExclusive
 * @returns {number}
 */
function getUnbiasedRandomIndex(maxExclusive) {
  const cryptoObj = globalThis?.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
    throw new Error('CSPRNG_UNAVAILABLE');
  }

  const limit = UINT32_RANGE - (UINT32_RANGE % maxExclusive);
  const buffer = new Uint32Array(1);

  while (true) {
    cryptoObj.getRandomValues(buffer);
    if (buffer[0] < limit) {
      return buffer[0] % maxExclusive;
    }
  }
}

/**
 * Generate a random diceware passphrase locally in memory.
 *
 * @param {{ wordCount?: number, separator?: string }} [options]
 * @returns {{ passphrase: string, wordCount: number, wordlistSize: number, entropyBits: number }}
 */
export function generatePassphrase({ wordCount = 4, separator = ' ' } = {}) {
  if (WORDLIST_SIZE === 0) {
    throw new Error('WORDLIST_UNAVAILABLE');
  }

  const parsedCount = Number.isFinite(Number(wordCount)) ? Math.trunc(Number(wordCount)) : 4;
  const clampedCount = Math.min(8, Math.max(4, parsedCount));
  const safeSeparator = typeof separator === 'string' ? separator : ' ';

  const words = [];
  for (let i = 0; i < clampedCount; i++) {
    const idx = getUnbiasedRandomIndex(WORDLIST_SIZE);
    words.push(DICEWARE_WORDS[idx]);
  }

  const entropyBits =
    Math.round(clampedCount * Math.log2(WORDLIST_SIZE) * 10) / 10;

  return {
    passphrase: words.join(safeSeparator),
    wordCount: clampedCount,
    wordlistSize: WORDLIST_SIZE,
    entropyBits,
  };
}
