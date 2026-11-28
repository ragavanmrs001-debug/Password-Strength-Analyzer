/**
 * @module blocklist
 * @description Local common-password blocklist (SecLists Top-10 000 RockYou).
 *
 * Loads the dataset ONCE from /data/common-passwords.txt into an in-memory
 * Set for O(1) lookup. Never calls any external API with the password.
 *
 * PROVENANCE
 *   Source:   danielmiessler/SecLists on GitHub
 *   Subset:   Passwords/Common-Credentials/10k-most-common.txt
 *   License:  MIT
 *   Retrieved: 2026-11-28
 *
 * Owner: Member 3
 */

let exactSet = null; // Set<string>  — exact original lines
let lowerSet = null; // Set<string>  — lowercased lines
let loadPromise = null;
let loadFailed = false;

/**
 * Internal loader — fetches the dataset exactly once and builds two Sets:
 * one for exact matching, one for case-insensitive matching.
 */
async function loadBlocklist() {
  if (exactSet) return; // already loaded

  if (loadPromise) {
    await loadPromise;
    return;
  }

  loadPromise = (async () => {
    try {
      // Works in both main thread and Web Worker contexts, respecting Vite base path
      const baseUrl =
        typeof self !== 'undefined' && self.location
          ? self.location.origin
          : '';
      const rawBase =
        typeof import.meta !== 'undefined' && import.meta.env?.BASE_URL
          ? import.meta.env.BASE_URL
          : '/';
      const basePath = rawBase.endsWith('/') ? rawBase : `${rawBase}/`;

      const url = `${baseUrl}${basePath}data/common-passwords.txt`;
      const response = await fetch(url);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const text = await response.text();
      const lines = text
        .split('\n')
        .map((l) => l.replace(/\r$/, ''))
        .filter((l) => l.length > 0);

      exactSet = new Set(lines);
      lowerSet = new Set(lines.map((l) => l.toLowerCase()));
      loadFailed = false;
    } catch {
      exactSet = new Set();
      lowerSet = new Set();
      loadFailed = true;
    }
  })();

  await loadPromise;
}

/**
 * Check if a password appears in the common-password blocklist.
 *
 * @param {string} password — the raw user input, UNCHANGED.
 * @returns {Promise<{ matched: boolean, matchType: string | null, unavailable?: boolean }>}
 */
export async function checkBlocklist(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return { matched: false, matchType: null };
  }

  await loadBlocklist();

  if (loadFailed) {
    return { matched: false, matchType: null, unavailable: true };
  }

  // Exact match
  if (exactSet.has(password)) {
    return { matched: true, matchType: 'exact' };
  }

  // Case-variant match
  if (lowerSet.has(password.toLowerCase())) {
    return { matched: true, matchType: 'case-variant' };
  }

  return { matched: false, matchType: null };
}

// ── Testing helpers ───────────────────────────────────────────────────

/**
 * Override the blocklist with a known list (for unit tests).
 * @param {string[]} list
 */
export function setBlocklistForTesting(list) {
  exactSet = new Set(list);
  lowerSet = new Set(list.map((l) => l.toLowerCase()));
  loadFailed = false;
  loadPromise = Promise.resolve();
}

/**
 * Simulate a load failure (for unit tests).
 */
export function simulateLoadFailure() {
  exactSet = new Set();
  lowerSet = new Set();
  loadFailed = true;
  loadPromise = Promise.resolve();
}

/**
 * Reset cached state (for unit tests).
 */
export function resetBlocklistCache() {
  exactSet = null;
  lowerSet = null;
  loadPromise = null;
  loadFailed = false;
}
