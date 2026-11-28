/**
 * @module estimator
 * @description Core password strength estimator powered by zxcvbn-ts.
 *
 * Uses pattern-aware analysis (dictionary words, keyboard walks, dates,
 * sequences, repetitions) instead of naive character-class counting.
 *
 * PRIVACY: The raw password is NEVER logged, stored, or returned.
 * INPUT:   The password is used exactly as received — no trimming,
 *          lowercasing, or truncation. 64+ chars and Unicode are supported.
 *
 * Owner: Member 2
 */

import { zxcvbn, zxcvbnOptions } from '@zxcvbn-ts/core';
import * as zxcvbnCommonPackage from '@zxcvbn-ts/language-common';
import * as zxcvbnEnPackage from '@zxcvbn-ts/language-en';

// ── Initialise zxcvbn-ts dictionaries & keyboard graphs ONCE ──────────
const options = {
  translations: zxcvbnEnPackage.translations,
  graphs: zxcvbnCommonPackage.adjacencyGraphs,
  dictionary: {
    ...zxcvbnCommonPackage.dictionary,
    ...zxcvbnEnPackage.dictionary,
  },
};

zxcvbnOptions.setOptions(options);

// ── Neutral / empty baseline result ───────────────────────────────────
const EMPTY_RESULT = Object.freeze({
  score: 0,
  guesses: 0,
  guessesLog10: 0,
  crackTimes: Object.freeze({
    onlineThrottled: '',
    onlineNoThrottling: '',
    offlineSlowHash: '',
    offlineFastHash: '',
  }),
  feedback: Object.freeze({
    warning: '',
    suggestions: [],
  }),
  sequence: [],
});

/**
 * Analyse a password and return a normalised estimation object.
 *
 * @param {string} password — the raw user input, UNCHANGED.
 * @returns {{ score, guesses, guessesLog10, crackTimes, feedback, sequence }}
 */
export function estimatePassword(password) {
  // ── Guard: non-string or empty → neutral result ──
  if (typeof password !== 'string' || password.length === 0) {
    return { ...EMPTY_RESULT, crackTimes: { ...EMPTY_RESULT.crackTimes }, feedback: { ...EMPTY_RESULT.feedback, suggestions: [] }, sequence: [] };
  }

  // ── Run zxcvbn-ts (NO trim / lowercase / truncation!) ──
  const raw = zxcvbn(password);

  // ── Map to the agreed contract shape ──
  return {
    score: raw.score, // 0 – 4

    guesses: raw.guesses,
    guessesLog10: raw.guessesLog10,

    crackTimes: {
      onlineThrottled:
        raw.crackTimesDisplay?.onlineThrottling100PerHour ?? '',
      onlineNoThrottling:
        raw.crackTimesDisplay?.onlineNoThrottling10PerSecond ?? '',
      offlineSlowHash:
        raw.crackTimesDisplay?.offlineSlowHashing1e4PerSecond ?? '',
      offlineFastHash:
        raw.crackTimesDisplay?.offlineFastHashing1e10PerSecond ?? '',
    },

    feedback: {
      warning: raw.feedback?.warning ?? '',
      suggestions: Array.isArray(raw.feedback?.suggestions)
        ? raw.feedback.suggestions
        : [],
    },

    // Safe metadata only — raw `token` (password substring) is stripped
    sequence: (raw.sequence ?? []).map((item) => ({
      pattern: item.pattern ?? null,
      dictionaryName: item.dictionaryName ?? null,
      graph: item.graph ?? null,
      turns: item.turns ?? null,
      repeatCount: item.repeatCount ?? null,
      guessesLog10: item.guessesLog10 ?? null,
      baseGuesses: item.baseGuesses ?? null,
    })),
  };
}
