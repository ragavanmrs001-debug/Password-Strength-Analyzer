/**
 * @module estimator
 * @description Core password strength estimator powered by zxcvbn-ts.
 *
 * Uses pattern-aware analysis (dictionary words, keyboard walks, dates,
 * sequences, repetitions) instead of naive character-class counting.
 *
 * PRIVACY: The raw password is NEVER logged, stored, or returned.
 * INPUT:   The password is used as received — no trimming or lowercasing.
 *          Inputs longer than 256 Unicode code points are bounded safely
 *          for zxcvbn() matching while preserving full-length metadata
 *          downstream.
 *
 * Owner: Member 2
 */

import { zxcvbn, zxcvbnOptions } from '@zxcvbn-ts/core';
import * as zxcvbnCommonPackage from '@zxcvbn-ts/language-common';
import * as zxcvbnEnPackage from '@zxcvbn-ts/language-en';

export const MAX_ESTIMATOR_CODEPOINTS = 256;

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

function buildEmptyResult() {
  return {
    score: 0,
    guesses: 0,
    guessesLog10: 0,
    truncatedAt: null,
    crackTimes: {
      onlineThrottled: '',
      onlineNoThrottling: '',
      offlineSlowHash: '',
      offlineFastHash: '',
    },
    feedback: {
      warning: '',
      suggestions: [],
    },
    sequence: [],
  };
}

/**
 * Safely map a zxcvbn-ts match segment without exposing raw characters,
 * matched dictionary words, substitution pairs, or exact indices.
 *
 * @param {object} item
 * @returns {object}
 */
function sanitizeSequenceItem(item) {
  const tokenLength = typeof item.token === 'string' ? [...item.token].length : 0;
  const leetSubstitutionCount =
    item.subs && typeof item.subs === 'object' ? Object.keys(item.subs).length : 0;

  return {
    pattern: item.pattern ?? 'unknown',
    length: tokenLength,
    dictionaryName: item.dictionaryName ?? null,
    isLeet: Boolean(item.l33t),
    leetSubstitutionCount,
    isReversed: Boolean(item.reversed),
    graph: item.graph ?? null,
    turns: item.turns ?? null,
    shiftedCount: item.shiftedCount ?? null,
    repeatCount: item.repeatCount ?? null,
    sequenceName: item.sequenceName ?? null,
    ascending: typeof item.ascending === 'boolean' ? item.ascending : null,
    regexName: item.regexName ?? null,
    guessesLog10: item.guessesLog10 ?? null,
    baseGuesses: item.baseGuesses ?? null,
  };
}

/**
 * Analyse a password and return a normalised estimation object.
 *
 * @param {string} password — the raw user input, UNCHANGED.
 * @returns {{ score, guesses, guessesLog10, truncatedAt, crackTimes, feedback, sequence }}
 */
export function estimatePassword(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return buildEmptyResult();
  }

  // Slice by Unicode code points so surrogate-pair emojis never split mid-char
  const codePoints = [...password];
  const isTruncated = codePoints.length > MAX_ESTIMATOR_CODEPOINTS;
  const boundedInput = isTruncated
    ? codePoints.slice(0, MAX_ESTIMATOR_CODEPOINTS).join('')
    : password;

  const raw = zxcvbn(boundedInput);

  return {
    score: raw.score,
    guesses: raw.guesses,
    guessesLog10: raw.guessesLog10,
    truncatedAt: isTruncated ? MAX_ESTIMATOR_CODEPOINTS : null,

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

    sequence: (raw.sequence ?? []).map(sanitizeSequenceItem),
  };
}
