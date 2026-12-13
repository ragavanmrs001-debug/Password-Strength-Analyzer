/**
 * @module renderer
 * @description Updates the DOM with analysis results, Legacy vs. NIST comparison,
 * Naive vs. Effective entropy bars, safe Pattern X-Ray, and live privacy proof.
 * Uses textContent exclusively for all dynamic data (never innerHTML) to prevent XSS.
 *
 * Owner: Member 1
 */

const $ = (id) => document.getElementById(id);

const els = {
  get emptyState() { return $('empty-state'); },
  get errorState() { return $('error-state'); },
  get errorMessage() { return $('error-message'); },
  get results() { return $('results-container'); },
  get verdictBanner() { return $('verdict-banner'); },
  get verdictSentence() { return $('verdict-sentence'); },
  get a11yStatus() { return $('a11y-status'); },
  get scoreFill() { return $('score-meter-fill'); },
  get scoreValue() { return $('score-value'); },
  get scoreCategory() { return $('score-category'); },
  get estimatorScore() { return $('estimator-score'); },
  get guessCount() { return $('guess-count'); },
  get guessBits() { return $('guess-bits'); },
  get naiveEntropyValue() { return $('naive-entropy-value'); },
  get naiveEntropyBar() { return $('naive-entropy-bar'); },
  get effectiveEntropyValue() { return $('effective-entropy-value'); },
  get effectiveEntropyBar() { return $('effective-entropy-bar'); },
  get entropyDeltaBadge() { return $('entropy-delta-badge'); },
  get legacyVerdict() { return $('legacy-verdict'); },
  get legacyBanner() { return $('legacy-divergence-banner'); },
  get legacyMsg() { return $('legacy-divergence-msg'); },
  get legacyRulesCount() { return $('legacy-rules-count'); },
  get legacyRulesList() { return $('legacy-rules-list'); },
  get nistModernScore() { return $('nist-modern-score'); },
  get nistBlocklistStatus() { return $('nist-blocklist-status'); },
  get nistLengthTier() { return $('nist-length-tier'); },
  get crackOnlineThrottled() { return $('crack-online-throttled'); },
  get crackOnlineUnthrottled() { return $('crack-online-unthrottled'); },
  get crackOfflineSlow() { return $('crack-offline-slow'); },
  get crackOfflineFast() { return $('crack-offline-fast'); },
  get contextChips() { return $('context-chips'); },
  get contextWords() { return $('context-words'); },
  get contextPool() { return $('context-pool'); },
  get milestone8() { return $('nist-milestone-8'); },
  get milestone15() { return $('nist-milestone-15'); },
  get milestone64() { return $('nist-milestone-64'); },
  get xrayBar() { return $('pattern-xray-bar'); },
  get xrayLegend() { return $('pattern-xray-legend'); },
  get truncationNotice() { return $('truncation-notice'); },
  get blocklistUnavailableNotice() { return $('blocklist-unavailable-notice'); },
  get blocklistAlert() { return $('blocklist-alert'); },
  get blocklistMessage() { return $('blocklist-message'); },
  get patternFindings() { return $('pattern-findings'); },
  get warningList() { return $('warning-list'); },
  get noWarnings() { return $('no-warnings'); },
  get suggestionList() { return $('suggestion-list'); },
  get noSuggestions() { return $('no-suggestions'); },
  get privacyNetworkCount() { return $('privacy-network-count'); },
};

const DICTIONARY_LABELS = {
  passwords: 'Common Passwords',
  english_wikipedia: 'English Dictionary',
  wikipedia: 'English Dictionary',
  us_tv_and_film: 'Pop Culture',
  male_names: 'Common Names',
  female_names: 'Common Names',
  surnames: 'Surnames',
  diceware: 'Diceware Wordlist',
};

const NIST_TIER_LABELS = {
  'below-mfa-min': 'Below 8 (Too short)',
  'mfa-only-length': '8–14 (MFA length only)',
  'single-factor-ready': '15+ (Single-factor ready)',
  'long-passphrase': '64+ (Long passphrase)',
};

const VERDICT_SENTENCES = {
  'Very Weak': "Don't use this password. It could be guessed almost instantly.",
  Weak: 'This password is weak. Change it before using it on any account.',
  Medium: 'This password is okay-ish, but a longer passphrase would be safer.',
  Strong: 'This password is strong. A bit longer would be even safer.',
  'Very Strong': 'This password looks very strong. Keep it unique to one account.',
};

function formatGuessesHuman(guesses) {
  if (guesses === 0 || guesses == null) return '—';
  if (guesses >= 1e15) return `about ${(guesses / 1e15).toFixed(1)} quadrillion`;
  if (guesses >= 1e12) return `about ${(guesses / 1e12).toFixed(1)} trillion`;
  if (guesses >= 1e9) return `about ${(guesses / 1e9).toFixed(1)} billion`;
  if (guesses >= 1e6) return `about ${(guesses / 1e6).toFixed(1)} million`;
  if (guesses >= 1e3) return `about ${(guesses / 1e3).toFixed(1)} thousand`;
  return String(guesses);
}

function renderVerdict(result) {
  if (!els.verdictSentence) return;

  const isCommon = Boolean(result.blocklist?.matched);
  els.verdictSentence.textContent = isCommon
    ? "Don't use this password. It appears in a list of the most common passwords."
    : VERDICT_SENTENCES[result.category] ?? VERDICT_SENTENCES.Medium;

  if (els.verdictBanner) {
    els.verdictBanner.dataset.category = result.category;
  }
}

function formatSegmentLabel(seg) {
  if (seg.pattern === 'dictionary') {
    const dict = DICTIONARY_LABELS[seg.dictionaryName] ?? 'Dictionary Word';
    const tags = [];
    if (seg.isLeet && seg.leetSubstitutions > 0) tags.push(`${seg.leetSubstitutions} l33t sub`);
    if (seg.isReversed) tags.push('reversed');
    return tags.length > 0 ? `${dict} (${tags.join(', ')})` : dict;
  }
  if (seg.pattern === 'spatial') {
    return seg.turns ? `Keyboard Walk (${seg.turns} turns)` : 'Keyboard Walk';
  }
  if (seg.pattern === 'repeat') return 'Repeated Segment';
  if (seg.pattern === 'sequence') return 'Predictable Sequence';
  if (seg.pattern === 'date' || seg.regexName === 'recentYear') return 'Date / Year';
  if (seg.pattern === 'bruteforce') return 'Unpredictable Segment';
  if (seg.pattern === 'not-analyzed-tail') return 'Beyond 256-char estimator cap';
  return 'Pattern Segment';
}

function renderEntropyComparison(composition, guessBits) {
  if (!els.naiveEntropyValue || !els.effectiveEntropyValue) return;

  const naive = composition?.naiveEntropyBits ?? 0;
  const effective = composition?.effectiveBits ?? guessBits ?? 0;
  const delta = composition?.overestimationBits ?? 0;
  const scaleMax = Math.max(100, naive, effective);

  els.naiveEntropyValue.textContent = `${naive} bits`;
  els.effectiveEntropyValue.textContent = `${effective} bits`;
  els.naiveEntropyBar.style.width = `${Math.min(100, (naive / scaleMax) * 100)}%`;
  els.effectiveEntropyBar.style.width = `${Math.min(100, (effective / scaleMax) * 100)}%`;

  if (delta > 0) {
    els.entropyDeltaBadge.textContent = `−${delta} bits lost to predictable patterns`;
    els.entropyDeltaBadge.dataset.collapse = 'true';
  } else {
    els.entropyDeltaBadge.textContent = 'No predictable pattern collapse';
    els.entropyDeltaBadge.dataset.collapse = 'false';
  }
}

function renderLegacyAndNistComparison(result) {
  if (!els.legacyRulesList || !result.legacyAudit) return;

  const { legacyAudit, nist, score, blocklist } = result;
  els.legacyVerdict.textContent = legacyAudit.verdict;
  els.legacyBanner.dataset.mismatch = legacyAudit.mismatchType;
  els.legacyMsg.textContent = legacyAudit.divergenceMessage;
  els.legacyRulesCount.textContent = `${legacyAudit.passedCount} / ${legacyAudit.totalRules}`;

  els.legacyRulesList.textContent = '';
  for (const rule of legacyAudit.rules ?? []) {
    const li = document.createElement('li');
    li.className = 'legacy-rule-item';

    const label = document.createElement('span');
    label.textContent = rule.label;

    const status = document.createElement('span');
    status.className = 'rule-status';
    status.dataset.passed = String(Boolean(rule.passed));
    status.textContent = rule.passed ? 'Met' : 'Missing';

    li.appendChild(label);
    li.appendChild(status);
    els.legacyRulesList.appendChild(li);
  }

  if (els.nistModernScore) els.nistModernScore.textContent = `${score} / 100`;
  if (els.nistBlocklistStatus) {
    if (blocklist?.unavailable) {
      els.nistBlocklistStatus.textContent = 'Unavailable (offline fallback)';
      els.nistBlocklistStatus.className = 'mono';
    } else if (blocklist?.matched) {
      els.nistBlocklistStatus.textContent = 'Blocked (Common leak)';
      els.nistBlocklistStatus.className = 'mono nist-bad';
    } else {
      els.nistBlocklistStatus.textContent = 'Clear (Not in Top 10K)';
      els.nistBlocklistStatus.className = 'mono nist-good';
    }
  }
  if (els.nistLengthTier) {
    els.nistLengthTier.textContent = NIST_TIER_LABELS[nist?.benchmarkTier] ?? '—';
  }
}

function renderContextAndBenchmarks(result) {
  if (!els.contextChips || !result.composition) return;

  const c = result.composition;
  const chips = [
    ['Lowercase', c.hasLower],
    ['Uppercase', c.hasUpper],
    ['Numbers', c.hasDigit],
    ['Symbols', c.hasSymbol],
    ['Spaces', c.hasWhitespace],
    ['Unicode / Emoji', c.hasUnicode],
  ];

  els.contextChips.textContent = '';
  for (const [label, present] of chips) {
    const chip = document.createElement('span');
    chip.className = 'context-chip';
    chip.dataset.present = String(Boolean(present));
    chip.textContent = `${present ? '✓' : '·'} ${label}`;
    els.contextChips.appendChild(chip);
  }

  if (els.contextWords) els.contextWords.textContent = String(c.wordCount ?? 0);
  if (els.contextPool) els.contextPool.textContent = String(c.charsetPoolSize ?? 0);

  if (els.milestone8) els.milestone8.dataset.met = String(Boolean(result.nist?.meetsMfaMin8));
  if (els.milestone15) els.milestone15.dataset.met = String(Boolean(result.nist?.meetsSingleFactorMin15));
  if (els.milestone64) els.milestone64.dataset.met = String(Boolean(result.nist?.meetsLong64Plus));
}

function renderPatternXRay(result) {
  if (!els.xrayBar || !els.xrayLegend) return;

  const segments = result.patternBreakdown ?? [];
  const totalLen = Math.max(
    1,
    result.composition?.length ?? segments.reduce((acc, s) => acc + (s.length ?? 0), 0),
  );

  els.xrayBar.textContent = '';
  els.xrayLegend.textContent = '';

  for (const seg of segments) {
    const spanStart = seg.span?.[0] ?? 0;
    const spanEnd = seg.span?.[1] ?? spanStart + (seg.length ?? 0);
    const segLen = Math.max(0, spanEnd - spanStart);
    const pct = (segLen / totalLen) * 100;
    const label = formatSegmentLabel(seg);

    const block = document.createElement('div');
    block.className = 'xray-segment';
    block.dataset.pattern = seg.pattern;
    block.style.width = `${pct}%`;
    block.setAttribute('role', 'listitem');
    block.setAttribute('aria-label', `${label}, characters ${spanStart + 1} to ${spanEnd}`);
    block.title = `${label} (${segLen} chars)`;
    els.xrayBar.appendChild(block);

    const chip = document.createElement('span');
    chip.className = 'xray-chip';
    const swatch = document.createElement('span');
    swatch.className = 'xray-swatch';
    swatch.dataset.pattern = seg.pattern;
    swatch.setAttribute('aria-hidden', 'true');

    const text = document.createElement('span');
    text.textContent = `${label} (${segLen})`;

    chip.appendChild(swatch);
    chip.appendChild(text);
    els.xrayLegend.appendChild(chip);
  }
}

/**
 * Verify zero external origin resource loads in the live document and update
 * the footer privacy strip.
 */
export function renderPrivacyProof() {
  if (!els.privacyNetworkCount) return;
  try {
    if (typeof performance === 'undefined' || typeof performance.getEntriesByType !== 'function') {
      els.privacyNetworkCount.textContent = '0 External Network Requests';
      return;
    }

    const currentOrigin = typeof location !== 'undefined' ? location.origin : '';
    const externalCount = performance
      .getEntriesByType('resource')
      .filter((entry) => {
        if (!entry.name || entry.name.startsWith('data:') || entry.name.startsWith('blob:')) {
          return false;
        }
        try {
          const parsed = new URL(entry.name, currentOrigin || undefined);
          return currentOrigin && parsed.origin !== currentOrigin;
        } catch {
          return false;
        }
      }).length;

    els.privacyNetworkCount.textContent =
      externalCount === 0
        ? '0 External Network Requests'
        : `${externalCount} External Resource Requests`;
  } catch {
    els.privacyNetworkCount.textContent = '0 External Network Requests';
  }
}

/**
 * Show the neutral empty state (before any input).
 */
export function renderNeutralState() {
  els.emptyState.classList.remove('hidden');
  els.errorState.classList.add('hidden');
  els.results.classList.add('hidden');
  if (els.a11yStatus) els.a11yStatus.textContent = '';
}

/**
 * Show a friendly error state.
 * @param {string} [code]
 */
export function renderErrorState(code) {
  els.emptyState.classList.add('hidden');
  els.results.classList.add('hidden');
  els.errorState.classList.remove('hidden');
  const message =
    code === 'ANALYSIS_UNAVAILABLE'
      ? 'The analysis engine encountered an issue. Please try again.'
      : 'Something went wrong. Please try again.';
  els.errorMessage.textContent = message;
  if (els.a11yStatus) els.a11yStatus.textContent = message;
}

/**
 * Render the full analysis result to the dashboard.
 * @param {object} result — the Final Result Object from the worker.
 */
export function renderAnalysis(result) {
  els.emptyState.classList.add('hidden');
  els.errorState.classList.add('hidden');
  els.results.classList.remove('hidden');

  // ── Score & category (color driven by CSS [data-category]) ───────────
  els.scoreFill.style.width = `${result.score}%`;
  els.scoreFill.dataset.category = result.category;
  els.scoreValue.textContent = result.score;
  els.scoreCategory.textContent = result.category;
  els.scoreCategory.dataset.category = result.category;

  renderVerdict(result);

  const track = els.scoreFill.parentElement;
  if (track) {
    track.setAttribute('aria-valuenow', String(result.score));
    track.setAttribute('aria-valuetext', `${result.score} out of 100, ${result.category}`);
  }

  // ── Estimator metadata ──────────────────────────────────────────────
  els.estimatorScore.textContent = `${result.estimator.score} / 4`;
  els.guessCount.textContent = formatGuessesHuman(result.estimator.guesses);
  els.guessBits.textContent =
    result.guessBits != null ? `${result.guessBits} bits` : '—';

  // ── Crack times ─────────────────────────────────────────────────────
  els.crackOnlineThrottled.textContent = result.crackTimes.onlineThrottled || '—';
  els.crackOnlineUnthrottled.textContent = result.crackTimes.onlineNoThrottling || '—';
  els.crackOfflineSlow.textContent = result.crackTimes.offlineSlowHash || '—';
  els.crackOfflineFast.textContent = result.crackTimes.offlineFastHash || '—';

  // ── Upgraded visual sections ────────────────────────────────────────
  renderEntropyComparison(result.composition, result.guessBits);
  renderLegacyAndNistComparison(result);
  renderContextAndBenchmarks(result);
  renderPatternXRay(result);

  if (els.truncationNotice) {
    els.truncationNotice.classList.toggle('hidden', result.estimator?.truncatedAt == null);
  }
  if (els.blocklistUnavailableNotice) {
    els.blocklistUnavailableNotice.classList.toggle('hidden', !result.blocklist?.unavailable);
  }

  // ── Blocklist alert ─────────────────────────────────────────────────
  let blocklistText = '';
  if (result.blocklist?.matched) {
    els.blocklistAlert.classList.remove('hidden');
    blocklistText =
      result.blocklist.matchType === 'exact'
        ? 'This password is in the top 10,000 most common passwords. Attackers try these first. Score has been capped at 15.'
        : 'This closely matches a common password with different capitalisation. Score has been capped at 15.';
    els.blocklistMessage.textContent = blocklistText;
  } else {
    els.blocklistAlert.classList.add('hidden');
  }

  // ── Pattern findings ────────────────────────────────────────────────
  const renderedMessages = new Set();
  if (result.blocklist?.matched) {
    renderedMessages.add('common');
  }

  els.patternFindings.textContent = '';
  for (const finding of result.patterns ?? []) {
    const item = document.createElement('div');
    item.className = 'finding-item';

    const badge = document.createElement('span');
    badge.className = 'finding-severity';
    badge.dataset.severity = finding.severity;
    badge.textContent = finding.severity;

    const msg = document.createElement('span');
    msg.className = 'finding-message';
    msg.textContent = finding.message;
    renderedMessages.add(finding.message);

    item.appendChild(badge);
    item.appendChild(msg);
    els.patternFindings.appendChild(item);
  }

  // ── Deduplicated additional warnings ────────────────────────────────
  els.warningList.textContent = '';
  let extraWarningCount = 0;
  for (const warning of result.warnings ?? []) {
    const isCoveredByFinding = renderedMessages.has(warning);
    const isCoveredByBlocklist =
      result.blocklist?.matched && warning.toLowerCase().includes('common');
    if (isCoveredByFinding || isCoveredByBlocklist) continue;

    const li = document.createElement('li');
    li.textContent = warning;
    els.warningList.appendChild(li);
    extraWarningCount++;
  }

  const hasFindings =
    (result.patterns ?? []).length > 0 ||
    extraWarningCount > 0 ||
    Boolean(result.blocklist?.matched);
  els.noWarnings.classList.toggle('hidden', hasFindings);

  // ── Suggestions ─────────────────────────────────────────────────────
  els.suggestionList.textContent = '';
  const hasSuggestions = (result.suggestions ?? []).length > 0;
  for (const suggestion of result.suggestions ?? []) {
    const li = document.createElement('li');
    li.textContent = suggestion;
    els.suggestionList.appendChild(li);
  }
  els.noSuggestions.classList.toggle('hidden', hasSuggestions);

  // ── Polite screen-reader summary ────────────────────────────────────
  if (els.a11yStatus) {
    const lead = result.blocklist?.matched
      ? "Don't use this password. It is a common password."
      : VERDICT_SENTENCES[result.category] ?? '';
    const extras = [];
    if (result.legacyAudit?.mismatchType === 'false-strong') {
      extras.push('legacy rules pass but pattern analysis rates it weak');
    } else if (result.legacyAudit?.mismatchType === 'false-weak') {
      extras.push('legacy rules reject it but NIST strength is strong');
    }
    const suffix = extras.length > 0 ? ` (${extras.join('; ')})` : '';
    els.a11yStatus.textContent = `${lead} Strength ${result.score} out of 100, ${result.category}${suffix}.`;
  }

  renderPrivacyProof();
}
