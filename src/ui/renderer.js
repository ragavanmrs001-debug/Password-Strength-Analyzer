/**
 * @module renderer
 * @description Updates the DOM with analysis results.
 * Uses textContent exclusively (never innerHTML with untrusted data)
 * to prevent XSS.
 *
 * Owner: Member 1
 */

// ── DOM element cache ─────────────────────────────────────────────────
const $ = (id) => document.getElementById(id);

const els = {
  get emptyState() { return $('empty-state'); },
  get errorState() { return $('error-state'); },
  get errorMessage() { return $('error-message'); },
  get results() { return $('results-container'); },
  get scoreFill() { return $('score-meter-fill'); },
  get scoreValue() { return $('score-value'); },
  get scoreCategory() { return $('score-category'); },
  get estimatorScore() { return $('estimator-score'); },
  get guessCount() { return $('guess-count'); },
  get guessBits() { return $('guess-bits'); },
  get crackOnlineThrottled() { return $('crack-online-throttled'); },
  get crackOnlineUnthrottled() { return $('crack-online-unthrottled'); },
  get crackOfflineSlow() { return $('crack-offline-slow'); },
  get crackOfflineFast() { return $('crack-offline-fast'); },
  get blocklistAlert() { return $('blocklist-alert'); },
  get blocklistMessage() { return $('blocklist-message'); },
  get patternFindings() { return $('pattern-findings'); },
  get warningList() { return $('warning-list'); },
  get noWarnings() { return $('no-warnings'); },
  get suggestionList() { return $('suggestion-list'); },
  get noSuggestions() { return $('no-suggestions'); },
};

// ── Category → CSS color variable mapping ─────────────────────────────
const CATEGORY_COLORS = {
  'Very Weak': 'var(--color-very-weak)',
  Weak: 'var(--color-weak)',
  Medium: 'var(--color-medium)',
  Strong: 'var(--color-strong)',
  'Very Strong': 'var(--color-very-strong)',
};

// ── Guess formatting ──────────────────────────────────────────────────
function formatGuesses(guesses) {
  if (guesses === 0 || guesses == null) return '—';
  if (guesses >= 1e15) return guesses.toExponential(2);
  if (guesses >= 1e6) return `${(guesses / 1e6).toFixed(1)}M`;
  if (guesses >= 1e3) return `${(guesses / 1e3).toFixed(1)}K`;
  return String(guesses);
}

// ── Public API ────────────────────────────────────────────────────────

/**
 * Show the neutral empty state (before any input).
 */
export function renderNeutralState() {
  els.emptyState.classList.remove('hidden');
  els.errorState.classList.add('hidden');
  els.results.classList.add('hidden');
}

/**
 * Show a friendly error state.
 * @param {string} [code]
 */
export function renderErrorState(code) {
  els.emptyState.classList.add('hidden');
  els.results.classList.add('hidden');
  els.errorState.classList.remove('hidden');
  els.errorMessage.textContent =
    code === 'ANALYSIS_UNAVAILABLE'
      ? 'The analysis engine encountered an issue. Please try again.'
      : 'Something went wrong. Please try again.';
}

/**
 * Render the full analysis result to the dashboard.
 * @param {object} result — the Final Result Object from the worker.
 */
export function renderAnalysis(result) {
  els.emptyState.classList.add('hidden');
  els.errorState.classList.add('hidden');
  els.results.classList.remove('hidden');

  // ── Score & category ────────────────────────────────────────────────
  const color = CATEGORY_COLORS[result.category] || 'var(--color-text-muted)';
  els.scoreFill.style.width = `${result.score}%`;
  els.scoreFill.style.backgroundColor = color;
  els.scoreValue.textContent = result.score;
  els.scoreCategory.textContent = result.category;
  els.scoreCategory.dataset.category = result.category;

  // Update progressbar ARIA
  const track = els.scoreFill.parentElement;
  if (track) {
    track.setAttribute('aria-valuenow', result.score);
    track.setAttribute('aria-valuetext', `${result.score} out of 100, ${result.category}`);
  }

  // ── Estimator metadata ──────────────────────────────────────────────
  els.estimatorScore.textContent = `${result.estimator.score} / 4`;
  els.guessCount.textContent = formatGuesses(result.estimator.guesses);
  els.guessBits.textContent =
    result.guessBits != null ? `${result.guessBits} bits` : '—';

  // ── Crack times ─────────────────────────────────────────────────────
  els.crackOnlineThrottled.textContent =
    result.crackTimes.onlineThrottled || '—';
  els.crackOnlineUnthrottled.textContent =
    result.crackTimes.onlineNoThrottling || '—';
  els.crackOfflineSlow.textContent =
    result.crackTimes.offlineSlowHash || '—';
  els.crackOfflineFast.textContent =
    result.crackTimes.offlineFastHash || '—';

  // ── Blocklist alert ─────────────────────────────────────────────────
  if (result.blocklist?.matched) {
    els.blocklistAlert.classList.remove('hidden');
    els.blocklistMessage.textContent =
      result.blocklist.matchType === 'exact'
        ? 'This password is in the top 10,000 most common passwords. Attackers try these first. Score has been capped at 15.'
        : 'This closely matches a common password with different capitalisation. Score has been capped at 15.';
  } else {
    els.blocklistAlert.classList.add('hidden');
  }

  // ── Pattern findings ────────────────────────────────────────────────
  els.patternFindings.innerHTML = ''; // safe — we rebuild with textContent below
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

    item.appendChild(badge);
    item.appendChild(msg);
    els.patternFindings.appendChild(item);
  }

  // ── Warnings ────────────────────────────────────────────────────────
  els.warningList.innerHTML = '';
  const hasWarnings = (result.warnings ?? []).length > 0;
  for (const warning of result.warnings ?? []) {
    const li = document.createElement('li');
    li.textContent = warning;
    els.warningList.appendChild(li);
  }

  const hasFindings = (result.patterns ?? []).length > 0 || hasWarnings || result.blocklist?.matched;
  if (hasFindings) {
    els.noWarnings.classList.add('hidden');
  } else {
    els.noWarnings.classList.remove('hidden');
  }

  // ── Suggestions ─────────────────────────────────────────────────────
  els.suggestionList.innerHTML = '';
  const hasSuggestions = (result.suggestions ?? []).length > 0;
  for (const suggestion of result.suggestions ?? []) {
    const li = document.createElement('li');
    li.textContent = suggestion;
    els.suggestionList.appendChild(li);
  }

  if (hasSuggestions) {
    els.noSuggestions.classList.add('hidden');
  } else {
    els.noSuggestions.classList.remove('hidden');
  }
}
