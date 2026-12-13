/**
 * @module dashboard
 * @description Initialises the password input, show/hide toggle, clear button,
 * live code-point length indicator, 1-click demo presets, and the 100% local
 * CSPRNG passphrase generator.
 *
 * Owner: Member 1
 */

import { renderNeutralState, renderPrivacyProof } from './renderer.js';
import { generatePassphrase } from '../engine/passphraseGenerator.js';

function updateLengthPill(password) {
  const pill = document.getElementById('input-length-pill');
  if (!pill) return;

  const len = typeof password === 'string' ? [...password].length : 0;
  if (len === 0) {
    pill.textContent = '0 chars';
    delete pill.dataset.tier;
    return;
  }

  if (len >= 64) {
    pill.textContent = `${len} chars · 64+ Tier`;
    pill.dataset.tier = 'long-passphrase';
  } else if (len >= 15) {
    pill.textContent = `${len} chars · NIST 15+ Ready`;
    pill.dataset.tier = 'single-factor-ready';
  } else {
    pill.textContent = `${len} chars · Below 15 min`;
    pill.dataset.tier = 'below-15';
  }
}

/**
 * Initialise the dashboard controls.
 *
 * @param {{ requestAnalysis: (password: string) => void }} deps
 */
export function initDashboard({ requestAnalysis }) {
  const input = document.getElementById('password-input');
  const toggleBtn = document.getElementById('toggle-visibility');
  const clearBtn = document.getElementById('clear-btn');
  const iconEye = document.getElementById('icon-eye');
  const iconEyeOff = document.getElementById('icon-eye-off');

  if (!input || !toggleBtn || !clearBtn) return;

  function applyPasswordValue(password) {
    updateLengthPill(password);

    if (password.length === 0) {
      clearBtn.classList.add('hidden');
      renderNeutralState();
      requestAnalysis('');
      return;
    }

    clearBtn.classList.remove('hidden');
    requestAnalysis(password);
  }

  // ── Input event → live length + analysis request (NO .trim()!) ──────
  input.addEventListener('input', () => {
    applyPasswordValue(input.value);
  });

  // ── Show / Hide toggle ──────────────────────────────────────────────
  toggleBtn.addEventListener('click', () => {
    const isHidden = input.type === 'password';
    input.type = isHidden ? 'text' : 'password';
    toggleBtn.setAttribute('aria-pressed', String(isHidden));
    toggleBtn.setAttribute(
      'aria-label',
      isHidden ? 'Hide password' : 'Show password',
    );

    if (iconEye && iconEyeOff) {
      iconEye.classList.toggle('hidden', isHidden);
      iconEyeOff.classList.toggle('hidden', !isHidden);
    }
  });

  // ── Clear button ────────────────────────────────────────────────────
  clearBtn.addEventListener('click', () => {
    input.value = '';
    input.type = 'password';
    toggleBtn.setAttribute('aria-pressed', 'false');
    toggleBtn.setAttribute('aria-label', 'Show password');
    clearBtn.classList.add('hidden');

    if (iconEye && iconEyeOff) {
      iconEye.classList.remove('hidden');
      iconEyeOff.classList.add('hidden');
    }

    updateLengthPill('');
    renderNeutralState();
    requestAnalysis('');
    input.focus();
  });

  // ── 1-Click Live Demo Scenario Pills ────────────────────────────────
  const presetButtons = document.querySelectorAll('[data-preset]');
  for (const btn of presetButtons) {
    btn.addEventListener('click', () => {
      const preset = btn.getAttribute('data-preset') ?? '';
      input.value = preset;
      applyPasswordValue(preset);
    });
  }

  // ── Local CSPRNG Passphrase Generator ───────────────────────────────
  const words4Btn = document.getElementById('gen-words-4');
  const words5Btn = document.getElementById('gen-words-5');
  const genBtn = document.getElementById('gen-btn');
  const genOutputBox = document.getElementById('gen-output-box');
  const genPreview = document.getElementById('gen-preview');
  const genTestBtn = document.getElementById('gen-test-btn');
  const genCopyBtn = document.getElementById('gen-copy-btn');
  const genStatus = document.getElementById('gen-status');

  let selectedWordCount = 4;
  let lastGenerated = '';

  function setWordCount(count) {
    selectedWordCount = count;
    if (words4Btn) {
      words4Btn.classList.toggle('active', count === 4);
      words4Btn.setAttribute('aria-pressed', String(count === 4));
    }
    if (words5Btn) {
      words5Btn.classList.toggle('active', count === 5);
      words5Btn.setAttribute('aria-pressed', String(count === 5));
    }
  }

  words4Btn?.addEventListener('click', () => setWordCount(4));
  words5Btn?.addEventListener('click', () => setWordCount(5));

  genBtn?.addEventListener('click', () => {
    try {
      const generated = generatePassphrase({ wordCount: selectedWordCount, separator: ' ' });
      lastGenerated = generated.passphrase;
      if (genPreview) genPreview.textContent = generated.passphrase;
      genOutputBox?.classList.remove('hidden');
      if (genStatus) {
        genStatus.textContent = `Generated ${generated.wordCount} random Diceware words (~${generated.entropyBits} bits) locally via Web Crypto.`;
      }
    } catch {
      if (genStatus) {
        genStatus.textContent = 'Web Crypto CSPRNG is unavailable in this environment.';
      }
    }
  });

  genTestBtn?.addEventListener('click', () => {
    if (!lastGenerated) return;
    input.value = lastGenerated;
    applyPasswordValue(lastGenerated);
    input.scrollIntoView?.({ behavior: 'smooth', block: 'center' });
  });

  genCopyBtn?.addEventListener('click', async () => {
    if (!lastGenerated) return;
    try {
      await navigator.clipboard.writeText(lastGenerated);
      if (genStatus) {
        genStatus.textContent = 'Copied to clipboard. Never stored by this app.';
      }
    } catch {
      if (genStatus) {
        genStatus.textContent = 'Clipboard write was blocked; select the passphrase above to copy.';
      }
    }
  });

  // ── Advanced details toggle ─────────────────────────────────────────
  const advancedToggle = document.getElementById('advanced-toggle');
  const resultsContainer = document.getElementById('results-container');

  advancedToggle?.addEventListener('click', () => {
    const expanded = advancedToggle.getAttribute('aria-expanded') === 'true';
    const next = !expanded;
    advancedToggle.setAttribute('aria-expanded', String(next));
    advancedToggle.textContent = next ? 'Hide advanced details' : 'Show advanced details';
    resultsContainer?.classList.toggle('show-advanced', next);
  });

  // ── Verdict CTA → jump to the passphrase generator ──────────────────
  const verdictGenerateBtn = document.getElementById('verdict-generate-btn');
  verdictGenerateBtn?.addEventListener('click', () => {
    const reduceMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    document.getElementById('generator-heading')?.scrollIntoView?.({
      behavior: reduceMotion ? 'auto' : 'smooth',
      block: 'start',
    });
    document.getElementById('gen-btn')?.focus();
  });

  // ── Initial state ───────────────────────────────────────────────────
  updateLengthPill('');
  renderNeutralState();
  renderPrivacyProof();
}
