/**
 * @module dashboard
 * @description Initialises the password input, show/hide toggle, and clear
 * button, and wires them to the analysis pipeline via requestAnalysis().
 *
 * Owner: Member 1
 */

import { renderNeutralState } from './renderer.js';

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

  // ── Input event → analysis request ──────────────────────────────────
  input.addEventListener('input', () => {
    const password = input.value; // NO .trim()!

    if (password.length === 0) {
      clearBtn.classList.add('hidden');
      renderNeutralState();
      return;
    }

    clearBtn.classList.remove('hidden');
    requestAnalysis(password);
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

    renderNeutralState();
    input.focus();
  });

  // ── Initial state ───────────────────────────────────────────────────
  renderNeutralState();
}
