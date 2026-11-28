/**
 * @module main
 * @description Application entry point. Boots the Web Worker, connects
 * the UI dashboard, and handles debounced analysis requests with
 * stale-response protection.
 *
 * Owner: Member 5 (Team Leader)
 */

import { initDashboard } from './ui/dashboard.js';
import { renderAnalysis, renderErrorState, renderNeutralState } from './ui/renderer.js';
import './styles/main.css';

const DEFAULT_DEBOUNCE_MS = 120;

/**
 * Create a debounced, stale-safe request/response controller for the worker.
 *
 * @param {{
 *   postMessage: (msg: object) => void,
 *   onResult: (result: object) => void,
 *   onError: (code: string) => void,
 *   onNeutral: () => void,
 *   debounceMs?: number,
 * }} deps
 */
export function createAnalysisController({
  postMessage,
  onResult,
  onError,
  onNeutral,
  debounceMs = DEFAULT_DEBOUNCE_MS,
}) {
  let latestRequestId = 0;
  let debounceTimer = null;

  function requestAnalysis(password) {
    if (!password || password.length === 0) {
      clearTimeout(debounceTimer);
      latestRequestId += 1;
      onNeutral();
      return;
    }

    clearTimeout(debounceTimer);

    debounceTimer = setTimeout(() => {
      latestRequestId += 1;
      postMessage({
        type: 'ANALYZE',
        requestId: latestRequestId,
        password,
      });
    }, debounceMs);
  }

  function handleWorkerMessage(data) {
    const { type, requestId, result, code } = data ?? {};

    // Drop stale responses — only the latest requestId wins
    if (requestId !== latestRequestId) return;

    if (type === 'RESULT' && result) {
      onResult(result);
    } else if (type === 'ERROR') {
      onError(code);
    }
  }

  function getLatestRequestId() {
    return latestRequestId;
  }

  return {
    requestAnalysis,
    handleWorkerMessage,
    getLatestRequestId,
  };
}

// ── Boot only in browser environment with DOM + Worker ────────────────
if (
  typeof window !== 'undefined' &&
  typeof Worker !== 'undefined' &&
  document.getElementById('password-input')
) {
  const worker = new Worker(
    new URL('./workers/analyzer.worker.js', import.meta.url),
    { type: 'module' },
  );

  const controller = createAnalysisController({
    postMessage: (msg) => worker.postMessage(msg),
    onResult: renderAnalysis,
    onError: renderErrorState,
    onNeutral: renderNeutralState,
  });

  worker.onmessage = (event) => {
    controller.handleWorkerMessage(event.data);
  };

  worker.onerror = () => {
    renderErrorState('WORKER_CRASH');
  };

  initDashboard({ requestAnalysis: controller.requestAnalysis });
}
