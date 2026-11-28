/**
 * @module analyzer.worker
 * @description Web Worker that runs the full analysis pipeline off the
 * main thread so the UI never freezes — even on 100+ character inputs.
 *
 * Message protocol:
 *   Main → Worker:  { type: 'ANALYZE', requestId: number, password: string }
 *   Worker → Main:  { type: 'RESULT',  requestId: number, result: object }
 *                   { type: 'ERROR',   requestId: number, code: string }
 *
 * PRIVACY: The password is NEVER logged, stored, or included in error
 * messages sent back to the main thread.
 *
 * Owner: Member 5 (Team Leader)
 */

import { analyzePassword } from '../engine/analyze.js';

self.onmessage = async (event) => {
  const { type, requestId, password } = event.data ?? {};

  if (type !== 'ANALYZE') return;

  try {
    const result = await analyzePassword(password);
    self.postMessage({ type: 'RESULT', requestId, result });
  } catch {
    // NEVER log the password in the error!
    self.postMessage({
      type: 'ERROR',
      requestId,
      code: 'ANALYSIS_UNAVAILABLE',
    });
  }
};
