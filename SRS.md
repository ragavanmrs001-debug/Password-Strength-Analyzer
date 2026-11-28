# Software Requirements Specification (SRS)
## Password Strength Analyzer — Cyber Hackathon | PS-01 | Authentication Security

- **Document Version:** 2.0
- **Project:** Password Strength Analyzer (`Team White Devils`)
- **Repository:** `https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer`
- **Target Standard Alignment:** NIST SP 800-63B-4, OWASP Authentication Cheat Sheet, WCAG 2.2 Level AA

---

## 1. Introduction

### 1.1 Purpose
This Software Requirements Specification (SRS) defines the functional, security, privacy, accessibility, and verification requirements for the **Password Strength Analyzer** — a 100% client-side web application built to analyze password strength accurately without transmitting, storing, or logging user inputs.

### 1.2 Scope
The application analyzes candidate passwords and passphrases locally inside a browser Web Worker using pattern-aware estimation (`@zxcvbn-ts`), a local common-password blocklist (SecLists Top-10,000), and custom Unicode-safe pattern detection. It educates users and hackathon judges on why legacy character-composition rules create a false sense of security (`P@ssw0rd1!`) while modern NIST SP 800-63B-4 guidance prioritizes unpredictable length and breached-password screening.

This product is an **analyzer and educational tool**, not an account system, verifier, or password vault.

### 1.3 Definitions and Acronyms
- **CSPRNG:** Cryptographically Secure Pseudo-Random Number Generator (`crypto.getRandomValues`)
- **CSP:** Content Security Policy
- **EFF Diceware List:** 7,776-word English passphrase wordlist bundled in `@zxcvbn-ts/language-common`
- **NIST SP 800-63B-4:** National Institute of Standards and Technology Digital Identity Guidelines (Authentication and Authenticator Management)
- **XSS:** Cross-Site Scripting

---

## 2. Overall Description

### 2.1 Product Perspective
Unlike basic tutorial checkers that count uppercase/lowercase/digits/symbols via regular expressions, this system operates entirely in browser memory across three decoupled layers:
1. **Presentation Layer (`src/ui/*`, `index.html`, `src/styles/main.css`):** Accessible, responsive UI with 1-click demo presets, dual entropy comparison, Legacy-vs-NIST lens, masked Pattern X-Ray, local CSPRNG generator, and live resource proof.
2. **Concurrency & Orchestration Layer (`src/main.js`, `src/workers/analyzer.worker.js`, `src/engine/analyze.js`):** Debounced off-main-thread worker execution with monotonic `requestId` stale-response protection.
3. **Security Analysis Engine (`src/engine/*`):** Pattern estimator (`estimator.js`), local blocklist (`blocklist.js`), custom pattern detector (`patternDetector.js`), scorer & NIST evaluator (`scoring.js`), warning/advice deduplicator (`recommendations.js`), and CSPRNG generator (`passphraseGenerator.js`).

### 2.2 User Characteristics
- **Everyday Users:** Testing whether a password or passphrase is safe without trusting third-party servers.
- **Security Educators & Hackathon Judges:** Demonstrating entropy collapse, common-password risk, and NIST SP 800-63B-4 compliance live in 1 click.
- **Keyboard & Screen-Reader Users:** Navigating via keyboard (`Tab`/`Enter`/`Space`) and polite ARIA live announcements.

### 2.3 Operating Environment
- Modern desktop and mobile browsers supporting ES2022 modules, Web Workers, Fetch API, Performance Resource Timing API, and Web Crypto API (`crypto.getRandomValues`).
- Static HTTPS hosting (e.g., GitHub Pages at `/Password-Strength-Analyzer/`) or local Vite dev/preview server.

### 2.4 Constraints
- **Zero Persistence:** No `localStorage`, `sessionStorage`, `IndexedDB`, cookies, or telemetry.
- **Zero External Password APIs:** All checks run offline/same-origin in memory.
- **No Raw Password Echoing:** Neither worker results, `patternBreakdown`, warnings, nor error objects may include raw password text or matched substrings (`token`).

---

## 3. Functional Requirements

### FR-01: Password Input & Preservation
- **FR-01.1:** Input field shall default to masked (`type="password"`) with an accessible Show/Hide toggle (`aria-pressed`) and Clear control.
- **FR-01.2:** Input shall accept at least **64+ characters**, leading/trailing whitespace, and full Unicode/emoji characters without trimming, lowercasing, or truncating before evaluation.
- **FR-01.3:** Empty input shall render a neutral state (`Ready to Analyze`) without displaying `"Very Weak"` or a numeric failure score.
- **FR-01.4:** A live length pill shall count **Unicode code points** (`[...password].length`) rather than UTF-16 code units.

### FR-02: Core Pattern-Aware Estimator (`src/engine/estimator.js`)
- **FR-02.1:** Initialize `@zxcvbn-ts/core`, `@zxcvbn-ts/language-common`, and `@zxcvbn-ts/language-en` dictionaries and adjacency graphs once at module load.
- **FR-02.2:** Bound synchronous `zxcvbn()` evaluation at **`MAX_ESTIMATOR_CODEPOINTS = 256`** Unicode code points (slicing cleanly on code-point boundaries so surrogate-pair emojis are never split) to prevent $O(n^2)$ DoS on oversized pastes, exposing `estimator.truncatedAt` (`256 | null`).
- **FR-02.3:** Return deterministic `score` (`0..4`), `guesses`, `guessesLog10`, `crackTimes` (all 4 attack scenarios: `onlineThrottled`, `onlineNoThrottling`, `offlineSlowHash`, `offlineFastHash`), `feedback`, and sanitized `sequence` metadata.
- **FR-02.4:** Strictly omit `token`, `i`, `j`, `matchedWord`, `subs`, `subDisplay`, `baseToken`, `regexMatch`, `year`, `month`, and `day` from `sequence` items.

### FR-03: Local Common-Password Blocklist (`src/engine/blocklist.js`)
- **FR-03.1:** Bundle SecLists `Passwords/Common-Credentials/10k-most-common.txt` locally at `public/data/common-passwords.txt` (10,001 lines, MIT license, SHA-256 documented).
- **FR-03.2:** Fetch the list **once** from same-origin respecting Vite's `import.meta.env.BASE_URL` and store exact + lowercased entries in in-memory `Set` structures.
- **FR-03.3:** Return `{ matched, matchType, unavailable? }` (`'exact'`, `'case-variant'`, or `null`).
- **FR-03.4:** If dataset loading fails, degrade gracefully (`matched: false`, `unavailable: true`) without crashing analysis.

### FR-04: Custom Pattern Detection (`src/engine/patternDetector.js`)
- **FR-04.1:** Detect QWERTY forward/reverse keyboard walks documented in `public/data/keyboard-patterns.json` (minimum 4 characters, verified synced via automated test).
- **FR-04.2:** Detect repeated identical code-point runs (`4+` in a row) using Unicode-aware regex `(.)\1{3,}/u` (including surrogate-pair emojis).
- **FR-04.3:** Detect ascending/descending sequential runs (`4+`) outside already-matched keyboard-walk spans so inputs like `qwertyabcd` flag both independently without double-flagging `1234567890`.
- **FR-04.4:** Emit at most one finding per pattern ID (`keyboard-walk`, `repeated-chars`, `sequential-run`, `single-char`).

### FR-05: Scoring, Entropy Comparison & NIST Evaluation (`src/engine/scoring.js`)
- **FR-05.1:** Map `zxcvbn` score `0..4` to display score `0, 25, 50, 75, 100`.
- **FR-05.2:** If `blocklist.matched` is true, cap the display score at **`15`**.
- **FR-05.3:** Map display scores to SRS category bands:
  - `0–19`: `Very Weak`
  - `20–39`: `Weak`
  - `40–59`: `Medium`
  - `60–79`: `Strong`
  - `80–100`: `Very Strong`
- **FR-05.4:** Compute `toEstimatedGuessBits(guesses)` as `log2(guesses)` labeled as model-estimated guess information (not Shannon entropy).
- **FR-05.5:** Compute contextual `composition` metrics (`length` in code points, `wordCount`, `hasLower`, `hasUpper`, `hasDigit`, `hasSymbol` via `/[^\p{L}\p{N}\s]/u`, `hasWhitespace`, `hasUnicode`, `charsetPoolSize`, `naiveEntropyBits`, `effectiveBits`, `overestimationBits`). Character classes shall be informational only and never penalized.
- **FR-05.6:** Evaluate `legacyAudit` (5 traditional rules: `8+`, lower, upper, digit, symbol) against modern strength to classify `mismatchType`: `'false-strong'`, `'false-weak'`, `'aligned-weak'`, `'aligned-strong'`, or `'moderate'`.
- **FR-05.7:** Evaluate `nist` compliance tiers per NIST SP 800-63B-4: `below-mfa-min` (`<8`), `mfa-only-length` (`8..14`), `single-factor-ready` (`15..63`), and `long-passphrase` (`64+`).

### FR-06: Deduplicated Warnings & Recommendations (`src/engine/recommendations.js`)
- **FR-06.1:** Deduplicate overlapping warnings across blocklist hits, custom findings, and `zxcvbn` feedback so users are not penalized repeatedly for the same weakness.
- **FR-06.2:** Filter out forced character-class composition suggestions; prioritize blocklist replacement, pattern avoidance, `15+` character passphrases, and password manager adoption.

### FR-07: Safe Structural Pattern X-Ray (`src/engine/analyze.js` & `src/ui/renderer.js`)
- **FR-07.1:** Build contiguous 0-based half-open `[start, end)` segment descriptors (`patternBreakdown`) summing to `composition.length`, appending `not-analyzed-tail` when truncated at `256`.
- **FR-07.2:** Render proportional bars and legend chips using safe structural labels only (`Common Passwords`, `l33t sub` count, `Keyboard Walk`, `Repeated Segment`, `Predictable Sequence`, `Unpredictable Segment`) with zero raw characters.

### FR-08: 100% Local CSPRNG Passphrase Generator (`src/engine/passphraseGenerator.js`)
- **FR-08.1:** Generate 4–8 word passphrases from the 7,776-word EFF Diceware list using `crypto.getRandomValues(new Uint32Array(1))` with strict rejection sampling (`limit = 0x100000000 - (0x100000000 % 7776)`) for zero modulo bias.
- **FR-08.2:** Fail closed (`throw Error('CSPRNG_UNAVAILABLE')`) if Web Crypto is unavailable; never fall back to `Math.random()`.
- **FR-08.3:** Allow 1-click **"Test in Analyzer"** and **"Copy"** in the UI without storing generated output.

### FR-09: Live Demo Scenarios & Concurrency (`src/ui/dashboard.js`, `src/main.js`, `src/workers/analyzer.worker.js`)
- **FR-09.1:** Provide 1-click preset pills (`P@ssw0rd1!`, `123456`, `qwertyuiop`, `correct horse battery staple coffee`) to demonstrate key scenarios immediately.
- **FR-09.2:** Execute `analyzePassword()` inside a module Web Worker (`analyzer.worker.js`), debounced (`120 ms`), ignoring stale responses (`requestId !== latestRequestId`).

---

## 4. Non-Functional Requirements

### NFR-01: Privacy & Zero-Leakage
- Static audit across `src/**/*.js` shall enforce zero references to `localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`, `console.log(`, or `https?://`.
- Footer Privacy Proof Strip (`renderPrivacyProof()`) shall inspect `performance.getEntriesByType('resource')` and verify `0` external origin network requests.

### NFR-02: Strict Content Security Policy & XSS Prevention
- `index.html` shall enforce `default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self'; script-src 'self'; worker-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'none';` with zero external font links.
- All dynamic text in `renderer.js` shall be inserted via `textContent` (never `innerHTML`).

### NFR-03: Accessibility (WCAG 2.2 Level AA)
- Interactive controls (`#toggle-visibility`, `#clear-btn`, demo pills, generator buttons) shall meet `min-width: 44px; min-height: 44px`.
- Body/muted text contrast shall meet `>= 4.5:1`; interactive control borders shall meet `>= 3:1`.
- Strength verdict changes shall be announced politely via `#a11y-status` (`aria-live="polite"`) without interrupting character entry.
- Strength shall never be communicated by color alone; `prefers-reduced-motion: reduce` shall be respected.

### NFR-04: Performance & Reliability
- Rapid typing must remain fluid via `120 ms` debounce, Web Worker isolation, and `256` code-point estimator bounding.
- Blocklist dataset failures must degrade gracefully with user notice (`unavailable: true`).

---

## 5. External Interface & Schema Contracts

### 5.1 Worker Protocol
- **Main → Worker:** `{ type: 'ANALYZE', requestId: number, password: string }`
- **Worker → Main (Success):** `{ type: 'RESULT', requestId: number, result: FinalResultObject }`
- **Worker → Main (Failure):** `{ type: 'ERROR', requestId: number, code: 'ANALYSIS_UNAVAILABLE' }`

### 5.2 Final Result Object (`analyzePassword(password)`)
Includes:
`score`, `category`, `estimator` (`score`, `guesses`, `guessesLog10`, `truncatedAt`), `crackTimes`, `blocklist` (`matched`, `matchType`, `unavailable`), `patterns`, `warnings`, `suggestions`, `guessBits`, `composition`, `legacyAudit`, `nist`, and `patternBreakdown`.

---

## 6. Verification & Traceability Matrix

| Requirement Group | Verification Method | Test Suite / Evidence |
|---|---|---|
| FR-01, FR-07, FR-09 | Vitest jsdom + Live Browser | `tests/integration.test.js`, browser walkthrough |
| FR-02 (`zxcvbn-ts`, 256 cap, token strip) | Vitest Unit Tests | `tests/estimator.test.js` (17 tests) |
| FR-03 (Blocklist, `BASE_URL`, fallback) | Vitest Unit Tests | `tests/blocklist.test.js` (10 tests) |
| FR-04 (Keyboard JSON sync, `/u` repeats, seq) | Vitest Unit Tests | `tests/patterns.test.js` (17 tests) |
| FR-05, FR-06 (Score map, cap, Legacy/NIST, advice) | Vitest Unit Tests | `tests/scoring.test.js` (44 tests) |
| FR-08 (CSPRNG rejection sampling, fail-closed) | Vitest Unit Tests | `tests/passphraseGenerator.test.js` (6 tests) |
| NFR-01, NFR-02, NFR-03 (Privacy, CSP, A11y, Worker) | Vitest Static Audit + Build + Live Browser | `tests/integration.test.js` (18 tests), `vite build`, DevTools |

**Total Automated Coverage:** **6 test files, 112 / 112 tests passing**.
