# Implementation Plan & 5-Member Architecture Guide
## Password Strength Analyzer — Cyber Hackathon | PS-01 | Authentication Security

- **Version:** 2.0 (End-to-End Hackathon Production Architecture)
- **Team:** White Devils (5 Members)
- **Repository:** `https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer`

---

## 1. Executive Summary & Technical Decisions

| Dimension | Agreed Implementation |
|---|---|
| **Application Type** | 100% client-side web app; no accounts, no password vault, zero server APIs |
| **Tooling** | Vite 6 + Vanilla JS (ES2022) + Vitest 3 + jsdom + GitHub Actions CI/CD |
| **Core Estimator** | `@zxcvbn-ts/core`, `@zxcvbn-ts/language-common`, `@zxcvbn-ts/language-en` (bounded at 256 code points) |
| **Local Dataset** | SecLists `10k-most-common.txt` (`public/data/common-passwords.txt`) + documented `keyboard-patterns.json` |
| **Execution Model** | Off-main-thread ES Module Web Worker (`analyzer.worker.js`) with `120 ms` debounce & `requestId` guard |
| **Scoring & NIST Lens** | `0–4 → 0/25/50/75/100` (blocklist cap at `15`); Legacy Complexity vs. NIST SP 800-63B-4 comparison + Entropy Collapse visualization |
| **Remediation** | Local Web Crypto CSPRNG passphrase generator over 7,776 EFF Diceware words (rejection sampling, fail-closed) |
| **Privacy & Security** | Strict CSP (`font-src 'self'`, `connect-src 'self'`), zero storage/logging/external calls, `textContent`-only DOM |
| **Verification** | 112 automated Vitest tests across 6 suites + CI (Node 18/20/22) + live browser/mobile/a11y audit |

---

## 2. System Architecture & Data Flow

```text
User Input / Demo Preset / CSPRNG Generator
   │
   ▼  (untrimmed, raw Unicode code points)
src/ui/dashboard.js ──▶ src/main.js (120ms debounce + latestRequestId guard)
                            │
                            ▼  postMessage({ type: 'ANALYZE', requestId, password })
                     src/workers/analyzer.worker.js
                            │
                            ▼
                     src/engine/analyze.js
                      ├──▶ estimator.js        (zxcvbn-ts, max 256 code points, zero token leak)
                      ├──▶ blocklist.js        (SecLists 10K in Set, BASE_URL-safe, graceful fallback)
                      ├──▶ patternDetector.js  (QWERTY walks, /u emoji repeats, decoupled sequences)
                      ├──▶ scoring.js          (0-100 map, cap 15, entropy delta, Legacy vs NIST)
                      └──▶ recommendations.js  (deduplicated warnings & NIST-aligned suggestions)
                            │
                            ▼  postMessage({ type: 'RESULT', requestId, result })
                     src/ui/renderer.js (textContent DOM + Masked X-Ray + Privacy Proof Strip)
```

---

## 3. Master Repository Structure

```text
Password-Strength-Analyzer/
├── index.html                        # Semantic HTML + strict CSP + demo/generator UI
├── package.json                      # Dependencies & npm scripts
├── vite.config.js                    # Vite + Vitest + GitHub Pages base config
├── run.sh                            # One-command local launcher (install + open browser)
├── SRS.md                            # Software Requirements Specification
├── IMPLEMENTATION_PLAN.md            # This architecture & team execution plan
├── README.md                         # Project documentation & setup
├── LICENSE                           # MIT License
├── .gitignore
├── .github/
│   └── workflows/
│       ├── ci.yml                    # Automated test & build (Node 18, 20, 22)
│       └── deploy.yml                # Automated GitHub Pages HTTPS deployment
├── public/
│   └── data/
│       ├── common-passwords.txt      # SecLists Top-10,000 (10,001 lines, MIT)
│       └── keyboard-patterns.json    # Documented QWERTY keyboard walks
├── src/
│   ├── main.js                       # Worker bootstrap & createAnalysisController
│   ├── ui/
│   │   ├── dashboard.js              # Input, show/hide, clear, presets, length pill, generator UI
│   │   └── renderer.js               # Safe textContent rendering, X-Ray, Privacy Proof Strip
│   ├── engine/
│   │   ├── estimator.js              # zxcvbn-ts wrapper + 256 code-point DoS guard
│   │   ├── blocklist.js              # Same-origin Set lookup + offline fallback
│   │   ├── patternDetector.js        # Custom Unicode-safe pattern detection
│   │   ├── scoring.js                # Display score, entropy math, Legacy & NIST evaluation
│   │   ├── recommendations.js        # Topic-deduplicated warnings & practical advice
│   │   ├── passphraseGenerator.js    # Web Crypto CSPRNG EFF Diceware generator
│   │   └── analyze.js                # Pipeline orchestrator & masked patternBreakdown
│   ├── workers/
│   │   └── analyzer.worker.js        # Background Web Worker boundary
│   └── styles/
│       └── main.css                  # WCAG 2.2 AA dark-theme CSS tokens & responsive grid
└── tests/
    ├── estimator.test.js             # 17 tests
    ├── blocklist.test.js             # 10 tests
    ├── patterns.test.js              # 17 tests
    ├── scoring.test.js               # 44 tests
    ├── passphraseGenerator.test.js   # 6 tests
    └── integration.test.js           # 18 tests (pipeline, worker guard, DOM, CSP, static privacy)
```

---

## 4. 5-Member Ownership & Merge Sequence

| Member | Branch | Owned Files | Key Deliverables |
|---|---|---|---|
| **Member 5 (Lead)** | `feature/member5-integration` | `package.json`, `vite.config.js`, `run.sh`, `.github/*`, `src/main.js`, `src/engine/analyze.js`, `src/workers/analyzer.worker.js`, `tests/integration.test.js`, docs | Shared scaffold, CI/CD, Web Worker orchestration, stale-request protection, privacy/CSP audits |
| **Member 2** | `feature/member2-estimator` | `src/engine/estimator.js`, `tests/estimator.test.js` | `zxcvbn-ts` init, 256 code-point DoS bound, token-free `sequence` metadata |
| **Member 3** | `feature/member3-dataset` | `public/data/*`, `src/engine/blocklist.js`, `src/engine/patternDetector.js`, `tests/blocklist.test.js`, `tests/patterns.test.js` | SecLists 10K dataset + provenance, `BASE_URL` fetch, Unicode `/u` repeats, decoupled sequences |
| **Member 4** | `feature/member4-scoring` | `src/engine/scoring.js`, `src/engine/recommendations.js`, `src/engine/passphraseGenerator.js`, `tests/scoring.test.js`, `tests/passphraseGenerator.test.js` | `0–100` score + `15` cap, entropy comparison, Legacy vs NIST lens, CSPRNG generator |
| **Member 1** | `feature/member1-dashboard` | `index.html`, `src/ui/dashboard.js`, `src/ui/renderer.js`, `src/styles/main.css` | WCAG 2.2 AA UI, demo pills, dual entropy bars, Masked X-Ray, Privacy Proof Strip |

**Strict PR Merge Order:**
1. Member 5 scaffold (`main` protected) → 2. Member 2 (`estimator`) → 3. Member 3 (`dataset/patterns`) → 4. Member 4 (`scoring/advice/generator`) → 5. Member 1 (`dashboard`) → 6. Member 5 (`integration/worker/QA`).

---

## 5. Implementation Phases Executed

- **Phase 1 — Foundation & CI/CD:** Created Vite vanilla ES module setup, GitHub Actions test/build matrix (Node 18/20/22), Pages auto-deploy workflow, and `run.sh`.
- **Phase 2 — Core Engine & Safety Guards:** Implemented `zxcvbn-ts` estimator with 256 code-point DoS protection, local SecLists 10K Set lookup with `BASE_URL` subpath support and offline fallback, and Unicode-safe pattern detector synced with `keyboard-patterns.json`.
- **Phase 3 — Scoring, NIST Alignment & CSPRNG:** Built `0–100` display mapping + `15` cap, naive-vs-effective entropy comparison, Legacy Regex (`false-strong`/`false-weak`) vs. NIST SP 800-63B-4 evaluation, topic-deduplicated warnings, and bias-free Diceware generator.
- **Phase 4 — WCAG 2.2 AA Dashboard & Storytelling UX:** Removed external Google Fonts, tightened CSP (`font-src 'self'`, `img-src 'self' data:`), fixed all contrast/tap-target (`>=44px`) ratios, added 4 one-click demo pills, masked `patternBreakdown` X-Ray bar, polite `aria-live` status, and live Privacy Proof Strip.
- **Phase 5 — End-to-End Verification:** Verified **112 / 112 Vitest tests**, clean `vite build`, zero Vite dev warnings, and full 5-scene live browser walkthrough (`0` console errors, `0` external network requests).

---

## 6. Hackathon Live Demo Runbook (2 Minutes)

1. **Neutral State:** Show clean `Ready to Analyze` state + `"100% Local · RAM Only · Zero Tracking"`.
2. **Scene 1 (`P@ssw0rd1!`):** Click **Trap `P@ssw0rd1!`** → passes **5/5** legacy rules yet collapses **−51.2 bits** (`25 / 100 Weak`, `False Sense of Security`) with masked X-Ray (`Common Passwords (2 l33t sub)`).
3. **Scene 2 (`123456`):** Click **Leak `123456`** → instant local SecLists 10K hit (`0 / 100 Very Weak`, capped at `15`).
4. **Scene 3 (`qwertyuiop`):** Click **Walk `qwertyuiop`** → triggers keyboard-walk finding & X-Ray.
5. **Scene 4 (`correct horse battery staple coffee`):** Click **NIST Long Passphrase** → rejected by legacy regex (`2/5`), awarded **`100 / 100 Very Strong`** (`Unfairly Rejected by Legacy Rules`, NIST `15+` met).
6. **Scene 5 (Live Remediation & Proof):** Generate a 5-word CSPRNG passphrase → click **Test in Analyzer** (`100 / 100 Very Strong`) → point to **`0 External Network Requests · 0 Storage APIs · RAM-Only Web Worker`**.
