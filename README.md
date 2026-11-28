# Password Strength Analyzer

> **Industry-grade, 100% client-side password strength assessment tool**
> Built for Cyber Hackathon PS-01 by **Team White Devils**

[![CI — Test & Build](https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer/actions/workflows/ci.yml)
[![Deploy](https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer/actions/workflows/deploy.yml/badge.svg)](https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer/actions/workflows/deploy.yml)

---

## 🔐 What It Does

Analyses password strength **entirely in the browser** using pattern-aware intelligence — not naive character-class checklists. Powered by [`zxcvbn-ts`](https://github.com/zxcvbn-ts/zxcvbn) and aligned with [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html).

### Key Features

| Feature | Detail |
|---|---|
| **Old Rules vs. Modern NIST Comparison** | Exposes `"false-strong"` traps (`P@ssw0rd1!`) and `"false-weak"` rejections (`correct horse battery staple coffee`) side-by-side |
| **Naive vs. Pattern-Aware Entropy Check** | Visualizes brute-force charset math alongside real pattern-aware guess bits (`overestimationBits` delta) |
| **Safe Pattern X-Ray** | Masked proportional bar & legend showing structural segments (`dictionary`, `l33t`, `spatial`, `repeat`, `sequence`) with **zero raw characters leaked** |
| **1-Click Live Demo Scenarios** | Instant demo pills (`P@ssw0rd1!`, `123456`, `qwertyuiop`, `Long Passphrase`) + live Unicode code-point length tracker |
| **100% Local CSPRNG Passphrase Generator** | Web Crypto (`crypto.getRandomValues` + rejection sampling) over the 7,776-word EFF Diceware list |
| **Local common-password blocklist** | Top 10,000 from [SecLists](https://github.com/danielmiessler/SecLists) — zero API calls, `import.meta.env.BASE_URL` aware |
| **NIST SP 800-63B-4 Compliance** | Tracks `<8`, `8–14 MFA Min`, `15+ Single-Factor Ready`, and `64+ Long Passphrase` tiers without symbol penalties |
| **100% Privacy & Zero External Calls** | Strict CSP (`font-src 'self'`, `connect-src 'self'`), live `performance.getEntriesByType('resource')` proof strip, RAM-only Web Worker |
| **WCAG 2.2 AA Accessible** | Verified text/UI contrast, `>=44×44px` tap targets, polite `aria-live` status, and mobile-first layout |

---

## 🚀 Quick Start

### Prerequisites
- **Node.js** ≥ 18 and **npm** ≥ 9

### Setup & One-Command Run
```bash
git clone https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer.git
cd Password-Strength-Analyzer
./run.sh
```

### Development Commands
```bash
npm install          # Install dependencies
npm run dev          # Start dev server (hot reload)
npm test             # Run all 112 tests (Vitest)
npm run test:watch   # Watch mode
npm run build        # Production build → dist/
npm run preview      # Preview production build
```

---

## 🏗 Architecture

```
Password-Strength-Analyzer/
├── index.html                        # Semantic HTML + strict CSP + demo/generator UI
├── package.json                      # Dependencies & scripts
├── vite.config.js                    # Vite + Vitest + Worker config
├── run.sh                            # One-command launcher (install + open browser)
├── public/
│   └── data/
│       ├── common-passwords.txt      # Top 10K SecLists blocklist
│       └── keyboard-patterns.json    # Documented QWERTY patterns
├── src/
│   ├── main.js                       # Entry: Worker boot, debounce & stale-request guard
│   ├── engine/
│   │   ├── estimator.js              # zxcvbn-ts wrapper + 256 code-point DoS guard (Member 2)
│   │   ├── blocklist.js              # Local blocklist Set + BASE_URL support (Member 3)
│   │   ├── patternDetector.js        # Custom Unicode-safe pattern checks (Member 3)
│   │   ├── scoring.js                # 0–100 map, blocklist cap, Legacy vs NIST & entropy (Member 4)
│   │   ├── recommendations.js        # Deduplicated warnings + NIST advice (Member 4)
│   │   ├── passphraseGenerator.js    # Web Crypto EFF Diceware generator (Member 4/5)
│   │   └── analyze.js                # Integration hub & masked patternBreakdown (Member 5)
│   ├── workers/
│   │   └── analyzer.worker.js        # Off-main-thread Web Worker
│   ├── ui/
│   │   ├── dashboard.js              # Input controls, presets, generator & length pill (Member 1)
│   │   └── renderer.js               # Safe textContent DOM updates + privacy proof (Member 1)
│   └── styles/
│       └── main.css                  # WCAG 2.2 AA responsive dark-theme UI
├── tests/
│   ├── estimator.test.js             # Estimator + 256-cap + Unicode tests (17)
│   ├── blocklist.test.js             # Local blocklist lookup tests (10)
│   ├── patterns.test.js              # Custom pattern + emoji repeat tests (17)
│   ├── scoring.test.js               # Scoring, Legacy vs NIST & entropy tests (44)
│   ├── passphraseGenerator.test.js   # CSPRNG rejection-sampling & fail-closed tests (6)
│   └── integration.test.js           # Pipeline, Worker guard, DOM, CSP & privacy audit (18)
└── .github/
    └── workflows/
        ├── ci.yml                    # CI: test & build (Node 18/20/22)
        └── deploy.yml                # Auto-deploy to GitHub Pages
```

---

## 📊 Scoring Model

### Estimator → Display Score Mapping
| zxcvbn-ts Score | Display Score | Category |
|:-:|:-:|---|
| 0 | 0 | Very Weak |
| 1 | 25 | Weak |
| 2 | 50 | Medium |
| 3 | 75 | Strong |
| 4 | 100 | Very Strong |

### Category Bands
| Range | Category |
|:-:|---|
| 0–19 | Very Weak |
| 20–39 | Weak |
| 40–59 | Medium |
| 60–79 | Strong |
| 80–100 | Very Strong |

### Blocklist Penalty
When a password matches the Top-10K common password list, the display score is **capped at 15** (always "Very Weak").

---

## 🔒 Privacy Guarantees

- ✅ Zero external font or API requests (`font-src 'self'`, `connect-src 'self'`)
- ✅ Live Resource Proof Strip verifying `0 External Network Requests`
- ✅ Zero `localStorage` / `sessionStorage` / `IndexedDB` / cookie storage
- ✅ Zero `console.log(password)` anywhere in codebase
- ✅ Raw password and `zxcvbn` matched tokens never appear in worker results or Pattern X-Ray DOM
- ✅ Blocklist fetched once from same-origin (`data/common-passwords.txt`)

---

## 📋 Dataset Provenance

| Field | Value |
|---|---|
| **Source** | [danielmiessler/SecLists](https://github.com/danielmiessler/SecLists) |
| **Subset** | `Passwords/Common-Credentials/10k-most-common.txt` |
| **License** | MIT |
| **Retrieved** | 2026-11-28 |
| **Entries** | 10,001 lines |
| **SHA-256** | `68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce` |
| **Format** | UTF-8 text, one password per line |

---

## 🧪 Test Suite

| Test File | Module | Tests |
|---|---|:-:|
| `estimator.test.js` | Core zxcvbn-ts wrapper + 256 code-point bound | 17 |
| `blocklist.test.js` | Local blocklist lookup | 10 |
| `patterns.test.js` | Custom pattern & Unicode detection | 17 |
| `scoring.test.js` | Score mapping, Legacy vs NIST, entropy & advice | 44 |
| `passphraseGenerator.test.js` | CSPRNG rejection sampling & fail-closed behavior | 6 |
| `integration.test.js` | Pipeline, Worker controller, DOM, CSP & privacy audit | 18 |
| **Total** | | **112** |

---

## 👥 Team

| Member | Role | Key Files |
|---|---|---|
| **Member 1** | Frontend & UX Dashboard (WCAG 2.2 AA) | `index.html`, `ui/*`, `styles/*` |
| **Member 2** | Core Estimator (`zxcvbn-ts` + DoS guard) | `engine/estimator.js` |
| **Member 3** | Blocklist & Pattern Detection | `engine/blocklist.js`, `engine/patternDetector.js`, `public/data/*` |
| **Member 4** | Scoring, NIST Comparison & Generator | `engine/scoring.js`, `engine/recommendations.js`, `engine/passphraseGenerator.js` |
| **Member 5** | Team Lead, Integration & QA | `main.js`, `engine/analyze.js`, `workers/*`, `run.sh`, CI/CD |

---

## 📄 Documentation & License

- [Software Requirements Specification (SRS)](./SRS.md)
- [5-Member Implementation Plan & Architecture](./IMPLEMENTATION_PLAN.md)
- [MIT License](LICENSE) © 2026 Team White Devils
