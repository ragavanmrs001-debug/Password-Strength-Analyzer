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
| **Pattern-aware estimator** | Detects dictionary words, dates, keyboard walks, repetitions, and sequences |
| **Local common-password blocklist** | Top 10,000 from [SecLists](https://github.com/danielmiessler/SecLists) — zero API calls |
| **Custom pattern detection** | QWERTY keyboard walks, repeated chars, sequential runs |
| **0–100 display score** | Mapped from zxcvbn-ts 0–4, blocklist-capped at 15 |
| **4 attack-time scenarios** | Online throttled, online unthrottled, offline slow hash, offline fast hash |
| **NIST-aligned recommendations** | Encourages length & uniqueness over forced symbols |
| **100% privacy** | Zero network calls, zero storage, zero tracking |
| **Web Worker architecture** | UI never freezes, even on 100+ character inputs |
| **Responsive & accessible** | Mobile-first, keyboard navigable, screen-reader friendly |

---

## 🚀 Quick Start

### Prerequisites
- **Node.js** ≥ 18 and **npm** ≥ 9

### Setup
```bash
git clone https://github.com/ragavanmrs001-debug/Password-Strength-Analyzer.git
cd Password-Strength-Analyzer
npm install
```

### Development
```bash
npm run dev          # Start dev server (hot reload)
npm test             # Run all tests (Vitest)
npm run test:watch   # Watch mode
npm run build        # Production build → dist/
npm run preview      # Preview production build
```

---

## 🏗 Architecture

```
password-analyzer/
├── index.html                        # Semantic HTML entry point
├── package.json                      # Dependencies & scripts
├── vite.config.js                    # Vite + Vitest + Worker config
├── public/
│   └── data/
│       ├── common-passwords.txt      # Top 10K SecLists blocklist
│       └── keyboard-patterns.json    # Documented QWERTY patterns
├── src/
│   ├── main.js                       # Entry: Worker boot + debounce
│   ├── engine/
│   │   ├── estimator.js              # zxcvbn-ts wrapper (Member 2)
│   │   ├── blocklist.js              # Local blocklist Set (Member 3)
│   │   ├── patternDetector.js        # Custom pattern checks (Member 3)
│   │   ├── scoring.js                # 0–100 mapping + cap (Member 4)
│   │   ├── recommendations.js        # Warnings + advice (Member 4)
│   │   └── analyze.js                # Integration hub (Member 5)
│   ├── workers/
│   │   └── analyzer.worker.js        # Off-main-thread analysis
│   ├── ui/
│   │   ├── dashboard.js              # Input controls (Member 1)
│   │   └── renderer.js               # DOM updates (Member 1)
│   └── styles/
│       └── main.css                  # Dark-theme responsive UI
├── tests/
│   ├── estimator.test.js             # Estimator unit tests
│   ├── blocklist.test.js             # Blocklist unit tests
│   ├── patterns.test.js              # Pattern detection tests
│   ├── scoring.test.js               # Scoring & recommendations tests
│   └── integration.test.js           # End-to-end pipeline tests
├── .github/
│   └── workflows/
│       ├── ci.yml                    # CI: lint, test, build (Node 18/20/22)
│       └── deploy.yml                # Auto-deploy to GitHub Pages
└── .gitignore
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

- ✅ Zero network requests with the password
- ✅ Zero `localStorage` / `sessionStorage` / `IndexedDB` / cookie storage
- ✅ Zero `console.log(password)` anywhere in codebase
- ✅ Raw password never appears in the result object
- ✅ Content Security Policy (CSP) blocks all external connections
- ✅ Blocklist fetched once from same-origin (`/data/common-passwords.txt`)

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
| `estimator.test.js` | Core zxcvbn-ts wrapper | 14 |
| `blocklist.test.js` | Local blocklist lookup | 10 |
| `patterns.test.js` | Custom pattern detection | 14 |
| `scoring.test.js` | Score mapping + recommendations | 35 |
| `integration.test.js` | Pipeline, Worker controller, UI DOM & Privacy audit | 19 |
| **Total** | | **92** |

---

## 🛠 Technology Stack

| Layer | Technology |
|---|---|
| Build | [Vite](https://vite.dev/) 6 |
| Language | Vanilla JavaScript (ES2022) |
| Estimator | [@zxcvbn-ts/core](https://github.com/zxcvbn-ts/zxcvbn) 3.x |
| Testing | [Vitest](https://vitest.dev/) 3 + jsdom |
| CI/CD | GitHub Actions (Node 18/20/22) |
| Hosting | GitHub Pages (HTTPS) |
| Design | CSS Custom Properties, Mobile-first |

---

## 👥 Team

| Member | Role | Key Files |
|---|---|---|
| **Member 1** | Frontend & UX Dashboard | `index.html`, `ui/*`, `styles/*` |
| **Member 2** | Core Estimator (zxcvbn-ts) | `engine/estimator.js` |
| **Member 3** | Blocklist & Pattern Detection | `engine/blocklist.js`, `engine/patternDetector.js`, `public/data/*` |
| **Member 4** | Scoring & Recommendations | `engine/scoring.js`, `engine/recommendations.js` |
| **Member 5** | Team Lead, Integration & QA | `main.js`, `engine/analyze.js`, `workers/*`, CI/CD |

---

## 📄 License

[MIT](LICENSE) © 2026 Team White Devils

---

## 🏆 Hackathon Notes

- **Problem Statement:** PS-01 — Password Strength Analysis
- **Standards:** NIST SP 800-63B-4 aligned
- **Privacy:** 100% client-side, verifiable via browser DevTools (Network / Storage / Console)
- **Limitations:** Strength score is a model-based index, not a safety guarantee. No server-side verification.
