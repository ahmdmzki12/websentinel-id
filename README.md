<p align="center">
  <img src="docs/assets/readme-banner.svg" alt="WebSentinel ID — Defensive OSINT & Forensic Triage Workbench" width="100%" />
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-3B5BDB?style=flat-square" alt="MIT License" /></a>
  <img src="https://img.shields.io/badge/rust-edition%202024-141518?style=flat-square&logo=rust&logoColor=white" alt="Rust Edition 2024" />
  <img src="https://img.shields.io/badge/react-18%20%2B%20vite-141518?style=flat-square&logo=react&logoColor=7C9CFF" alt="React 18 + Vite" />
  <img src="https://img.shields.io/badge/postgres-%E2%89%A5%2014-141518?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL 14+" />
  <img src="https://img.shields.io/badge/storage-Cloudflare%20R2%20%2F%20S3-141518?style=flat-square&logo=cloudflare&logoColor=F38020" alt="Cloudflare R2 S3-Compatible" />
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/policy-passive%20OSINT%20only-18794E?style=flat-square" alt="Passive OSINT Only" /></a>
</p>

<p align="center">
  <strong>Defensive OSINT, passive forensic evidence collection, infrastructure clustering, and regulatory report packaging for investigating fraudulent or illegal websites in Indonesia.</strong>
</p>

<p align="center">
  <a href="#architecture">Architecture</a> ·
  <a href="#capabilities">Capabilities</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#cloudflare-r2--s3-storage">Cloudflare R2 Storage</a> ·
  <a href="docs/design-system.md">Design System</a> ·
  <a href="SECURITY.md">Security Policy</a>
</p>

---

> [!IMPORTANT]
> **Ethical Use & Defensive Security Scope**
> WebSentinel ID is built strictly for **defensive cybersecurity research and official regulatory reporting** (Komdigi `AduanKonten.id`, `AduanNomor.id`, OJK `Satgas PASTI`, and Gov-CSIRT / BSSN ID-SIRTII). It does **not** host, promote, or operate illegal websites. Collection is strictly **passive (`HTTP GET` on public pages)** with per-hop SSRF IP pinning, immutable `SHA-256` evidence digests, and mandatory **human-in-the-loop** verification prior to generating reports. See [SECURITY.md](SECURITY.md).

---

## Architecture

```mermaid
flowchart LR
  subgraph Discovery["Passive Discovery"]
    CT["CT Logs\n(crt.sh + CertStream WS)"]
    Search["Diffbot / Search API"]
    Feeds["URLhaus & OpenPhish"]
    Manual["Analyst Submit & CTA Mining"]
  end

  subgraph Pipeline["Rust Async Pipeline (Axum + Workers)"]
    Fetch["Dual-Profile HTTP GET\n(Desktop vs Mobile+GoogleRef)\n+ Headless Chromium"]
    Extract["Anti-Obfuscation Lexicon\n+ Cloaking & Institutional Check"]
    LLM["Grounded LLM Triage\n(OpenAI-Compatible)"]
    Cluster["Payment & Contact\nGraph Clustering"]
  end

  subgraph Storage["Persistence & Evidence"]
    PG[("PostgreSQL\nSQLx")]
    Broker[("Redis / Memory\nBroker")]
    R2[("Cloudflare R2 / S3\nImmutable Evidence")]
  end

  subgraph Workbench["Analyst Workbench (React + Vite)"]
    UI["Case-File UI\nDark & Light · ⌘K · J/K/A/R"]
    Export["PDF A4 / JSON / CSV\n7 Official & CSIRT Templates"]
  end

  Discovery --> Broker --> Fetch --> Extract --> LLM --> Cluster
  Fetch --> R2
  Extract --> PG
  Cluster --> PG
  PG --> UI --> Export
```

---

## Capabilities

| Module | What it does |
|---|---|
| **Multi-Source & Real-Time Discovery** | Polls `crt.sh` and listens to **CertStream WebSocket** CT logs in real time with a zero-I/O host prefilter (`LexiconEngine`, trailing digits, hyphen chains, risky TLDs, IDN homograph check, 100k local dedupe cache, and daily quota cap), alongside public threat feeds (`URLhaus`, `OpenPhish`), search adapters (`Diffbot`, `Serper`, `Brave`, `Google CSE`), outbound CTA link mining, and manual analyst submissions. |
| **Dual-Profile Cloaking Detector** | Passively compares **Desktop (direct)** vs **Mobile + Google Referer (`https://www.google.com/`)** responses per candidate. Flags `status_flip` (`403`/`404` vs `200`), cross-domain redirect divergence, SimHash Hamming jumps, and hidden threat reveals; automatically promotes the cloaked `mobile_google_ref` snapshot for LLM/screenshot evidence and supports 1-click re-probing (`POST /api/domains/{id}/cloaking-probe`). |
| **Institutional Subpath & CSIRT Mode** | Protects clean official root domains (`.go.id`, `.ac.id`, `.sch.id`, `.mil.id`, `.desa.id`, `.or.id`) via label-boundary allowlisting while bypassing auto-dismiss for injected subpaths or cloaked pages. Auto-recommends the **CSIRT Incident Notice** channel with explicit *do-not-block-root-domain* mitigation guidance. |
| **Deterministic Heuristics + Grounded LLM** | NFKC Unicode normalization, zero-width stripping, homoglyph/leetspeak folding, Aho-Corasick tiered lexicon gating (`0.0%` editorial false positive rate), deterministic bank/e-wallet/QRIS/contact extraction, and schema-validated OpenAI-compatible LLM triage with literal quote verification. |
| **Immutable Forensic Evidence** | Captures compressed headless Chromium screenshots (`<= 960px` JPEG) stored in **Cloudflare R2 / S3** or local disk, paired with `SHA-256` digests and a line-pinned **Raw HTML Inspector** linking each finding (and both Desktop/Mobile cloaking snapshots) directly to `Line #N` and DOM selectors. |
| **Network Clustering & Official Exports** | Interactive Cytoscape.js graph linking domains sharing public payment accounts or contacts, plus 1-click dossier packaging across **7 official Indonesian reporting & CSIRT templates** (`PDF A4`, `JSON`, `CSV`, and copy-ready blocks). |
| **Case-File Analyst Workbench** | Dual-theme (**Dark & Light**) React + TypeScript interface with `⌘K` Command Palette, master-detail keyboard triage (`J`/`K` navigate, `A` confirm, `R` reject), `Cloaking` & `Institusi teretas` directory filters, live `CertStream` status telemetry, and lazy-loaded routes. See [docs/design-system.md](docs/design-system.md). |

---

## Workspace Layout

| Path | Role |
|---|---|
| [`crates/core`](crates/core) | Domain models, IDNA/PSL canonicalization (`shared_hosts.yaml`), label-boundary allowlist, institutional suffix & subpath detection, state machine, score fusion `fuse()`, and `Redis` / `memory://` broker. |
| [`crates/db`](crates/db) | PostgreSQL SQLx migrations (including cloaking & CSIRT schema), YAML lexicon/allowlist/source seeders, and transactional repositories. |
| [`crates/discovery`](crates/discovery) | Adapters for `crt.sh`, **real-time CertStream WebSocket + host prefilter** (`certstream.rs`), `search_api`, `threat_feed`, and `link_mining`. |
| [`crates/fetcher`](crates/fetcher) | Passive `reqwest` + `rustls` multi-profile fetcher (`Desktop`, `Mobile`, `MobileGoogleRef`), per-hop SSRF guard + IP pinning, **Cloudflare R2 / S3 SigV4 `EvidenceStore`**, DNS/TLS/RDAP enrichment, and Chromium screenshot compression. |
| [`crates/extractors`](crates/extractors) | Anti-obfuscation normalizer, Aho-Corasick lexicon engine, HTML/CTA/SimHash parser, raw HTML line locator, entity validator, and heuristic scorer. |
| [`crates/llm`](crates/llm) | OpenAI-compatible client, prompt-injection hardening, JSON Schema validation, literal grounding, `text_sha256` cache, and daily USD budget cap. |
| [`crates/reporting`](crates/reporting) | 7 official reporting & CSIRT notification templates with A4 PDF (Chromium or built-in PDF 1.4 fallback), CSV, and JSON exporters. |
| [`crates/api`](crates/api) | REST + SSE server (`axum` 0.8), OpenAPI (`/api/openapi.json`), Argon2id cookie sessions + CSRF, `/healthz`, `/readyz`, `/metrics`, and `/api/domains/{id}/cloaking-probe`. |
| [`crates/worker`](crates/worker) | Role-based worker binary (`scheduler`, `fetch`, `analyze`, `recheck`, `report`, `all`), dynamic CertStream supervisor, dual-profile cloaking evaluator, and `eval_runner` calibration tool. |
| [`web`](web) | React 18 + Vite + TypeScript + Tailwind CSS v4 + Geist typography + Lucide icons + Recharts + Cytoscape.js. |
| [`config`](config) | External detection rules (`lexicon.id.yaml` with `term_b64` encoding + optional `lexicon.local.yaml` override, `banks.yaml`, `brands.yaml`, `allowlist.seed.yaml`, `shared_hosts.yaml`). |

---

## Quick Start

### Prerequisites

- **Rust** stable toolchain (Edition 2024, Rust `>= 1.85`)
- **Node.js `>= 20`** & **pnpm**
- **PostgreSQL `>= 14`** (local, Docker, or hosted such as Neon)
- **Redis `>= 7`** *(optional for local dev — use `REDIS_URL=memory://` for embedded single-process mode)*
- **Google Chrome / Chromium** *(optional, for web screenshots and Chromium PDF rendering)*

### 1. Configure Environment

Copy [`.env.example`](.env.example) to `.env` and fill in your credentials:

```env
DATABASE_URL=postgres://postgres:postgres@localhost:5432/websentinel
REDIS_URL=memory://

SESSION_SECRET=replace-with-random-secret-at-least-32-chars
COOKIE_SECURE=false
SEED_ADMIN_EMAIL=admin@websentinel.id
SEED_ADMIN_PASSWORD=ReplaceWithStrongPassword123!

# Any OpenAI-compatible provider (OpenAI, OpenRouter, Gemini OAI, DeepSeek, Ollama)
API_BASE_URL=https://api.openai.com/v1
API_KEY=your-api-key
MODEL=gpt-4o-mini

# Optional screenshot capture
CHROMIUM_BIN="C:/Program Files/Google/Chrome/Application/chrome.exe"

# Optional Real-Time CertStream Discovery (opt-in via Admin Console -> CertStream Realtime)
CERTSTREAM_WS_URL=wss://certstream.calidog.io
CT_MIN_SCORE=2
CT_STREAM_DAILY_QUOTA=2000
```

### 2. Run Backend & Frontend

```bash
# Terminal 1 — migrations, seeding, API & embedded worker (when REDIS_URL=memory://)
cargo run --bin websentinel-api

# Terminal 2 — Vite dev server (http://localhost:5173)
cd web
pnpm install
pnpm dev
```

### 3. Docker Compose & Offline Replay

```bash
# Full stack (PostgreSQL + Redis + Chromium + API + Worker + Web)
docker compose up --build
```

For deterministic offline demos (`REPLAY_MODE=1`) using sanitized base64-encoded local fixtures without external network or LLM calls:

```powershell
./scripts/demo.ps1
```

---

## Cloudflare R2 / S3 Storage

To keep local VPS disk usage minimal, screenshots (or all evidence objects) can be offloaded directly to **Cloudflare R2** or any S3-compatible object store using built-in AWS Signature V4 signing (`crates/fetcher/src/storage.rs`):

```env
S3_ENDPOINT=https://<ACCOUNT_ID>.r2.cloudflarestorage.com
S3_BUCKET=your-bucket-name
S3_REGION=auto
S3_KEY=your-r2-access-key-id
S3_SECRET=your-r2-secret-access-key
S3_PUBLIC_URL=https://your-custom-domain.example   # optional
S3_SCREENSHOTS_ONLY=true                           # false = also store raw HTML in R2
```

When configured, new screenshots upload straight to R2 without writing local copies, while reads automatically fall back to `./evidence` for previously captured local snapshots.

---

## Testing & Calibration

```bash
# Rust workspace unit & integration tests
cargo test --workspace

# Frontend typecheck & production bundle
cd web && pnpm build

# Generate local synthetic evaluation set (git-ignored) & run eval_runner
node eval/generate_dataset.mjs
cargo run --bin eval_runner -- eval/dataset.jsonl test
```

Latest test-split evaluation ([`eval/report.md`](eval/report.md), 105 held-out samples):

| Metric | Result |
|---|---|
| `likely` verdict precision | **100.0%** (`50 TP / 0 FP`) |
| Target-category recall | **100.0%** (`50 / 50`) |
| Hard-negative false positive rate (news/educational) | **0.0%** (`0 / 35`) |

---

## Ringkasan Bahasa Indonesia

**WebSentinel ID** adalah platform *defensive OSINT* dan triase forensik pasif untuk membantu analis memverifikasi bukti situs diduga ilegal (`SHA-256`, tangkapan layar terkompresi di Cloudflare R2, inspektor HTML mentah per baris), memantau sertifikat TLS secara *real-time* lewat **CertStream** (`prefilter` hemat kuota), mendeteksi teknik **cloaking** (*Desktop* vs *Mobile + Google Referer*), membedakan **injeksi subpath pada domain institusi resmi** (`.go.id`, `.ac.id`, `.sch.id`, `.mil.id`, `.desa.id`, `.or.id`) untuk pelaporan **CSIRT** tanpa memblokir *root domain*, memetakan klaster pembayaran/kontak publik, serta menyusun paket laporan resmi ke kanal otoritas Indonesia (`AduanKonten.id`, `AduanNomor.id`, `Satgas PASTI OJK`, dan **Gov-CSIRT / ID-SIRTII BSSN**).

---

## License

Released under the [MIT License](LICENSE) — Copyright © 2026 `ahmdmzki12`.
