# ThreatMap Lite — Cyber Threat Intelligence Analysis Platform

[![CI](https://github.com/ashhal-kaleem/ThreatMap/actions/workflows/ci.yml/badge.svg)](https://github.com/ashhal-kaleem/ThreatMap/actions/workflows/ci.yml)

ThreatMap Lite analyzes PDF threat-intelligence reports in a local web
application. It extracts and normalizes indicators of compromise (IOCs),
detects attacker-behavior sentences, maps confident matches to a curated set
of MITRE ATT&CK techniques, abstains when the semantic match is weak, and
shows deterministic ATT&CK mitigations for mapped techniques.

**Version:** 1.2.0 · **Type:** Semester MVP · **License:** MIT

> ThreatMap Lite is a local, single-analyst tool. It deliberately has no
> authentication or API-key setup. Do not expose it to an untrusted network
> without adding authentication and tenant authorization first.

## What it does

- **PDF ingestion:** validates the `%PDF-` header and configured size limit
  (50 MB by default), sanitizes filenames, and extracts page text with
  PyMuPDF in an isolated subprocess with a 120-second timeout.
- **IOC intelligence:** extracts, refangs, normalizes, and deduplicates
  IPv4 addresses, domains, URLs, MD5, SHA-1, SHA-256, and CVE identifiers,
  retaining the source page and evidence snippet for each indicator.
- **Asynchronous report pipeline:** upload returns immediately with
  `processing`; the frontend polls report status while extraction and IOC
  persistence run in the background.
- **Behavior detection:** spaCy (`en_core_web_sm`) sentence segmentation and
  linguistic/security filtering select likely attacker-action sentences and
  reject defensive advice, references, and report boilerplate.
- **ATT&CK mapping:** `sentence-transformers/all-MiniLM-L6-v2` embeddings and
  cosine similarity compare behavior sentences with **39 curated ATT&CK
  techniques**. Matches below the default **0.40** similarity threshold are
  shown as abstentions instead of forced mappings.
- **Mitigations:** mapped techniques are joined deterministically to local
  ATT&CK mitigation data (**32 mitigations**, **126 technique–mitigation
  links**); no LLM generates the recommendations.
- **Analyst UI:** React/Vite interface for upload, IOC filtering/search and
  evidence inspection, ATT&CK mappings/abstentions, report history, settings,
  and demo data when explicitly enabled.
- **Evaluation:** separate IOC and behavior-mapping evaluation data/results,
  with provenance and closed-world limitations documented below.

## How an upload flows through the system

1. The UI posts the PDF to `POST /reports/upload`.
2. The backend validates and stores it, creates a report record, and starts
   page extraction plus IOC extraction in a background task.
3. The UI polls `GET /reports/{id}/status`, then loads
   `GET /reports/{id}/results`.
4. The UI also posts the same PDF to `POST /reports/behavior-analysis`.
   A behavior-mapping failure is reported in the browser console and does not
   block the IOC results.
5. Behavior mappings returned for that upload are cached in browser
   `localStorage` under the report ID. They are not currently persisted by
   the behavior endpoint in the backend database, so clearing browser storage
   or opening the report in another browser can leave the mapping tab empty
   until the PDF is analyzed again.

## Team ownership

| Member | Focus | Main responsibilities |
|---|---|---|
| **Ashhal Kaleem (2024-CE-63)** | PDF & IOC intelligence | PDF validation/extraction, IOC regexes, refanging/normalization, evidence, IOC evaluation, upload/IOC UI |
| **Raheen Zahra (2024-CE-110)** | Behavior detection & ATT&CK mapping | spaCy behavior filtering, MiniLM semantic mapping, abstention, curated ATT&CK data, mitigations, mapping UI/evaluation |
| **Aqsa Asghar (2024-CE-80)** | Database, pipeline & integration | SQLAlchemy models, report pipeline/management, integration of IOC and behavior flows, application wiring |

## Repository structure

```text
ThreatMap/
├── .github/workflows/ci.yml       # Backend + frontend CI
├── .vscode/                       # Shared VS Code debug/task/extension config
├── backend/
│   ├── app/
│   │   ├── config.py              # Environment-backed runtime settings
│   │   ├── database.py            # SQLAlchemy engine/session (SQLite default)
│   │   ├── main.py                # FastAPI entrypoint, CORS, rate limiting
│   │   ├── security.py            # Per-IP sliding-window rate limits
│   │   ├── models/db_models.py    # Report, page, IOC, behavior/mapping models
│   │   ├── routers/
│   │   │   ├── reports.py         # Upload, status, IOCs, results, history
│   │   │   └── behavior.py        # Behavior analysis endpoint
│   │   ├── schemas/schemas.py     # Pydantic response schemas
│   │   └── services/
│   │       ├── pdf_service.py     # PDF validation and subprocess orchestration
│   │       ├── pdf_worker.py      # Isolated PyMuPDF worker
│   │       ├── ioc_service.py     # IOC extraction/refanging/normalization
│   │       ├── behavior_service.py
│   │       ├── mapping_service.py
│   │       ├── analysis_service.py
│   │       ├── recommendation_service.py
│   │       └── retention.py       # Expired-upload purge
│   ├── attck/                     # Curated techniques/mitigations + loader
│   ├── requirements.txt           # Runtime dependencies + spaCy model
│   ├── requirements-dev.txt       # Runtime + pytest dependencies
│   └── uploads/                   # Local uploaded PDFs (contents ignored)
├── frontend/
│   ├── src/
│   │   ├── App.jsx                # Application shell and views
│   │   ├── components/            # Upload, IOC, mapping, history, settings UI
│   │   ├── lib/                   # API client, IOC helpers, report mapper
│   │   ├── data/reportsData.js    # Explicit demo-mode data only
│   │   └── __tests__/             # Vitest tests
│   ├── package.json               # React 18 + Vite scripts/dependencies
│   └── vite.config.js             # Dev server, proxy, Vitest environment
├── eval/                          # IOC/mapping datasets, scripts, results
├── scripts/                       # ATT&CK/labeling data-preparation helpers
├── tests/                         # Backend pytest suite
├── architecture.md                # Design notes
├── prd.md                         # Product requirements
├── phases.md                      # Project phase plan
├── design.md                      # UI design notes
└── rules.md                       # Project rules
```

## Quick start

### Prerequisites

- Python **3.12** (the CI version; 3.11+ may work but is not the tested CI
  baseline)
- Node.js **22** (the CI version) and npm
- Git
- Internet access for the first dependency/model download

### 1. Clone

```bash
git clone https://github.com/ashhal-kaleem/ThreatMap.git
cd ThreatMap
```

### 2. Backend

```bash
python -m venv venv

# Windows (PowerShell)
.\venv\Scripts\Activate.ps1

# Linux / macOS
source venv/bin/activate

pip install -r backend/requirements-dev.txt
uvicorn backend.app.main:app --reload --port 8000
```

Use `backend/requirements.txt` instead of `requirements-dev.txt` when test
dependencies are not needed. The pinned spaCy English model is included in
the requirements. The first behavior-mapping request downloads
`sentence-transformers/all-MiniLM-L6-v2` into the local Hugging Face cache;
later requests reuse it.

Backend URLs:

- Health: <http://127.0.0.1:8000/health>
- OpenAPI docs: <http://127.0.0.1:8000/docs>

By default the backend creates a local SQLite database at
`backend/threatmap.db` and stores uploads under `backend/uploads/`. Tables
are created with SQLAlchemy `create_all`; there is no Alembic migration
workflow in the current code.

### 3. Frontend

In a second terminal:

```bash
cd frontend
npm ci
npm run dev
```

Open <http://localhost:5173>. In local development, Vite proxies `/reports`
and `/health` to `http://127.0.0.1:8000`.

## Configuration

Copy the examples only when you need to override defaults:

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

### Backend (`backend/.env`)

| Variable | Default | Purpose |
|---|---:|---|
| `DATABASE_URL` | SQLite file | Optional SQLAlchemy database URL, e.g. PostgreSQL via `postgresql+psycopg://...` |
| `MAX_UPLOAD_SIZE_MB` | `50` | Maximum accepted PDF size; reported by `/health` |
| `CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` | Comma-separated browser origins |
| `RATE_LIMIT_PER_MINUTE` | `120` | General per-IP request limit; `0` disables |
| `UPLOAD_RATE_LIMIT_PER_MINUTE` | `10` | Stricter limit for report/behavior uploads; `0` disables |
| `UPLOAD_RETENTION_DAYS` | `14` | Days before stored PDFs are purged; `0` disables |

`backend/.env.example` also contains a `GEMINI_API_KEY` placeholder and an
`ENVIRONMENT` value for planned/legacy configuration. The current backend
does not call Gemini, and dynamic AI-summary generation is not implemented;
the AI summary view only displays analysis already present in demo/report
data.

### Frontend (`frontend/.env`)

| Variable | Default | Purpose |
|---|---|---|
| `VITE_API_BASE_URL` | empty | API base for deployed builds; empty uses the Vite proxy |
| `VITE_DEV_PROXY_TARGET` | `http://127.0.0.1:8000` | Backend target for the dev proxy |
| `VITE_DEV_PORT` | `5173` | Vite dev-server port |
| `VITE_MAX_UPLOAD_MB` | `50` | Fallback upload limit until `/health` responds |
| `VITE_IOC_PAGE_SIZE` | `25` | IOC table page size |
| `VITE_DEMO_MODE` | `false` | Show bundled demo reports only when set to `true` |

## VS Code debugging

The repository includes shared `.vscode/launch.json`, `.vscode/tasks.json`,
and `.vscode/extensions.json` files. Personal VS Code settings remain ignored.

Available launch configurations:

- **Backend: FastAPI**
- **Frontend: Chrome**
- **Frontend: Edge**
- **Backend: pytest**
- **Frontend: Vitest**
- **Full Stack: Backend + Frontend**

Install the recommended Python, Python Debugger, and ESLint extensions, install
the backend/frontend dependencies, then choose a configuration in Run and
Debug.

## Tests and CI

Backend:

```bash
python -m pytest -q
```

Current verified backend count: **140 tests**, including a real MiniLM
mapping test. The first run can take longer while the model downloads.

Frontend:

```bash
cd frontend
npm run lint
npm test
npm run build
```

Current verified frontend count: **16 tests**. GitHub Actions runs backend
tests and frontend lint/test/build on pushes to `main`, pull requests, and
manual dispatch.

## API endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/health` | `{ "status": "ok", "service": "threatmap-lite-backend", "version": "1.2.0", "max_upload_mb": 50 }` |
| `POST` | `/reports/upload` | Validate/store a PDF and start asynchronous IOC processing; returns `201` with `report_id` and `status` |
| `POST` | `/reports/behavior-analysis` | Extract behavior sentences and return ATT&CK mappings/abstentions with mitigations |
| `GET` | `/reports/{id}/status` | Poll processing status: `processing`, `complete`, or `failed` |
| `GET` | `/reports/{id}/iocs` | List persisted IOCs with type, value, source page, and evidence |
| `GET` | `/reports/{id}/results` | Report metadata, IOC list, and IOC summary counts |
| `GET` | `/reports` | List reports with page and IOC counts |
| `DELETE` | `/reports/{id}` | Delete the report, cascaded database rows, and stored PDF |

Example behavior-analysis response shape:

```json
{
  "file_name": "report.pdf",
  "page_count": 12,
  "behavior_count": 8,
  "mapped_count": 5,
  "abstained_count": 3,
  "threshold": 0.4,
  "mappings": [
    {
      "sentence": "Attackers dumped credentials from LSASS memory.",
      "source_page": 4,
      "technique_id": "T1003.001",
      "technique_name": "LSASS Memory",
      "similarity": 0.62,
      "confidence_ok": true,
      "abstained": false,
      "recommendations": [
        {
          "mitigation_id": "M1025",
          "name": "Privileged Process Integrity",
          "description": "Defend highly privileged processes from tampering or compromise.",
          "usage_description": "Enable Protected Process Light for LSA where supported."
        }
      ]
    }
  ]
}
```

## Security and operational notes

- **No authentication by design:** suitable only for a trusted local machine
  or private single-analyst environment.
- **Upload validation:** magic-byte and size checks run before processing;
  behavior uploads are read in chunks and rejected as soon as the configured
  limit is exceeded.
- **Rate limiting:** in-memory per-IP sliding windows protect general API and
  upload endpoints. This is adequate for one process, not a distributed
  deployment.
- **Retention:** stored PDFs older than the retention period are purged at
  startup and after uploads; report and IOC database rows remain.
- **Demo data:** bundled reports appear only with `VITE_DEMO_MODE=true`;
  otherwise a backend outage produces an empty/error state.
- **Model downloads:** spaCy's model is pinned in requirements; MiniLM is
  downloaded on first behavior-mapping use and cached locally.
- **Deployment:** Docker, database migrations, and a production deployment
  configuration are not included yet.

---

## IOC extraction rules & Normalization Standards

The `ioc_service.py` module applies deterministic regular expressions and post-extraction normalization filters:

1. **Defanging Refanging:**
   - Obfuscated dots: `[.]`, `(.)`, `{.}` → `.`
   - Obfuscated schemes: `hxxp://`, `hxxps://`, `hXXp://` → `http://`, `https://`
   - Spaced/bracketed dots: ` [.] `, `[dot]` → `.`
2. **Supported IOC Types:**
   - **IPv4:** Standard 4-octet addresses (`0.0.0.0`–`255.255.255.255`). Reserved/private ranges (RFC 1918, RFC 5737 documentation, loopback, broadcast) are strictly filtered out unless labeled.
   - **Domain:** Fully qualified domain names matching IANA TLDs. Excludes common file extension artifacts (`.php`, `.txt`, `.py`, `.json`, `.exe`) and documentation domains.
   - **URL:** HTTP and HTTPS URLs with refanging. Line reconstruction handles advisory line-wraps across breaks. Excludes standard defensive/reference authorities (`cisa.gov`, `mitre.org`, `github.com/cisa`) unless explicitly listed in threat drops.
   - **MD5:** Exactly 32 hexadecimal characters (`[a-fA-F0-9]{32}`).
   - **SHA-1:** Exactly 40 hexadecimal characters (`[a-fA-F0-9]{40}`).
   - **SHA-256:** Exactly 64 hexadecimal characters (`[a-fA-F0-9]{64}`).
   - **CVE:** Common Vulnerabilities and Exposures format (`CVE-\d{4}-\d{4,7}`).
3. **Canonical Normalization:**
   - Hashes and domain names are normalized to lowercase.
   - URLs preserve path casing but refang scheme and lowercase hostnames.
   - Deduplication is performed per report so identical indicators cited across multiple pages are tracked with their primary or distinct page citations.

---

## Known IOC boundary limitations & Edge Cases

1. **Advisory Editorial Typos (e.g., Maui 31-character MD5):**
   - In CISA AA22-187A Page 3 Table 1, the value `fda3a19afa85912f6dc8452675245d6` is listed under "MD5 Hash". However, it contains exactly **31 hexadecimal characters** (one digit missing).
   - *Behavior:* Strict format validation rejects this value. Relaxing the regex to 31 characters would induce false positives across random git commit hashes and hex fragments. This candidate is preserved in the review queue as `uncertain`.
2. **TLD vs. File Extension Collisions (e.g., `.sh` on Surge.sh):**
   - The indicator `http://tangible-drink.surge.sh/configx.txt` in CISA AA24-016A Page 8 is a valid adversary configuration URL.
   - *Limitation:* Extractor filters file extensions (such as `.sh` shell scripts) to eliminate reconnaissance artifacts like `install.sh`. Because the hostname ends in `.sh`, standard domain validation flags the TLD as a script extension.
3. **Dual-Use Open Source Repositories on GitHub:**
   - Indicators such as `https://github.com/alexantr/filemanager` and `https://github.com/prasathmani/tinyfilemanager` are listed in CISA AA24-016A as dropped file managers.
   - *Limitation:* Platform-hosted URLs present an ontological ambiguity between legitimate third-party open-source code and malicious infrastructure. These are preserved as `uncertain`.
4. **Scanned & Image-Only PDFs:**
   - ThreatMap Lite processes native text-based PDFs via PyMuPDF. Scanned PDFs without OCR text layers raise a structured `ValueError: Document contains no extractable text`.

5. **Abused Public Services (file sharing, tunnelling, scanning, email):**
   - Reports often name services the actors abused, e.g. `ufile[.]io`, `sendspace[.]com`, `ngrok[.]io`, `Shodan[.]io`, `rambler[.]ru`. The service apex is not adversary infrastructure.
   - *Behavior:* Known services are filtered via `PLATFORM_HOSTING_DOMAINS` / `PUBLIC_EMAIL_PROVIDERS`. Per-user subdomain services (`sslip.io`, `ngrok.io`) filter **only the bare apex**, so `149.248.35.200.sslip.io` and `<random>.ngrok.io` are still extracted.
   - Bare service roots on these platforms (`https://www.sendspace[.]com`, `https://ufile[.]io`) are not extracted as URLs, since there is no actor-controlled path; paths on them (`https://ufile[.]io/abc123`) still are.
   - *Limitation:* The lists are curated, so an unlisted service will still be extracted.
6. **Registry Hive and Other File Names That Use Real TLDs:**
   - `sam.hiv`, `system.hiv` are Windows registry dumps, but `.hiv` is a real TLD. `.hiv` is treated as a file extension. Other real-TLD collisions (e.g. `.zip`, `.mov`) depend on the extension list.
7. **WHOIS / RDAP Network Ranges:**
   - Network blocks in WHOIS output (`inetnum: 179.60.147.0/24`) are excluded via CIDR / `inetnum` / `NetRange` context; host IPs on the same line format are kept.
8. **Indicators Wrapped Across PDF Lines:**
   - A domain broken at a dot, defanged dot or hyphen (`update.evil-` / `cdn.com`, `evil[.]` / `com`) is rejoined, and the fragments are not reported separately. A plain `word.` at a line end is treated as a sentence end.
   - *Limitation:* A break with no punctuation (`split-dom` / `ain.com`) cannot be told apart from two tokens, so only the second fragment is extracted.
9. **Closed-World Recall:**
   - Recall is computed only over the reviewed candidate pool (production extractor + permissive regex + manual inspection). Indicators that no pass surfaced (e.g. a domain broken by an odd defang like `forticloud.[]online`) are not counted as false negatives.

---

## IOC ground-truth evaluation

The evaluation suite (`eval/`) provides an empirical assessment of extraction performance against CISA/NCSC advisories: a human-reviewed tuning set and an AI-assisted held-out set (see provenance below):

```bash
# Run evaluation benchmark
# Tuning set: 139 human-reviewed candidates from 3 reports
python -m eval.evaluate_annotations --review-queue eval/manual_review.csv --pdf-dir eval/raw_reports

# Held-out set: 1,028 AI-assisted candidates from 12 reports
python -m eval.evaluate_annotations --review-queue eval/heldout_review.csv --pdf-dir eval/raw_reports
```

`python eval/ioc_eval.py` with no arguments scores the **synthetic** fixtures in `eval/test_data/` and is a smoke test only.

### Dataset Provenance & Safeguards
- **Tuning set (`manual_review.csv`, 139 rows):** labels were reviewed by a human (Ashhal), with verbatim evidence and notes per row. The extractor was tuned on these reports, so scores here are not a generalisation estimate.
- **Held-out set (`heldout_review.csv`, 1,028 rows):** labels are **AI-assisted and not human-verified**; every note is prefixed `[AI-labelled, not human-verified]`. Datasets exported from AI-assisted rows are tagged `"verification_status": "ai_suggested_unverified"`.
- **Independence:** The evaluation review queue was generated by combining production extractor results, permissive discovery regex passes, and manual PDF inspection.
- **Traceability:** Every candidate row contains the exact PDF filename, source page number, context snippet, and surrounding advisory text.
- **Candidate Recall vs. Complete Document Recall:** Candidate-level recall ($1.0000$ or $100.0\%$) applies **strictly to the current reviewed candidate pool** ($FN = 0$ of 59 reviewed true IOCs). It does **not** represent complete, open-world document-level IOC recall across unannotated sections of the PDF reports.
- **Definition of 119 Document-Level Unique Indicators:** The queue contains **139 total annotation rows**, representing **119 document-level unique indicators** deduplicated by `(report_filename, ioc_type, normalized_value)` (59 true IOCs, 57 negative controls, 3 uncertain candidates).
- **Candidate-Level Category Accounting & Uncertain Reserves:** In the candidate-level category evaluation table, $\text{Doc Extracted} = \text{TP} + \text{Confirmed FP} + \text{Uncertain}$. Extracted predictions may not equal $\text{TP} + \text{Confirmed FP}$ because neutral uncertain predictions (specifically the 2 dual-use GitHub repositories: `https://github.com/alexantr/filemanager` and `https://github.com/prasathmani/tinyfilemanager`) are extracted by the engine from the document text but remain held in a neutral reserve and explicitly excluded from Confirmed FP counts in both candidate-level and open-world reporting.

### Final IOC Evaluation Table (held-out set, 12 reports)

A held-out set of 12 CISA/NCSC advisories (1,028 candidates, `eval/heldout_review.csv`) was labelled **with AI assistance** (provenance recorded in `reviewed_by` and `human_notes`) and was **not** used to tune the extractor before the first evaluation. Ambiguous candidates are kept in an `uncertain` reserve and excluded from the metrics.

```bash
python -m eval.evaluate_annotations --review-queue eval/heldout_review.csv --pdf-dir eval/raw_reports
```

| Type | Support | Precision (held-out, before fix) | F1 (before fix) | Precision (after fix) | F1 (after fix) |
|---|---|---|---|---|---|
| CVE | 134 | 1.000 | 1.000 | 1.000 | 1.000 |
| Domain | 21 | 0.568 | 0.724 | 0.955 | 0.977 |
| IPv4 | 108 | 0.982 | 0.991 | 1.000 | 1.000 |
| MD5 | 25 | 1.000 | 1.000 | 1.000 | 1.000 |
| SHA1 | 12 | 1.000 | 1.000 | 1.000 | 1.000 |
| SHA256 | 42 | 1.000 | 1.000 | 1.000 | 1.000 |
| URL | 5 | 0.625 | 0.769 | 0.714 | 0.833 |
| **Micro avg** | **347** | **0.943** | **0.971** | **0.991** | **0.996** |

Recall is 1.000 in every column (closed world, see Limitation 9).

- **The "before fix" column is the true held-out result** and is the number to quote for generalisation.
- The "after fix" column comes from filtering the false-positive classes found on this set (abused public services, reporting-contact domains, registry hive files, WHOIS ranges; see Limitations 5–7). Because those rules were chosen after seeing these labels, it is **optimistic** and only shows that the fix works, not how well the extractor generalises.
- A second post-hoc pass (Oct 2026: bare service-root URLs on file-sharing platforms, `slip.io` apex) removes the last 3 false positives and gives 1.000 on this set. It is even more optimistic for the same reason and must not be quoted as a result.
- Original 3-report tuning set after both fixes: micro P/R/F1 = 1.000 / 1.000 / 1.000 (no regression).

## Behavior-mapping evaluation

Committed mapping results live under `eval/results/dev/` and
`eval/results/demo/`, including threshold analysis, per-technique metrics,
confusion matrices, predictions, and threshold curves. At the production
threshold of **0.40**, the committed threshold tables report:

| Split | Coverage | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| Dev | 0.609 | 0.462 | 0.500 | 0.480 |
| Demo | 0.612 | 0.293 | 0.545 | 0.381 |

These are small, curated evaluation splits, not a claim of production-grade
ATT&CK classification. The mapping is intentionally limited to 39 techniques
and abstains below threshold, so out-of-scope behavior should remain unmapped
rather than being forced into the nearest technique.

`eval/mapping_eval.py` expects local labeled candidate files under
`data/labeling/` (for example `data/labeling/dev_candidates_labeled.csv`),
which are not committed. The committed CSV/PNG results can be inspected
directly, but regenerating them from a clean clone requires restoring those
local labeling inputs first.

## Current limitations

- Behavior mappings are cached in browser `localStorage`, not persisted by
  the backend behavior endpoint.
- ATT&CK coverage is a curated 39-technique subset, not the full ATT&CK
  matrix.
- Dynamic Gemini/AI-summary generation is not implemented in the backend.
- PostgreSQL can be selected with `DATABASE_URL`, but pgvector and Alembic
  migrations are not used by the current code.
- Scanned/image-only PDFs require OCR, which is not included.
- Docker and production deployment configuration are not included.
- The in-memory rate limiter is per-process and resets on restart.

## License

MIT — see [`LICENSE`](LICENSE).
