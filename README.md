# CASPAR

**Configuration Vulnerability Meter — a generic security-configuration scoring framework based on NISTIR 7502 (CCSS)**

CASPAR is the reference implementation of a *Configuration Vulnerability Meter* (CVM): a
category of security instrument that sits between compliance scanners (binary pass/fail
verdicts) and vulnerability scanners (known CVEs), and quantitatively measures the
vulnerability introduced by a system's configuration.

> **This document is the showcase and command reference — it's "01" in the reading order.** The
> rest of the documentation lives in [docs/](docs/), numbered in the recommended reading order.
>
> | # | Document | Role | Read it when… |
> |---|---|---|---|
> | 01 | **README.md** (this one) | Showcase + command reference | you want to know what it is and how to use it |
> | — | [INSTALL.md](INSTALL.md) | Validated install path: clone → install → seed → first scan, with expected results and troubleshooting | you're installing on a clean machine |
> | 02 | [docs/02_GUIA_CASPAR.md](docs/02_GUIA_CASPAR.md) | User guide + demo | you want to understand and demo it from scratch |
> | 03 | [docs/03_GUIA_VM_UBUNTU22.md](docs/03_GUIA_VM_UBUNTU22.md) | Clean Ubuntu 22.04 VM through to the final comparison: install, inject a vulnerability, scan+report, **every CLI command**, Trivy/OpenSCAP | you're testing the tool on a machine — the main end-to-end guide |
> | 04 | [docs/04_AVALIACAO_FUNCIONAL.md](docs/04_AVALIACAO_FUNCIONAL.md) | Evidence-collection checklist (detect→fix→re-scan, artifact checklist) | you've already tested (03) and need to collect results |
> | 05 | [docs/05_GUIA_TECNICO.md](docs/05_GUIA_TECNICO.md) | Internal architecture | you're going to touch the code |
> | 06 | [docs/06_VALIDACAO.md](docs/06_VALIDACAO.md) | Full validation plan (scientific, functional, reliability, performance, trade-offs) | you want to know how the tool validates and measures itself |
> | — | [HANDOFF.md](docs/HANDOFF.md) | Project status briefing (historical, not sequential) | you're picking the project back up on another session/machine |

---

## What it is

CASPAR reads a service configuration (file, directory, installed service, or Docker image),
checks each directive against the CIS Benchmark using a local LLM, and assigns a CCSS security
score (0–10) to each issue — with a full technical narrative, exploitation scenario,
justification for each sub-metric, remediation recommendation, enrichment from real CVEs
(NVD + CISA KEV), and attack-chain detection.

It is not an Apache-specific scanner. It's a replicable methodology for any service with a
**CIS Benchmark (PDF)** or a **DISA STIG (XCCDF XML)** available — `caspar plugin add`
auto-detects the source format. Apache HTTP Server 2.4 is the reference target because it's the
only one with CCE ground truth available for calibration.

Sources live in `sources/`: `sources/benchmarks/` (CIS PDFs) and `sources/stigs/` (DISA STIG
XML). STIGs extend coverage to 50+ products with no CIS Benchmark (Redis, Tomcat, MongoDB,
Kubernetes, VMware, Splunk, …).

```bash
caspar plugin add --source sources/benchmarks/CIS_PostgreSQL_13.pdf       # PDF  (CIS)
caspar plugin add --source sources/stigs/U_Redis_Enterprise_6-x_STIG.xml  # XCCDF (DISA STIG)
```

To discover and download the benchmark automatically (without hunting for the file by hand), use
`caspar plugin fetch`. It downloads the service's STIG from a public source (stigviewer.com, via
`/stigs/<slug>/export/json`), converts it to XCCDF and — with `--then-install` — installs the
plugin right away. `caspar plugin fetch --list` shows the catalogued services
(`config_assessment/fetch/catalog.json`).

```bash
caspar plugin fetch --list                     # available services
caspar plugin fetch nginx --then-install       # download + install
caspar plugin fetch mysql -o .                 # download only (into the current dir)
```

#### Obtaining benchmark/STIG files

`sources/`, `CIS_Microsoft_Azure/` and any PDF/XML you pass to `--source`/`-b` are **not shipped
in the repo** (see [File structure](#file-structure) — only the NISTIR 7502 spec is baked in).
Where to get them:

- **DISA STIGs** — for the ~43 cataloged services, `caspar plugin fetch <service>` downloads them
  automatically (see above). For anything not in the catalog, download the XCCDF manually from the
  [DoD Cyber Exchange](https://public.cyber.mil/stigs/downloads/) (no account needed) and pass it
  to `caspar plugin add --source <file.xml>`.
- **CIS Benchmarks** (PDF) — there's no public, unauthenticated download URL; CIS gates them
  behind a free account. Register at [CIS WorkBench](https://workbench.cisecurity.org/) (or
  [cisecurity.org/cis-benchmarks](https://www.cisecurity.org/cis-benchmarks)), download the PDF for
  the target you need (e.g. *CIS PostgreSQL Benchmark*, *CIS Microsoft Azure Foundations
  Benchmark*), and drop it under `sources/benchmarks/` (or `CIS_Microsoft_Azure/` for the Azure
  IaC target) before running `caspar plugin add --source <file.pdf>` or the
  [Azure IaC build](#azure-iac-extraction-with-vocabulary-mapping-build-time-llmrag).
- **Via the REST API** — the console's install flow (`POST /api/v1/plugins/install`, body
  `{"source": "<server-side path>", "manual": "<optional pdf/url>"}`) mirrors `plugin add`
  exactly: it still expects the benchmark file already present on the server's filesystem (it's
  not a file-upload endpoint), so the manual-download step above is the same either way.

#### Service knowledge base (build-time RAG)

Besides the benchmark, each target can have its own **knowledge base** — the service's manual, an
extra STIG, NISTIR 7502 (CCSS) — used by the LLM assessment of unknown directives (Layer 3,
`scan --assess-unknown`). This knowledge is **ingested once, at build time, and retrieved from
disk on every scan** — a document is never passed in per scan. Add a manual (local file **or**
URL) with `--manual`, on either install path:

```bash
caspar plugin add -s CIS_Apache.pdf --manual manual_apache.pdf
caspar plugin add -s CIS_Apache.pdf --manual https://archive.apache.org/dist/httpd/docs/manual.pdf
caspar plugin fetch nginx --then-install --manual https://.../nginx-docs.pdf
```

The manual is copied into the plugin's folder (on the persistent volume, in Docker), *chunked* by
structure and indexed with TF-IDF. On every scan, `_find_knowledge_docs` discovers it from disk —
no runtime flag needed. RAG lives **only** at build time and in Layer 3 (opt-in); it **never**
touches the deterministic CCSS scoring.

The shared **NISTIR 7502 reference (the CCSS specification, ~285KB) ships with the project**: it
lives in the repo and is *baked* into the Docker image (an explicit exception to the PDF
exclusion), so Layer 3 has the CCSS knowledge on any machine, offline, with no extra step. The
large CIS benchmarks stay out of the image — they arrive via `plugin add`/`fetch` and persist on
the volume.

The catalog covers **43 targets**, grouped by category:

- **Web / app servers:** nginx, apache, apache-windows, tomcat, iis, iis-site, jboss
- **Databases:** mysql, mariadb, postgresql, epas, oracle-db, sqlserver, db2, mongodb, redis
- **Containers / orchestration:** kubernetes, openshift, rke2
- **Operating systems:** rhel8/9, oracle-linux-8/9, ubuntu2004/2204/2404, sles12/15, solaris11, aix, macos-sonoma, windows-server-2019/2022/2025, windows-10/11
- **Network equipment:** cisco-asa-ndm, cisco-asa-fw, cisco-ios, palo-alto-ndm, juniper-srx-alg, f5-bigip-ndm, arista-ndm

Some have a **fallback source**: if the primary one fails (e.g. HTTP 500), the fetcher
automatically falls through to the next. Adding a target is just adding a `{ "slug": "..." }`
entry to the catalog — the slug is the URL segment on stigviewer.com. Run
`caspar plugin fetch --list` for the full, current list.

> Note: `plugin fetch --then-install` runs the LLM extraction (Ollama), just like `plugin add`.
> On the Docker image this is automatically routed to `caspar:full` (with Ollama bundled in).
> Download-only fetch (without `--then-install`) doesn't need an LLM.

The core design decision is the separation between **build time** (LLM + CVE lookup + RAG, runs
once) and **runtime** (deterministic, zero LLM, runs on every scan). Identical scores for
identical inputs — always.

---

## Project status

| Phase | Name | Status |
|---|---|---|
| **1** | Core framework — generic abstractions | ✅ Done |
| **2** | Apache plugin — reference target | ✅ Done |
| **3** | Additional plugins — Nginx working; SSH/Ubuntu/Docker next | 🔄 In progress |
| 4 | Automation (refresh scheduler, CI/CD) | 🔜 |
| 5 | PDF report generator | 🔜 |
| 6 | Inter-rater scientific validation (MAE) | 🔜 |

**Phase 2→3 gate passed:** 0% mismatch vs CCE XLS ground truth (limit: ≤20%).

### Within Phase 2, what's closed

| Component | Status |
|---|---|
| Generic core (parser, models, ccss.py, runtime) | ✅ |
| Apache plugin (parser, rules, 30 misconfigurations) | ✅ |
| LLM pipeline — Stage 1 (AC/C/I/A metrics) | ✅ |
| LLM pipeline — Stage 2 (attack chains) | ✅ |
| LLM pipeline — Stage 3 (detailed narratives) | ✅ |
| CVE enrichment (NVD API v2 + CISA KEV) | ✅ |
| 4 scan modes (file, directory, live, Docker) | ✅ |
| Compact terminal report | ✅ |
| HTML report with full narratives | ✅ |
| SARIF / JSON report | ✅ |
| 823 automated tests (+39 frontend) | ✅ |
| Web management console (React, served at `/app`) | ✅ |

---

## Installation

> **The full, validated path is in [INSTALL.md](INSTALL.md)** — from clone to first scan, with
> expected results transcribed from real runs and a troubleshooting section. The summary below is
> for people who already know the Python ecosystem.

```bash
git clone https://github.com/AFilipe-IT/CASPAR.git caspar
cd caspar

python3 -m venv .venv
source .venv/bin/activate       # Linux / macOS / WSL2
# .venv\Scripts\activate        # Windows

pip install --upgrade pip       # Ubuntu 22.04's stock pip can't resolve [dev]
pip install -e .

sqlite3 ccss.db < data/ccss_canonical.sql   # knowledge base — required step

caspar --help
```

⚠️ Without the `sqlite3` step, any scan fails with `DB 'ccss.db' not found` and suggests
`caspar build`, which rebuilds the base with a local LLM and takes ~1h46min. The canonical base
already ships in the repository and applies in under a second.

Requirements: Python ≥3.10, `sqlite3`, `pdftotext` (poppler-utils) only for reading the benchmark
PDF, Docker (optional, only for `caspar scan docker://...`).

```bash
sudo apt-get install poppler-utils   # Ubuntu / Debian / WSL2
```

### Docker install (recommended for test machines)

A one-liner installs the images and a `caspar` wrapper on the PATH — no repo clone, no Python
environment:

```bash
curl -fsSL https://raw.githubusercontent.com/AFilipe-IT/CASPAR/master/install.sh | sh
```

There are two images: **`alfilipe/caspar:latest`** (lightweight, for scan/runtime) and
**`alfilipe/caspar:full`** (with Ollama bundled, for build time: `plugin add` /
`plugin fetch --then-install`). The wrapper picks the right image depending on the command.

**Persistence.** Plugins installed via `plugin add` / `plugin fetch --then-install` and the
database they populate are saved to a Docker volume (`caspar_data`, mounted at
`/home/caspar/data`), so they **survive between runs** despite `--rm`. On first use the DB is
seeded from the canonical version baked into the image (idempotent, never overwrites an existing
DB).

```bash
# install mongodb (uses the default model, qwen2.5:14b)
caspar plugin fetch mongodb --then-install

# a new, separate container still sees the installed plugin
caspar targets            # mongodb shows up in the list
```

To speed up testing (at the cost of extraction quality), pass a lighter model:

```bash
CASPAR_MODEL=qwen2.5:1.5b caspar plugin fetch mongodb --then-install
```

### Configuring the NVD API key (optional but recommended)

```bash
cat > .env << 'EOF'
NVD_API_KEY=<your-key>
EOF
```

Request a free key at https://nvd.nist.gov/developers/request-an-api-key — without it, CVE
enrichment uses 5 req/30s (slow but functional); with it, 50 req/30s. `.env` is in `.gitignore`
and is never committed.

---

### First step after installing: `caspar doctor`

Checks the integrity of the knowledge base before the first scan — orphan rules, chains pointing
to non-existent directives, out-of-range scores. Read-only, exits with 1 on error:

```bash
caspar doctor            # basic check
caspar doctor --strict   # + narrative audit (impact claims without hedging)
```

---

## Quick usage — 4 scan modes

### Mode 1 — single file

```bash
caspar scan /tmp/httpd.conf
```

### Mode 2 — full directory (follows all Includes)

```bash
caspar scan /etc/apache2/
```

Automatically detects the entry point (`apache2.conf`, `httpd.conf`) and the parser follows
`Include`/`IncludeOptional` recursively — `conf-enabled/`, `sites-enabled/`, `mods-enabled/` are
all included.

### Mode 3 — service installed on the machine

```bash
caspar scan --live apache2
caspar scan --live httpd
```

Uses `apache2ctl -V` / `httpd -V` to find the `ServerRoot` and the real config file, falling back
to hard-coded per-distro paths (Debian, RHEL, macOS Homebrew).

### Mode 4 — Docker image

```bash
caspar scan docker://httpd:2.4
caspar scan docker://my-custom-apache:latest
```

Does a `docker pull` if needed, creates a temporary container (without running it), extracts the
config files via `docker cp`, and removes the container. No need for Docker Desktop running under
WSL2 just to inspect it — but it does need it for `docker create`/`docker cp`.

### Options common to all modes

```bash
# Full HTML report (default)
caspar scan /etc/apache2/ --report --output ./reports/

# JSON report
caspar scan /etc/apache2/ --report --format json

# SARIF report (GitHub Security tab)
caspar scan /etc/apache2/ --report --format sarif

# CI/CD gate — exit 1 if score > 7.0
caspar scan /etc/apache2/ --threshold 7.0

# Alternative database
caspar --db other.db scan /etc/apache2/
```

---

## IaC — Terraform / Bicep / ARM, Kubernetes and Dockerfile (shift-left)

The same deterministic pipeline assesses **Infrastructure-as-Code before deployment**. No flag
needed — the plugin router picks the target on its own:

```bash
caspar scan main.tf                # Azure/Terraform (detected via the azurerm provider)
caspar scan main.bicep             # Bicep (ARM vocabulary)
caspar scan azuredeploy.json       # ARM template (detected via $schema)
caspar scan deployment.yaml        # K8s: privileged, hostNetwork, runAsUser 0, SYS_ADMIN, …
caspar scan Dockerfile             # missing USER (root by default), implicit :latest, EXPOSE 22
caspar scan infra/ --report -f sarif  # directory → SARIF for the PR (CI gate)
```

Findings point to the **exact line and context** (`main.tf:3 [azurerm_recovery_services_vault.backup]`,
`pod.yaml:13 [spec.containers[0].securityContext]`, `Dockerfile:3 [stage:build]`).

### Azure IaC: extraction with vocabulary mapping (build time, LLM+RAG)

The CIS Microsoft Azure Benchmarks speak the **portal's** language ("Ensure that *'Secure
transfer required'* is set to *'Enabled'*"); IaC files speak `https_traffic_only_enabled`
(Terraform) or `supportsHttpsTrafficOnly` (Bicep/ARM). The `azure-iac` target's build solves this
with a **vocabulary mapping** stage: the LLM, grounded via RAG in the benchmark's own section,
maps each control to the concrete attribute in **both** vocabularies — each control becomes two
rules, and a single build serves `.tf`, `.bicep` and `.json`. Controls with no IaC expression are
declared "portal-only" and counted, not invented; mappings with no impact or implausible names are
rejected during validation.

```bash
caspar-full python -m config_assessment.plugins.azure_iac.build_azure \
  -b CIS_Microsoft_Azure/CIS_..._Foundations_...pdf -b CIS_..._Storage_...pdf \
  --model qwen2.5:14b            # once; runtime stays deterministic
```

### Kubernetes, Dockerfile and Ubuntu OS: curated rules

K8s (CIS §5), Dockerfile (CIS Docker) and **Ubuntu** (CIS Ubuntu 22.04 L1 — config-based subset:
kernel/network `sysctl` + `/etc/login.defs`) use **hand-curated** rules with a 100% deterministic
build (`build/curated_build.py`) — no LLM on that path. Includes the curated privileged+hostNetwork
chain and the `USER` absence rule (root by default).

```bash
caspar scan /etc/sysctl.conf         # Ubuntu OS: kernel/network hardening
caspar scan test_target/ubuntu_demo/sysctl.conf   # demo fixture
```

> **For the defense:** the knowledge base has **three provenances** — LLM-extracted
> (apache/nginx/…/azure-iac), curated (kubernetes/dockerfile/ubuntu) and promoted (`promote`
> cycle) — all feeding the same deterministic scoring, and all **without touching the core**
> (zero changes to `runtime.py`).

---

## Evaluation and baseline comparison

Two reproducible scripts produce the evaluation material (`scripts/`):

```bash
python -m scripts.evaluate                  # KB composition · MAE vs CCE · recall on fixtures
python -m scripts.baseline_compare --oscap  # CASPAR vs Trivy (IaC/Docker) and OpenSCAP (Ubuntu OS)
```

- **Correctness:** MAE vs the official CCE *ground truth* (Apache) — **0% mismatch (20/20)**.
- **Detection:** recall on vulnerable fixtures — **100% (14/14)**.
- **Baselines:** `baseline_compare` runs **Trivy** (`.tf`, Dockerfile) and **OpenSCAP**
  (Ubuntu OS, config-based subset) against the same target. The point of the contrast isn't "who
  finds more": both detect misconfigs, but CASPAR attaches a **reproducible CCSS score +
  narrative** where the others give a fixed label / pass-fail. (Note: on WSL, OpenSCAP returns
  `notapplicable` — it needs an Ubuntu VM for real pass/fail.)

---

## Reports

### Terminal

By default, an **operational summary**: score panel, counts by severity, the worst findings, the
chains triggered, the recommendation and knowledge-base coverage. Full detail sits behind
`--verbose` (every finding with base→temporal, GEL/GRL, CVEs, location and recommendation) and
`--show-chains`.

```
  CASPAR 0.1.0
  Configuration Vulnerability Meter · Reference Implementation

  ASSESSMENT SUMMARY                        ┌──────────────────────────────┐
  Service       : apache2 2.4.52            │ CONFIGURATION VULNERABILITY  │
  Plugin        : apache-httpd              │           SCORE              │
  Configuration : /etc/apache2/apache2.conf │          8.7 / 10            │
  Mode          : installed service         │  ████████████████████░░░░░   │
                                            │           HIGH               │
                                            └──────────────────────────────┘

  Highest finding 8.7   Highest chain 10.0   Chains triggered 9   → score from findings; chains not scored

  TOP FINDINGS

  #  Severity  Directive      Score  CCSS Vector                   File / Location
  ──────────────────────────────────────────────────────────────────────────────────
  1  HIGH      User             8.7  AV:N AC:L Au:N C:C I:C A:N    ...httpd.conf:19
  2  HIGH      Group            7.9  AV:N AC:L Au:N C:P I:C A:N    ...httpd.conf:20

  RECOMMENDATION

  !  This configuration scores 8.7 — HIGH overall vulnerability.
     Highest-value fix: User (8.7)
     → Set 'User apache' and 'Group apache' to run Apache unprivileged.

     Note: these findings compose into privilege-escalation, rated 10.0 —
     higher than any single finding.
```

The score always comes from the worst individual finding, so it's traceable to a fixable
directive. Chains have their own score and are reported as a warning — see
[Attack chains](#attack-chains-generated-by-llm-stage-2).

### HTML (full report)

Self-contained, works offline, automatic dark mode. Each issue is collapsible with:

- A **narrative description** specific to the directive and the actual value
- **Scores** (Base and Temporal) with visual bars
- **Exploitability** (AV, Au, AC) — each metric with its own real justification, not a generic one
- **Impact & Temporal** (C, I, A, GEL, GRL) — same
- **Potential impact** — a concrete list of consequences
- **Exploitation scenario** — prerequisites, a real code/config example, outcome
- A highlighted **Recommendation**
- **CVEs and CIS/CCE references**
- **Location with a configuration snippet** — instead of just showing `file:line`, the report
  reads the actual config file and shows the code block with the directive's line highlighted
  and 2 lines of context above/below, with line numbers. Works in every mode, including Docker
  (the temp directory is only cleaned up after the reports are written)

Attack chains show the amplified score and severity, without exposing the amplification
multiplier (the factor is baked into the score, not shown as a standalone number).

Severity filters at the top. Example of a real justification generated for `AllowOverride=All`:

> AC=M: Exploitation requires write access to the web root directory, which is not trivial but possible through vulnerabilities like misconfigured file permissions.

(not a generic "Medium complexity" — the justification explains the specific *why* for this
directive).

```bash
caspar scan docker://ccss-test-apache:vulnerable --report --output ~/reports/
explorer.exe ~/reports/ccss_*.html   # WSL2
```

### JSON / SARIF

Available via `--format json` / `--format sarif`. The JSON includes a **reproducibility
manifest** (CASPAR version, knowledge-base SHA-256, target and rule count): two scans with the
same manifest and the same `input_hash` have, by construction, identical scores — the determinism
claim becomes auditable straight from the report.

SARIF integrates directly with **GitHub Code Scanning** — CASPAR's findings show up in the
Security tab and as PR annotations (*shift-left* for versioned configs):

```yaml
# .github/workflows/config-audit.yml
- run: caspar scan configs/nginx.conf --report -f sarif -o out/
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: out/            # picks up the generated ccss_*.sarif
```

---

## Continuous tracking and learning cycle

A one-off scan is half the story; the other half is **the base's direction and growth**:

```bash
caspar watch /etc/nginx/ --notify        # watch mode: re-scan on every change, alert if it worsens
caspar history nginx.conf                # list past scans (saved automatically)
caspar trend                             # quantified drift: sparkline per input, first→last score
caspar trend nginx                       #   only inputs containing 'nginx'

caspar scan cfg --assess-unknown         # Layer 3: candidates (LLM+RAG, never scored)
caspar promote cfg                       # candidate → permanent rule (with review)
caspar promote --stats                   # how much of the base came from the cycle? what's left to review?
caspar plugin manual nginx <pdf|url>     # add a manual to the RAG knowledge base (retroactively)
```

`trend` answers "where is this config's risk heading?"; `promote --stats` answers "how much has
the system already learned beyond the benchmark?" — promoted rules are flagged in the
`justification`, so the count is auditable.

---

## Architecture

```
BUILD TIME (once per target)
────────────────────────────────────────────────────────────
  CIS Benchmark PDF  +  CCE XLS  +  NISTIR 7502
           │
           ▼
  RAG (TF-IDF over benchmark sections)
           │
           ▼
  Stage 1 — LLM assigns AC, C, I, A              (llm_pipeline.py)
           │
           ▼
  Stage 2 — LLM generates attack chains           (chain_pipeline.py)
           │            calibrated by the parts' real scores
           ▼
  Stage 3 — LLM generates detailed narratives     (narrative_pipeline.py)
           │            description + impact + scenario + justifications
           ▼
  CVE enrichment — NVD API v2 + CISA KEV           (cve_enricher.py)
           │            GEL/GRL with real exploitation data
           ▼
  ┌──────────────────────────────────────────┐
  │  SQLite                                   │
  │  30 misconfigurations + narratives        │
  │  LLM-generated attack chains              │
  └──────────────────────────────────────────┘

RUNTIME (every scan — zero LLM, zero external calls)
────────────────────────────────────────────────────────────
  input (file / directory / --live / docker://)
    → input_resolver.py     → resolves to a concrete path
    → parse_config()        → list[Directive]
    → get_profile()         → AV, Au (deterministic rules, worst-case)
    → lookup DB             → O(1) by (target, directive, bad_value)
    → AV/Au adjustment      → recomputes scores with the system profile
    → chain detection       → subset match over present directives
    → aggregate              → global score (worst case)
    → ScanResult              → terminal / HTML / JSON / SARIF
```

### Plugin interface

```python
class Target(ABC):
    def detect(self, path: str) -> bool: ...
    def parse_config(self, path: str) -> list[Directive]: ...
    def get_profile(self, directives: list[Directive]) -> SystemProfile: ...
    def metadata(self) -> TargetMetadata: ...
```

**Adding a new target = creating `plugins/<name>/` with 4 files. Zero changes to the core.**

### CCSS formulas (NISTIR 7502 §3.2)

```
f_impact  = 10.41 × (1 - (1-C[c]) × (1-C[i]) × (1-C[a]))
f_exploit = 20 × AV[av] × AU[au] × AC[ac]

BaseScore     = round(((0.6 × f_impact) + (0.4 × f_exploit) - 1.5) × 1.176, 1)
TemporalScore = round(BaseScore × GEL[gel] × GRL[grl], 1)
```

| Metric | Values and weights |
|---|---|
| AV | L=0.395 · A=0.646 · N=1.000 |
| Au | M=0.450 · S=0.560 · N=0.704 |
| AC | H=0.350 · M=0.610 · L=0.710 |
| C/I/A | N=0.000 · P=0.275 · C=0.660 |
| GEL | N=0.900 · L=0.930 · M=1.000 · H=1.000 · ND=1.000 |
| GRL | U=0.900 · W=0.950 · H=1.000 · ND=1.000 |

---

## File structure

> Conceptual layout, not literal paths: `core/`, `plugins/`, `api/` and
> `fetch/` currently live inside `config_assessment/`; `cli/`, `tests/` and
> `frontend/` are top-level.

```
ccss_scan/
│
├── core/
│   ├── target.py                 # Abstract Target interface
│   ├── models.py                 # Directive, SystemProfile, Misconfiguration (+ narrative)
│   ├── ccss.py                   # CCSS formulas
│   ├── build.py                  # Build-time pipeline skeleton
│   ├── runtime.py                # Scan engine
│   ├── llm_client.py             # OllamaClient + StubLLMClient
│   ├── rag.py                    # TF-IDF over the CIS Benchmark
│   ├── cve_enricher.py           # NVD API v2 + CISA KEV — real GEL/GRL
│   ├── input_resolver.py         # 4 scan modes (file/dir/live/docker)
│   ├── report_html.py            # HTML generator with full narratives
│   └── db/
│       ├── schema.sql            # 4 tables (+ narrative field)
│       └── database.py           # Queries, upsert, update_narrative()
│
├── plugins/
│   ├── dummy/                    # Fictional plugin — validates the interface
│   └── apache_httpd/
│       ├── parser.py              # httpd.conf parser
│       ├── rules.py               # AV/Au rule engine
│       ├── chains.json            # Attack-chain fallback
│       ├── build_apache.py        # 30 hard-coded misconfigs (fallback)
│       ├── build_llm.py           # Entry point: Stage 1 + Stage 2
│       ├── llm_pipeline.py        # Stage 1 — metrics via LLM
│       ├── chain_pipeline.py      # Stage 2 — chains via LLM
│       ├── narrative_pipeline.py  # Stage 3 — narratives via LLM
│       ├── build_narratives.py    # Entry point: Stage 3
│       ├── refresh_cve.py         # Standalone CVE enrichment
│       └── validate_mae.py        # Validation vs CCE XLS
│
├── fetch/
│   ├── catalog.json             # service → STIG (stigviewer slug + fallback)
│   └── benchmark_fetcher.py     # downloads STIG and converts to XCCDF
│
├── cli/
│   └── main.py                   # scan, build, targets, refresh, plugin add/fetch
│
├── api/                          # REST /api/v1 (14 routers) — serves the console
│   ├── job_runner.py             # long-running jobs (build/plugin) in threads
│   └── routers/                  # scans, knowledge, watch, builds, jobs, …
│
├── frontend/                     # React+TS web console, served at /app
│   ├── src/                      # 8 pages; `dist/` is versioned (no Node needed to install)
│   └── dist/                     # ready-made build — `caspar serve` mounts it
│
├── tests/                         # 823 tests — CCSS formulas,
│   ├── test_ccss.py               #   per-plugin parsers/rules, LLM pipeline
│   ├── test_runtime.py            #   (Stage 1/2/3), chains, CVE/TTP enrichment,
│   ├── test_apache.py             #   IaC (azure/k8s/dockerfile), CLI, RAG,
│   ├── test_llm_pipeline.py       #   NISTIR §4 replication, …
│   ├── test_chain_pipeline.py
│   └── test_cve_enricher.py
│
├── .env                          # NVD_API_KEY (gitignored)
├── .gitignore
└── pyproject.toml
```

---

## Apache HTTP Server 2.4 target

### Coverage

**30 misconfigurations** across 26 CIS Benchmark v2.3.0 sections, every one with a full narrative
generated in Stage 3:

| Severity | Count | Examples |
|---|---|---|
| Critical (9–10) | 3 | `User=root`, `LoadModule dav_module` |
| High (7–8.9) | 2 | `Group=root`, `Options=All` |
| Medium (4–6.9) | 24 | `ServerTokens=Full`, `AllowOverride=All`, `SSLProtocol=All` |
| Low (0.1–3.9) | 1 | `SSLCompression=On` |

### Attack chains (generated by LLM, Stage 2)

The LLM receives the full list of misconfigurations with real scores and identifies dangerous
combinations, calibrating the amplification factor by the severity of the parts:

| Amplification rule | Factor |
|---|---|
| All parts Medium | ×1.2 – ×1.4 |
| At least one High | ×1.4 – ×1.6 |
| At least one Critical | ×1.6 – ×1.8 |

Examples detected: `privilege-escalation` (User+Group=root, ×1.6), `webdav-rce-chain` (LoadModule
dav + AllowOverride All, ×1.7), `directory-traversal-chain` (Options+AllowOverride, ×1.5),
`dos-amplification` (Timeout+KeepAliveTimeout+MaxKeepAliveRequests, ×1.4).

The amplification factor is an internal calculation mechanism: the chain's final score
(`amplified_score = worst_part_base × factor`, capped at 10.0) reflects it, but reports don't
expose the multiplier as a standalone number — only the resulting score and severity are shown.
The amplification bands are a heuristic proposed by this work; NISTIR 7502 defines scoring for
individual misconfigurations but not their composition into chains, so this is an original
contribution that needs to be grounded in the thesis.

Fallback (`chains.json`) used only if the LLM fails repeatedly.

### CVE enrichment

Strategy: direct lookup by CVE ID (not keyword search — the NVD doesn't index by Apache
directive). For the ~5 misconfigurations with CVEs already identified by the LLM (TraceEnable,
SSLProtocol, SSLCompression), a real NVD lookup is done to get the updated CVSS score and check
presence in the CISA KEV. The remaining ~25 receive GEL=Low directly (configuration risk with no
associated CVE — methodologically correct).

```bash
caspar refresh                    # update GEL/GRL with NVD + KEV data
caspar refresh --dry-run          # preview without writing
```

---

## Nginx target

A Phase 3 plugin, it demonstrates the architecture's extensibility to a server with a fundamentally
different configuration syntax (`{}` + `;` blocks instead of Apache's key-value style), with zero
changes to the core formulas.

### Coverage

**8 misconfigurations**, all anchored to real sections of the CIS NGINX Benchmark v3.0.0, with a
full narrative generated in Stage 3:

| Directive | Value | CIS section |
|---|---|---|
| `server_tokens` | on | 2.5.1 |
| `keepalive_timeout` | 65 / 0 | 2.4.3 |
| `send_timeout` | 0 | 2.4.4 |
| `client_max_body_size` | 0 | 5.2.2 |
| `ssl_protocols` | TLSv1 TLSv1.1 / SSLv3 | 4.1.4 |
| `proxy_pass` | http://127.0.0.1:8080 | 2.5.4 |

### Design decisions (and honest limitations)

- **No CCE/MAE validation**: unlike Apache, NGINX has no published CCE ground truth. Nginx is
  validated by **manual review**; Apache remains the quantitative validation case (MAE vs CCE).
  Complementary contributions.
- **Only directives with a dedicated CIS section**: directives with no anchor in the benchmark
  (`autoindex`, `ssl_prefer_server_ciphers`) were excluded to keep every misconfiguration
  traceable to its source.
- **No attack chains yet**: 0 vs Apache's 9 (future work).

### What the second plugin refined in the core

Adding Nginx exposed three implicit couplings to the Apache format, all fixed — concrete evidence
that the architecture is extensible:

1. **RAG parser** (`core/rag.py`): the section regex only accepted 2-level IDs (`8.1`); CIS NGINX
   uses 3 (`2.5.1`). Generalized to 2+ levels.
2. **Build and narrative prompts**: had "Apache HTTP Server" / "httpd.conf" hard-coded. Now
   receive the service name dynamically.

The build is also **idempotent**: rebuilding with a smaller misconfiguration list removes the
orphan entries instead of leaving them in the database.

### Building Nginx

```bash
# Stage 1 (metrics) — uses the nginx branch of the build command
caspar build --target nginx --benchmark plugins/nginx/CIS_NGINX_Benchmark_v3.0.0.pdf

# Stage 3 (narratives) — generic pipeline, nginx target
python3 -m plugins.apache_httpd.build_narratives --db ccss.db --target nginx

# Scan
caspar scan /path/to/nginx.conf --report --format dashboard
```

---

## LLM pipeline (build time) — 3 stages

### Installing Ollama

```bash
curl -fsSL https://ollama.com/install.sh | sh   # Linux / WSL2
ollama serve
ollama pull qwen2.5:14b
```

| VRAM | Model |
|---|---|
| 16 GB+ | `qwen2.5:32b-instruct-q4_K_M` |
| 8 GB | `qwen2.5:14b` (used in this project) |
| < 8 GB | `llama3.1:8b` |

### Stage 1 + Stage 2 — metrics and chains

```bash
caspar build --benchmark plugins/apache_httpd/Benchmark.pdf --model qwen2.5:14b
```

~2 minutes for 30 misconfigs + chain generation (chain timeout: 300s, a longer prompt than
individual metrics).

### Stage 3 — detailed narratives

```bash
python3 -m plugins.apache_httpd.build_narratives --db ccss.db --model qwen2.5:14b
```

~70 minutes for 30 narratives (300s timeout per narrative — a more complex prompt, asking for
structured JSON with 4 sections). Runs once; the result is saved in the database and reused on
every subsequent scan without a new LLM call.

**Metric↔text consistency enforcement.** Stage 3 ensures each metric's textual justification
doesn't contradict its assigned value. The prompt includes correct/incorrect alignment examples
(e.g. AC=L should describe an easy exploit, not "requires expertise"), and a post-generation
heuristic (`_ac_text_contradicts_value`) detects contradictory signals in the text and replaces
them with a deterministic fallback consistent with the value. There's also a standalone script
(`fix_ac_consistency.py`) that re-checks already-saved narratives without re-calling the LLM.

```bash
python3 fix_ac_consistency.py --db ccss.db --dry-run   # see inconsistencies
python3 fix_ac_consistency.py --db ccss.db              # fix them
```

### Stub mode (no GPU)

```bash
caspar build --benchmark Benchmark.pdf --stub
python3 -m plugins.apache_httpd.build_narratives --db ccss.db --stub
```

### Validating quality

```bash
python3 -m plugins.apache_httpd.validate_mae --db ccss.db --cce <CCE.xlsx>
```

Gate: mismatch rate ≤ 20% — currently **0%**.

---

## Tests

```bash
pytest tests/ -v               # all
pytest tests/test_ccss.py -v   # formulas only
```

| File | Tests | Covers |
|---|---|---|
| `test_ccss.py` | 27 | NISTIR 7502 formulas |
| `test_runtime.py` | 18 | Models, DB, scan engine |
| `test_apache.py` | 31 | Parser, rule engine |
| `test_llm_pipeline.py` | 41 | Stage 1 — RAG, JSON, metrics |
| `test_chain_pipeline.py` | 33 | Stage 2 — chains, normalization, dedup |
| `test_cve_enricher.py` | — | NVD client, KEV, GEL logic (offline, mocked) |
| **Total** | **150+** | **passing locally** |

---

## Validation

### 1 — Automated tests

Covers formulas, runtime, parser, rule engine, the LLM pipeline's 3 stages, CVE enrichment, and
determinism (same input → same score, always).

### 2 — DISA vs CCE XLS validation

| DISA | Expected CCSS range |
|---|---|
| CAT I (Critical) | 7.0 – 10.0 |
| CAT II (Medium) | 4.0 – 6.9 |
| CAT III (Low) | 0.1 – 3.9 |

**0 mismatches across 20 cross-referenced entries.** Gate: ≤20%.

### 3 — Runtime determinism

The same input produces the same score across any number of runs.

### 4 — End-to-end validation with a vulnerable Docker image

`tests/docker_fixtures/` contains a deliberately insecure Apache image (`ServerTokens Full`,
`User root`, `AllowOverride All`, weak SSL, etc.) used to validate all 4 scan modes and the full
report end-to-end. Score obtained: 8.7 High (the worst finding, `User root`), 17 issues, 9 chains
— the worst chain rates 10.0 but doesn't enter the score. Confirms correct detection of every
deliberately introduced misconfiguration.

---

## Honest gaps

| Gap | Detail |
|---|---|
| LLM narratives — consistency mitigated, not guaranteed | Stage 3 enforces coherence between the AC metric's value and the justification text (prompt with examples + detection heuristic + deterministic fallback). This fixes the most common contradiction class, but doesn't guarantee a total absence of inaccuracies in other metrics — narratives are still subject to human review before production use. |
| CVE enrichment limited to already-known CVEs | There's no effective keyword search against the NVD for misconfigurations with no associated CVE — this is methodologically correct (GEL=Low), but means new CVEs not identified by the LLM in Stage 1 aren't discovered automatically. |
| 85/105 CCE entries unmatched | The CCE XLS is from Apache 2.2 (2013); the database covers CIS v2.4 (2025). A 20-entry overlap is the maximum possible. |
| Pydantic v2 | Data models use stdlib dataclasses. Migration means swapping `@dataclass` for `BaseModel`. |
| PDF report | Available: HTML, JSON, SARIF. PDF planned for Phase 5. |
| Additional plugins | Phase 3 — Nginx, SSH, Ubuntu, Docker. Methodology validated; replicating it means creating `plugins/<target>/` with 4 files. |

---

## Technology stack

| Layer | Technology |
|---|---|
| Language | Python ≥3.10 |
| Plugin interface | `abc.ABC` |
| Data models | stdlib `dataclasses` |
| Database | SQLite |
| RAG | stdlib TF-IDF |
| LLM (build time) | Local Ollama — qwen2.5:14b |
| CVE enrichment | NVD API v2 + CISA KEV (stdlib `urllib`) |
| CLI | Click |
| Reports | HTML (self-contained) · JSON · SARIF 2.1.0 |
| Containers | Docker (scan mode 4) |
