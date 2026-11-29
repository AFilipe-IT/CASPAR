# CASPAR — Comprehensive Guide and Practical Demonstration

> **Status: August 2026, prior to release 1.0.0 (`542286d`, 2026-08-12) and the
> alignment of the GEL/GRL coefficients with NISTIR 7502 §3.2.2 (`ec42921`,
> 2026-09-12).** The architecture and commands remain valid; standalone
> numbers — rule counts, test counts, ports, DB digests — may be outdated
> relative to what the dissertation publishes. The current executable
> reference is [`assets/reproducao/verificar.sh`](../assets/reproducao/verificar.sh),
> which checks the ten corpus pairs against the published values. Header
> added 2026-11-15.

> Single-read document to **understand what CASPAR does, why, and how to use it from scratch**.
> It is **guide 02** of the roadmap (see [README.md](../README.md)). It complements
> [05_GUIA_TECNICO.md](05_GUIA_TECNICO.md) (oriented to internal architecture) and the
> [README.md](../README.md) (command reference). Here the focus is *understanding and demonstrating*.

**Table of contents**

*Fundamentals:* 1. [What it is](#1-what-caspar-is-in-two-sentences) · 2. [The problem](#2-the-problem-it-solves) ·
3. [The two halves](#3-the-two-halves-of-the-system-the-central-design-decision) ·
4. [How the score is calculated](#4-how-the-score-is-calculated-ccss-summarized)

*Usage:* 5. [Scan modes](#5-the-four-scan-modes) · 6. [Report formats](#6-the-four-report-formats) ·
7. [`add` vs `fetch`](#7-two-ways-to-install-a-plugin-add-vs-fetch) ·
8. [Practical demonstration](#8-practical-demonstration) · 9. [Docker](#9-demonstration-via-docker-clean-machine-no-repo-clone) ·
**10. [VM validation script](#10-validation-script-on-the-test-machine)** · 11. [Benchmark sources](#11-where-the-benchmarks-come-from-plugin-fetch)

*Deep dive:* 12. [Project numbers](#12-project-numbers-the-knowledge-base) ·
13. [Requirements and expected times](#13-system-requirements-and-expected-times) · 14. [Attack chains in detail](#14-attack-chains-in-detail-real-example) ·
15. [CI/CD](#15-cicd-integration-github-actions) · 16. [Productivity commands](#16-productivity-commands) ·
17. [Unknown directive detection](#17-unknown-directive-detection) ·
17-B. [`watch` engineering](#17-b-watch-engineering--problem--solution--how-it-was-solved) ·
18. [Creating a plugin from scratch](#18-creating-a-plugin-from-scratch-advanced-users) ·
19. [Troubleshooting](#19-troubleshooting--common-errors) · 20. [vs other tools](#20-positioning-vs-other-tools) ·
21. [Roadmap](#21-roadmap--future-work)

*Reference:* 22. [Where to make changes](#22-where-to-make-changes-quick-map) · 23. [Executive summary](#23-executive-summary)

---

## 1. What CASPAR is, in two sentences

CASPAR — the reference implementation of **CVM** (*Configuration Vulnerability Meter*) — reads the configuration of a
service — a file, a directory, an installed service, or a Docker image — and assigns each
configuration problem a **risk score from 0 to 10**, with real CVEs, technical narrative, and attack
chains. The score is based on **CCSS (Common Configuration Scoring System, NISTIR 7502)**, the
equivalent of CVSS but for *misconfigurations* instead of code vulnerabilities.

**The key idea:** a security benchmark (CIS or DISA STIG) says *"what"* is wrong; CASPAR
adds *"how severe"*, in a **deterministic and reproducible** way — the same input always gives the
same score.

---

## 2. The problem it solves

An administrator has an `nginx.conf`. They know benchmarks exist (CIS, STIG) with hundreds of rules.
But:

- Reading 200 rules by hand and cross-referencing them with the config is unfeasible.
- Not all rules carry the same weight — some are trivial, others allow RCE.
- Benchmarks don't say *how much* risk each deviation represents, nor whether there are associated CVEs/exploits.

CASPAR automates this: it takes the benchmark, extracts the rules, and for each one calculates a CCSS
score based on attack vector, authentication, complexity, CIA impact, and exploit maturity.

---

## 3. The two halves of the system (the central design decision)

```
   BUILD TIME  (runs once, per service)              RUNTIME  (runs on every scan)
   ┌────────────────────────────────────┐            ┌──────────────────────────────┐
   │  Benchmark (CIS PDF / STIG XML)     │            │  User config                 │
   │        │                            │            │        │                     │
   │        ▼   extraction (heuristic+LLM)│           │        ▼   parser            │
   │  Misconfigs + bad/good values       │            │  Detected directives         │
   │        │                            │            │        │                     │
   │        ▼   LLM (Ollama) + NVD/KEV    │            │        ▼   rule engine       │
   │  CCSS scores + CVEs + narratives    │──────DB────▶│  Match + deterministic score │
   │  + attack chains                    │  (SQLite)  │        │                     │
   └────────────────────────────────────┘            │        ▼                     │
                                                      │  Report (terminal/HTML/…)    │
                                                      └──────────────────────────────┘
```

- **Build time** uses a local LLM (Ollama) and does network lookups (NVD, CISA KEV). It runs **once** and
  saves everything to a SQLite database.
- **Runtime** is **100% deterministic, zero LLM, zero network**. It reads the DB and the config, matches
  them, and computes the score. Identical scores for identical inputs — always. This is what makes CASPAR auditable.

This separation is what distinguishes CASPAR from "throwing the config at ChatGPT": the risk judgment is
made once, reviewed, and then applied reproducibly.

---

## 4. How the score is calculated (CCSS, summarized)

Each misconfiguration has a **Base Score** derived from 6 submetrics (NISTIR 7502 §3.2):

| Metric | Meaning | Values |
|---------|-------------|---------|
| **AV** — Access Vector | where it's exploited from | Local / Adjacent / Network |
| **Au** — Authentication | authentication required | Multiple / Single / None |
| **AC** — Access Complexity | difficulty of exploitation | High / Medium / Low |
| **C / I / A** | Confidentiality / Integrity / Availability impact | None / Partial / Complete |

The **Temporal Score** adjusts the base with two maturity factors:

- **GEL** (General Exploit Level) — does an exploit exist? is it in the CISA KEV catalog (active exploitation)?
- **GRL** (General Remediation Level) — is there an official fix?

Real example (from the scan below): `keepalive_timeout 65` → Base 5.0, GEL:M GRL:H → Temporal 5.0.
Directives with a CVE in KEV go up; directives with an official remediation go down slightly.

The service's overall score is the worst of the individual ones — it always stays traceable to a specific
directive. **Attack chains** identify dangerous combinations (e.g.: weak TLS + no certificate
verification = viable MITM) and have their own score, often above any individual
finding, but **they do not feed into the global score**: they are reported as an explicit warning, so that the
number stays actionable and the composition stays visible.

---

## 5. The four scan modes

```bash
caspar scan /etc/nginx/nginx.conf          # 1. single file
caspar scan /etc/nginx/                     # 2. directory (follows Includes)
caspar scan --live nginx                    # 3. service installed on the machine
caspar scan docker://nginx:1.25             # 4. Docker image (extracts the config)
```

Useful options: `--threshold 7.0` (exits with code 1 if the score exceeds it — for pipelines),
`--service-version 1.25` (cross-references CVEs for that specific version), `--report` (saves a report —
see §6).

---

## 6. The four report formats

By default the scan prints to the terminal. With `--report` it saves a file to `reports/`; the format
is chosen with `-f`:

```bash
caspar scan nginx.conf                              # terminal only
caspar scan nginx.conf --report                     # + HTML (default format)
caspar scan nginx.conf --report -f dashboard        # + visual dashboard
caspar scan nginx.conf --report -f json             # + structured JSON
caspar scan nginx.conf --report -f sarif            # + SARIF (GitHub / CI)
caspar scan nginx.conf --report -f dashboard --online   # dashboard with charts via CDN
```

| Format | For | Content |
|---------|----------|----------|
| **terminal** | quick inspection | Compact, by severity (Critical→Low): score, bar, CIA, base→temporal, GEL/GRL, CVEs, location, recommendation. |
| **html** *(default)* | detailed analysis, sharing | Self-contained, offline, dark mode. Each issue is **collapsible** with a specific narrative, real justification for each submetric (not a generic "Medium" but *why*), an exploitation scenario with an example, **snippet of the real config** with the line highlighted, CVEs and CIS/CCE references. Filters by severity. |
| **dashboard** | executive overview, presentations | Visual panel with **gauges** (overall score, distribution), **donuts** (severities, CIA impact) and charts. `--online` uses ECharts via CDN (richer charts); without `--online` it is self-contained. |
| **json** | automation, pipelines | Complete structured dump of the result (all model fields). |
| **sarif** | GitHub Code Scanning | Integrates directly with the GitHub *Security tab* and CI tools that speak SARIF 2.1. |

The report is saved to `<project>/reports/` by default (or `-o <dir>`). On WSL2, open it with
`explorer.exe reports/ccss_*.html`.

---

## 7. Two ways to install a plugin: `add` vs `fetch`

Before scanning a service, a **plugin** is needed for it. There are two paths, for two
different scenarios — **they are not interchangeable**:

| | `caspar plugin add` | `caspar plugin fetch` |
|---|---|---|
| **Input** | a **file you already have** (`--source benchmark.pdf` or `.xml`) | a **service name** (`nginx`, `mongodb`, …) |
| **What it does** | extracts and installs from that file | **discovers and downloads** the benchmark from a public source, then (with `--then-install`) installs it |
| **Needs network?** | No | Yes (fetches from stigviewer.com) |
| **When to use** | you already downloaded the CIS PDF / STIG by hand, or you have your own benchmark | you don't want to look for the file — let CASPAR find it |

```bash
# add — from a local file (CIS PDF or DISA STIG XML)
caspar plugin add --source sources/benchmarks/CIS_PostgreSQL_13.pdf
caspar plugin add --source sources/stigs/U_Redis_Enterprise_6-x_STIG.xml

# fetch — from the name, automatic discovery
caspar plugin fetch --list                  # see the 43 available targets
caspar plugin fetch mongodb                  # only downloads (for inspection)
caspar plugin fetch mongodb --then-install   # downloads + installs in one step
```

In practice, **`fetch --then-install` is `add` without you having to get the file first** — under the hood,
`fetch` downloads the STIG, converts it to XCCDF, and hands it to exactly the same pipeline as `add`.
That's why the two share all the extraction logic; the only difference is *where the file comes from*.

Useful `add` flags (also applicable to what `fetch --then-install` runs underneath):
`--dry-run` (shows what it would extract without installing), `--no-llm` (heuristics only, no Ollama),
`-y` (no confirmation), `--verbose` (lists every extracted control).

---

## 8. PRACTICAL DEMONSTRATION

### 8.1 — Scenario: install a new service and scan it, from scratch

Suppose we want to assess a MongoDB but don't yet have a plugin for it. Historically we
would have to: find the right STIG, download it, and run `plugin add` by hand. With `plugin fetch`,
it's one command.

**Step 1 — see what's available (43 catalogued targets):**

```bash
caspar plugin fetch --list
```

```
  SERVICE         BENCHMARK                              SOURCE
  ────────────────────────────────────────────────────────────
  nginx           NGINX                                  stigviewer
  mysql           MySQL                                  stigviewer
  postgresql      PostgreSQL                             stigviewer
  mongodb         MongoDB Enterprise Advanced 8.x        stigviewer
  rhel9           Red Hat Enterprise Linux 9             stigviewer
  windows-server-2022  Microsoft Windows Server 2022     stigviewer
  ...  (43 targets: web/app, databases, containers, OSes, network)
```

**Step 2 — discover, download, and install automatically:**

```bash
caspar plugin fetch mongodb --then-install
```

Behind the scenes: it downloads the MongoDB STIG from `stigviewer.com/stigs/mongodb_enterprise_advanced_8x/export/json`,
converts it to XCCDF, extracts the ~55 rules (heuristics + Ollama LLM), generates the plugin, and populates the DB.

```
Fetching benchmark for 'mongodb'...
  ✓ Downloaded: /tmp/U_mongodb_enterprise_advanced_8x_V1R1_STIG.xml

Analysing U_mongodb_..._STIG.xml...
Identified: Mongodb (key_value — mongodb.conf)
STIG rules: 55 (12 high · 41 medium · 2 low)
Extracting controls...
  ✓ plugins/mongodb/{__init__,parser,rules,build_mongodb}.py

Plugin 'mongodb' installed successfully.
  Misconfigs: 16 | Chains: 2 | Narratives: 16/16
```

> The number of misconfigs/chains depends on the LLM model: `qwen2.5:14b` (default) extracts more and
> generates chains; a light model like `qwen2.5:1.5b` extracts fewer and may generate 0 chains (good for
> testing the flow quickly, not for production).

**Step 3 — confirm it's available:**

```bash
caspar targets
```

```
  PLUGIN         VERSION   BENCHMARK
  ──────────────────────────────────────────────
  apache-httpd   2.4       CIS Apache HTTP Server 2.4 Benchmark v2.3.0
  nginx          3.0       CIS NGINX Benchmark v3.0.0
  ...
  mongodb        1.0       U mongodb enterprise advanced 8x V1R1 STIG   ← new
```

**Step 4 — scan a MongoDB config (with a report):**

```bash
caspar scan /etc/mongod.conf                          # result in the terminal
caspar scan /etc/mongod.conf --report -f dashboard    # + visual panel in reports/
```

### 8.2 — A real, annotated scan (nginx)

Running `caspar scan test_nginx.conf` over a deliberately vulnerable nginx config:

```
  5.7/10  [Medium]  [file]  test_nginx.conf
  █████████████████░░░░░░░░░░░░░
  AV:N=Network  Au:N=None  ·  16 directives

  ISSUES  7 Medium

  5.7  add_header =                        C:P I:P A:N  AC:L
       Base 6.4 → Temporal 5.7  GEL:L GRL:W
       Without a Content-Security-Policy header, browsers apply only the
       Same-Origin Policy, which does not prevent XSS attacks…
       → Add a Content-Security-Policy header tailored to the application.

  5.0  keepalive_timeout = 65              C:N I:N A:P  AC:L
       Base 5.0 → Temporal 5.0  GEL:M GRL:H
       test_nginx.conf:12 [http]
       A high keep-alive timeout can lead to resource exhaustion…
       → Set 'keepalive_timeout' to 10 seconds or less. E.g. 'keepalive_timeout 10;'
```

How to read each block:
- **`5.7`** — temporal score (the bar is visual). **`[Medium]`** — severity category.
- **`C:P I:P A:N`** — impact: Confidentiality Partial, Integrity Partial, Availability None.
- **`Base 6.4 → Temporal 5.7`** — the temporal adjustment (GEL:L GRL:W) slightly lowered the base.
- **The location** (`test_nginx.conf:12 [http]`) points to the exact line and context.
- **`→`** is the actionable remediation recommendation.

### 8.3 — Generating the reports (the four formats, see §6)

```bash
caspar scan test_nginx.conf --report -f html         # rich (collapsible) HTML → reports/
caspar scan test_nginx.conf --report -f dashboard    # visual panel with gauges/donuts
caspar scan test_nginx.conf --report -f sarif        # GitHub Code Scanning / CI
caspar scan test_nginx.conf --threshold 7.0          # fail the pipeline if score > 7
```

Open the HTML or the dashboard in the browser to see the full narratives, the exploitation scenarios, and
the charts. On WSL2: `explorer.exe reports/ccss_test_nginx.conf_*.html`.

---

## 9. Demonstration via Docker (clean machine, no repo clone)

Ideal for a test machine: one command installs everything (images + wrapper).

```bash
# 1. install
curl -fsSL https://raw.githubusercontent.com/AFilipe-IT/CASPAR/master/install.sh | sh

# 2. install a target (uses the Ollama bundled in the :full image)
caspar plugin fetch mongodb --then-install

# 3. proof of persistence — a NEW container still sees the plugin
caspar targets                     # mongodb shows up

# 4. scan
caspar scan /path/to/mongod.conf --report -f html
```

**Persistence:** installed plugins and the database live in the Docker volume `caspar_data`,
so they survive across runs even though each container runs with `--rm`. The first time, the DB
is seeded from the canonical version embedded in the image.

**LLM model:** `--then-install` runs LLM-based extraction. By default it uses `qwen2.5:14b` (the same
model validated in the dissertation — high quality, but slow on CPU and ~9 GB download on first
use; it can take from minutes to hours depending on the number of rules). For quick tests:

```bash
CASPAR_MODEL=qwen2.5:1.5b caspar plugin fetch mongodb --then-install
```

(Light model = faster, but fewer misconfigs/chains extracted — good for validating the flow, not
for production.)

---

## 10. Validation script on the test machine

A script to confirm, on a clean machine, that **every** feature works
*end-to-end*. Each step states the **success criterion**. You only need Docker.

**0 — Install** (images + `caspar` wrapper on the PATH; no repo clone needed):

```bash
curl -fsSL https://raw.githubusercontent.com/AFilipe-IT/CASPAR/master/install.sh | sh
```
✓ *Success:* `caspar --help` lists the commands (scan, targets, plugin, diff, badge, explain, history, suppress, watch).

**1 — Basic scan + reports.** The wrapper mounts the **current** directory as `/workspace`, so
the file to analyze has to be in the cwd (or use `--live <service>` for an installed service):

```bash
caspar scan --live apache2                          # installed service (no file needed)
# or, for a file in the current directory:
cp /etc/nginx/nginx.conf .  &&  caspar scan nginx.conf
caspar scan --live apache2 --report -f dashboard    # visual panel → caspar_reports volume

# getting the report from the volume to the host (it's a Docker volume, not a direct path):
docker run --rm -v caspar_reports:/r -v "$PWD":/out --entrypoint cp \
  alfilipe/caspar:latest -r /r/. /out/
ls *.html                                           # opens in the browser
```
✓ *Success:* score 0–10 with issues by severity; the dashboard appears in `/reports/…` (on the volume) and
is copied to the host with the command above. *(If scanning a file gives `Not found`, confirm it
is in the directory you're running `caspar` from.)*

**2 — Unknown directive detection** (deterministic). In the same scan:

✓ *Success:* the `UNCOVERED DIRECTIVES` panel appears with directives that have no rule; risky ones
(e.g. `listen 0.0.0.0`, `debug ... on`) are marked `⚠ suspicious`. The score does **not** include them.

**3 — Discovery and catalog (`fetch`).**

```bash
caspar plugin fetch --list                 # 43 targets
caspar plugin fetch --search postgres      # fuzzy → postgresql, epas
```
✓ *Success:* the list shows 43 targets; the search suggests the relevant ones.

**4 — Install a plugin + persistence** (the decisive proof):

```bash
CASPAR_MODEL=qwen2.5:1.5b caspar plugin fetch mongodb --then-install   # light model for testing
caspar targets                                                         # in another container
```
✓ *Success:* `mongodb` shows up in `caspar targets` — installed in one container, visible in another,
because it persists in the `caspar_data` volume. (Without `--then-install`, fetch only downloads.)

**5 — Productivity commands.**

```bash
caspar explain keepalive_timeout --target nginx    # rule origin, without a scan
caspar scan nginx.conf --report -f json -o before
# … edit nginx.conf …
caspar scan nginx.conf --report -f json -o after
caspar diff before/ccss_*.json after/ccss_*.json  # what changed + delta
caspar badge after/ccss_*.json                    # markdown for the README
caspar history                                     # scores over time
```
✓ *Success:* `explain` shows CCSS/CVEs/narrative; `diff` shows resolved/new/delta;
`badge` prints shields.io markdown; `history` lists previous scans.

**6 — LLM assessment of unknown directives** (opt-in, needs Ollama → `:full` image):

```bash
caspar scan nginx.conf --assess-unknown   # RAG retrieves the knowledge ingested at build time
```
✓ *Success:* `UNCOVERED` directives get an LLM verdict with **low confidence** (separate,
never in the score).

> **Notes:** the `caspar_data` volume holds the DB+plugins, and `caspar_ollama_models` holds the model (the
> `install.sh` mounts both). Use `qwen2.5:1.5b` for quick tests; `qwen2.5:14b` (default) for
> quality — it's the same model validated in the dissertation. If something fails, see §19 (Troubleshooting).

---

## 11. Where the benchmarks come from (`plugin fetch`)

CASPAR discovers benchmarks from **stigviewer.com**, which exposes each STIG as structured JSON
at `/stigs/<slug>/export/json`. The fetcher converts that JSON into an XCCDF file (the standard DISA STIG
format), which `plugin add` already knows how to consume — that's why `fetch` and `add` share the whole
extraction pipeline.

The catalog (`config_assessment/fetch/catalog.json`) maps a friendly name (`mongodb`) to the stigviewer
slug, and covers **43 targets** across 5 categories: web/app servers, databases, containers, operating
systems, and network equipment. Some have a **fallback source** (if the primary fails, it tries the
next). stigviewer has 400+ STIGs in total — adding more is just adding `{ "slug": "..." }`
to the catalog.

> Note on other sources investigated: `ComplianceAsCode/content` (GitHub) only has OS-level content,
> and `public.cyber.mil` is a JavaScript SPA with no static links — that's why stigviewer is the
> only reliable *per-service* source.

---

## 12. Project numbers (the knowledge base)

There are **two** knowledge bases, not to be confused. The one the dissertation measures is the one
`caspar init` materializes from the 1.0.0 package (514 rules, 32 chains,
12 targets, `kb sha256:83b3ee01f415`). The `data/ccss_canonical.sql` file in this
repository — used by the Docker image and the reseed — stayed at the previous generation
(488 rules, 27 chains, `kb sha256:37087229989b`). Measured on 2026-11-15: the two
give the **same** ten corpus pairs (10.0 · 9.4 · 9.0 · 8.5 · 8.5 · 8.5 · 7.5
· 5.8 · 5.0 · 5.0) and the same counterparts at 0.0; they differ in the 26 rules and 5
chains that don't touch the corpus — and, because of that, in the digest. Anyone comparing **digests**
has to use the `caspar init` base, not the seeded one.

| Metric | `data/ccss_canonical.sql` (seed) | `caspar init` 1.0.0 (dissertation) |
|---------|---------------------------------|-----------------------------------|
| Plugins with rules (`caspar targets`) | 11 (no postgresql) | **12** |
| Catalogued misconfigurations | 488 | **514** |
| Attack chains | 27 | **32** |
| `kb sha256` in the manifest | `37087229989b` | **`83b3ee01f415`** |
| Precomputed version-exploits | 19 | 19 (version → CVEs/exploits mapping) |
| Targets available via `plugin fetch` | 43 | 43 (stigviewer.com) |
| Base DB version (for reseed) | 2 | 2 (`base_db_version` in the metadata) |
| Automated tests | 647 (back then) | to be re-measured |

Distribution of the 514 misconfigs across the 12 targets with rules: **azure-iac 220 · docker 57 ·
tomcat 49 · redis 36 · apache-httpd 35 · postgresql 26 · mysql 23 · nginx 18 · ubuntu 18 ·
ssh 17 · kubernetes 10 · dockerfile 5**. These numbers are **verifiable** — inspect the DB with
`sqlite3 ccss.db "SELECT target_name, COUNT(*) FROM misconfigurations GROUP BY target_name"`.

---

## 13. System requirements and expected times

The **runtime** (scan) is light; the **build-time** (LLM extraction) is the heavy part, because of Ollama.

**Requirements:**

| Resource | Needed |
|---------|-----------|
| Scan (runtime) | Python 3.11+, ~100 MB RAM. Deterministic, no GPU, no network. |
| Build with LLM (`plugin add`/`fetch --then-install`) | Ollama + model. `qwen2.5:14b` (default) ⇒ **~10 GB RAM** (less = slow swapping); `mistral:7b`, lighter, ⇒ ~5 GB. A GPU speeds things up a lot but isn't required. |
| Docker image `:latest` | **~545 MB** |
| Docker image `:full` (Ollama bundled) | **~4.5 GB** + the model (`qwen2.5:14b` ≈ 9 GB, downloaded automatically on first use into the volume) |

**Expected times (order of magnitude, on CPU):**

| Operation | Time |
|----------|-------|
| `caspar scan` | **~100–500 ms** (deterministic; scales with the number of directives) |
| Canonical DB seed (1st Docker start) | **< 1 s** |
| `plugin fetch <svc>` (download only) | **~1–3 s** |
| `plugin fetch --then-install`, 1st time | **+10–20 min** (Ollama model pull, ~9 GB) **+ minutes to hours** of extraction (1 LLM call per rule; ~40–70 s/rule on CPU with `qwen2.5:14b`) |
| Same with `CASPAR_MODEL=qwen2.5:1.5b` | **much faster** (~min), fewer rules/chains extracted — for testing the flow |

> Rule of thumb: on CPU, a 50-rule STIG with `qwen2.5:14b` easily takes **>1 h**. Use the light
> model to validate the flow and `qwen2.5:14b` (default) only when you want the final quality
> validated in the dissertation. The `scan` itself is always instant — the cost is paid once, at build time.

---

## 14. Attack chains in detail (real example)

An *attack chain* is a set of misconfigs that, **combined**, are worth more than the sum of the
parts: the chain's score is amplified by a factor. Real example from the DB (chain
`directory-traversal-chain`, apache-httpd target):

```
Chain: directory-traversal-chain            amplification ×1.5
├─ Options FollowSymLinks     [Base 5.8]  AV:N Au:N AC:M
└─ AllowOverride All          [Base 5.8]  AV:N Au:N AC:M
   Justification: AllowOverride All lets a user-controlled .htaccess
   override the config, and Options FollowSymLinks/Indexes widens
   what that config can reach — traversal via symlink + listing. Reaching
   RCE depends on which handlers the .htaccess can activate (strong risk of
   exposure/override, not guaranteed RCE).
```

Individually, each directive is a Medium (~5.8). Together, the chain applies ×1.5 because one enables
exploitation of the other. The report shows the amplified score, not the raw multiplier.

**Cap by impact type (deterministic).** The amplification is LLM-generated, but the **severity has
an auditable ceiling**: a chain whose combined impact is only Confidentiality
(info-disclosure / fingerprinting, no Integrity or Availability) is **capped at High (8.9)** — the Critical
band is reserved for chains that can tamper with or deny service (RCE, DoS). That's why
`info-disclosure-chain` (ServerTokens + ServerSignature) is 8.9 and not 9.9, while
`webdav-rce-chain` (has I and A) can be Critical. It's a rule, not a per-chain judgment call — if an
evaluator asks "why isn't this Critical?", the answer is the impact criterion (see `ccss.impact_capped_score`).

**Overall score explained.** Since the overall is `max(issue, chain)`, a high overall can come from a
*chain*, not an individual issue. The report shows **Highest Issue / Highest Chain / Overall
(from issue|chain)** — in the terminal and in the dashboard — so the top-line number is always explained.

The DB's 32 chains are generated at build time by LLM, then reviewed and curated in a per-plugin
`chains.json` (the human *ground truth*). The Apache chains' justifications were moderated so they don't
claim impacts without evidence (e.g.: no "privilege escalation" from a mere status+root).

---

## 15. CI/CD integration (GitHub Actions)

The SARIF format integrates directly with the GitHub *Security tab*. Example workflow:

```yaml
name: CASPAR Config Scan
on: [push, pull_request]
jobs:
  caspar:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Run CASPAR (fails if score > 7.0)
        run: |
          docker run --rm -v "$PWD:/workspace:ro" -w /workspace \
            alfilipe/caspar:latest \
            scan nginx.conf --report -f sarif --threshold 7.0 -o /workspace/reports

      - name: Upload SARIF to GitHub Security
        if: always()                        # upload even if the threshold fails
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: reports/
```

Notes: `--threshold 7.0` makes the job **fail** (exit 1) if the score exceeds it — use `if: always()` on
the upload step so the SARIF is still sent. `-o /workspace/reports` writes inside the mounted repository
(the image mounts `/workspace` read-only, so the output path has to be pointed there explicitly). For
programmatic JSON instead of SARIF, swap in `-f json`.

---

## 16. Productivity commands

Beyond `scan`, CASPAR has commands that operate on the results — useful in CI, iterative
hardening, and risk management.

**`fix` — assisted remediation (detect → fix).** Generates config fixes from the
`good_value` already in the DB. It only applies **literal, safe** values (e.g.: `keepalive_timeout 65`
→ `10`); prose guidance and absence rules stay as manual steps — it never corrupts the config.

```bash
caspar fix nginx.conf --dry-run     # shows the diff, doesn't write
caspar fix nginx.conf               # writes nginx.conf.fixed (original untouched)
caspar fix nginx.conf --in-place
```

**`promote` — teach CASPAR new directives.** Runs the LLM assessment of unknown directives
(§17, Layer 3) and **promotes** confirmed candidates to permanent rules in the DB, so future scans
detect them deterministically. The LLM's estimated impact feeds the metrics; the score is then
computed with the normal CCSS formulas. It marks the rule as promoted (review the `good_value` afterward).

```bash
caspar promote nginx.conf           # promotes the confirmed candidates
caspar promote nginx.conf -d flag   # a single directive only
```

**`report` — executive summary of multiple scans.** Merges several JSON files (e.g.: all the services
on one host) into a single view: worst offender, scores per target, totals.

```bash
caspar report reports/*.json
```

**`watch` — continuous audit (drift alert).** Watches a config file (or directory) and,
whenever the content changes, prints **one alert line** with the new score and what changed — **red
if risk got worse**, green if it improved. It doesn't repeat the full report (use `caspar scan` for that).
Runs in the background with the terminal free; deterministic content-hash detection (native Linux, WSL2,
and Docker volumes). Accepts `--profile` like `scan`. Stops with `Ctrl-C` (or `docker stop caspar-watch`).

Accepts **a file, a directory, or a service** as the target:

```bash
caspar watch /etc/nginx/nginx.conf              # a single file
caspar watch /etc/apache2/ --profile production # an entire DIRECTORY (alerts if any file changes)
caspar watch --live apache2                      # SERVICE: discovers the config and watches it (like scan --live)
caspar watch nginx.conf --log watch.log &        # background, terminal FREE; read with: cat watch.log
```

- **Directory:** you don't need to point to a specific file — give it the folder (`/etc/apache2/`) and
  CASPAR watches it recursively; any change to any file triggers a re-audit.
- **`--live <service>`:** you don't even need to know the path — CASPAR resolves the service's config
  folder (same mapping as `scan --live`) and watches it. Services: apache2, nginx, sshd, mysql, …
- **`--notify`:** besides the line in the watch's own terminal, it broadcasts worsening changes as a
  **system notification**, so whoever is editing the config **in another terminal** gets the warning. Three
  best-effort layers: `notify-send` (desktop popup) → `wall` (util-linux broadcast, Linux/SSH server) →
  **direct write to `/dev/pts/*`** (fallback that works where `wall` stays silent: WSL2, containers,
  systems without `utmp`). (In Docker, the wrapper shares `/dev/pts` + `utmp` with the host.)

```bash
caspar watch ~/demo/apache2.conf --notify &   # the alert pops up in any of your terminals
```

With `--log`, alerts are **appended** to the file (no color, grep-friendly) and the terminal stays free —
the recommended mode for background use. Without `--log`, alerts print colored in the terminal itself.

> **Docker:** use a **relative** path for `--log` (e.g.: `--log watch.log`, run from inside the
> folder you're analyzing). The wrapper mounts the current folder inside the container, so `watch.log`
> shows up in your folder on the host. An absolute path like `~/watch.log` does **not** work inside the
> container (the host's `~` isn't mounted) — CASPAR warns you with a clear message if you try.

Example output (a clean config that develops a misconfiguration and is then fixed):

```
[02:00:40] ○ watching httpd.conf — baseline 0.0/10 [None]
[02:00:41] ⚠ httpd.conf  0.0 → 8.9  [High]  +1 issue  ↑ ServerTokens=Full (7.1)
[02:00:45] ✓ httpd.conf  8.9 → 0.0  [None]  -1 issue
```

**`doctor` — database integrity.** Validates orphan rules, chains pointing to nonexistent
directives, out-of-range scores, reseed metadata. With `--strict`, it also audits narratives that
claim strong impact (RCE, privilege escalation…) **without** conditional language — for human
review, it never rewrites anything.

```bash
caspar doctor            # structural integrity (exit 1 if there's an error)
caspar doctor --strict   # + audit of overstated narratives
```

**`--profile` — baseline per deployment environment.** On `scan`, it adjusts the exposure (Access Vector)
used in scoring: `production`=Network (default), `internal`=Adjacent, `dev`=Local. An internal
service scores lower than one exposed to the internet (e.g.: nginx 5.7 production / 4.2 internal / 3.2 dev).

```bash
caspar scan nginx.conf --profile internal
```

**`diff` — compare two scans over time.** Reuses the JSON; shows resolved, new, and the score
delta. Exits with code 1 if the score **got worse** (good for blocking PRs that degrade the config):

```bash
caspar scan nginx.conf --report -f json -o before/
# … changes to nginx.conf …
caspar scan nginx.conf --report -f json -o after/
caspar diff before/ccss_*.json after/ccss_*.json
#   Score: 5.7 → 6.9  ▲ 1.2      ← the last change made it 1.2 points worse
#   Resolved: 1   New: 3
```

**`suppress` — accept a known risk.** Marks a misconfig as accepted (justification is
mandatory); future scans hide it with `--suppress-file` (or `.caspar-suppress.json` in the cwd):

```bash
caspar suppress keepalive_timeout -r "Approved by architecture on 2026-06-15"
caspar suppress --list
caspar scan nginx.conf --suppress-file .caspar-suppress.json   # keepalive hidden
```

**`explain` — a rule's complete origin, without running a scan.** Benchmark section,
CCSS submetrics, CVEs and narrative:

```bash
caspar explain keepalive_timeout --target nginx
```

**`history` — score evolution.** Every scan is saved to the DB; query the history:

```bash
caspar history                     # all recent scans
caspar history nginx.conf --last 5
```

**`trend` — quantified configuration drift.** `history` lists scans; `trend` shows the
**direction**: a sparkline per input, first→last score, and the verdict (risk went up/down/stable):

```bash
caspar trend            # all inputs with 2+ scans
caspar trend nginx      # only inputs containing 'nginx'
```
```
  ▂▄▆█▆▄▂▁  9.1 → 2.3   ▼ 6.8  (risk reduced)
      8 scans · 2026-06-20 → 2026-07-04 · /etc/nginx/nginx.conf
```

**`promote --stats` — measuring the learning cycle.** Rules promoted (candidate→rule via
`promote`) get **marked in the justification**, so the base can answer: how much of the knowledge
came from the cycle, and how much is still awaiting review (no `good_value`)? It's the empirical
evaluation metric for the human-in-the-loop cycle:

```bash
caspar promote --stats
```

**Reproducibility manifest.** Every scan records in the result (terminal footer + JSON
report) the CASPAR version, the knowledge base's SHA-256, and the target's rule count. **Same manifest +
same config ⇒ same scores, by construction** — anyone can audit the determinism claim directly
from the report itself, without trusting whoever generated it:

```
  reproducible: caspar 1.0.0 · kb sha256:83b3ee01f415 · 18 rules (nginx)
```

**`watch` — continuous drift audit (real-time alert).** Watches a file, a directory, or a
service and, whenever the config changes, prints **one alert line** with the new score and what changed —
**red if risk got worse**, green if it improved. Deterministic content-hash detection (native Linux,
WSL2, and Docker volumes). Runs in the background with the terminal free; stops with `Ctrl-C` (or
`docker stop caspar-watch`). See §17-B for the engineering behind it.

Three targets:

```bash
caspar watch /etc/nginx/nginx.conf              # a single file
caspar watch /etc/apache2/ --profile production # an entire DIRECTORY (alerts if any file changes)
caspar watch --live apache2                      # SERVICE: discovers the config and watches it (like scan --live)
```

Two delivery modes (background):

```bash
caspar watch nginx.conf --log watch.log &        # alerts to a file (no color, grep-able); clean terminal
caspar watch apache2.conf --notify &             # system notification — reaches ANY of the user's terminals
```

Example (clean config that develops misconfigs and is then fixed):

```
[02:00:40] ○ watching apache2.conf — baseline 0.0/10 [None]
[02:00:41] ⚠ apache2.conf  0.0 → 8.9  [High]      +1 issue  ↑ ServerTokens=Full (7.1)
[02:00:44] ⚠ apache2.conf  8.9 → 10.0 [Critical]  +1 issue  ↑ User=root (8.7)
[02:00:49] ✓ apache2.conf  10.0 → 0.0 [None]      -2 issues
```

**`badge` — score badge for README** (shields.io style):

```bash
caspar badge reports/ccss_nginx.json          # markdown to paste into the README
# ![CASPAR Score](https://img.shields.io/badge/CASPAR-5.7%2F10-yellow)
```

**`plugin fetch --search` — fuzzy search in the catalog** (avoids guessing the slug):

```bash
caspar plugin fetch --search postgres         # suggests postgresql, epas
```

**Differentiated exit codes (CI).** `--exit-code` on scan gives **2** if there's a Critical, **1** if above
the `--threshold`, **0** otherwise — fine-grained control for pipelines:

```bash
caspar scan nginx.conf --exit-code --threshold 7.0
```

**Automatic (Docker, no flags).** Three behaviors the wrapper/image handle on their own:

- **Version in `--live` mode** — the container is isolated and doesn't have the service binary, so the
  wrapper runs `apache2 -v` / `nginx -v` **on the host** and injects `--service-version`, so
  CVE/exploit cross-referencing works (`🔎 Detected version on host: apache2 2.4.xx`).
- **Reports on the host** — with `--report`, files go to `./reports/` in your current directory
  (not to a Docker volume), so they show up right next to you.
- **Versioned reseed** — when you pull a new image, the base DB in your `caspar_data` volume is
  updated automatically on the next command (fixed justifications, new built-in rules),
  **preserving** the plugins you installed. No `docker volume rm`, nothing lost.

---

## 17. Unknown directive detection

**The problem:** CASPAR only detects misconfigurations that are in the knowledge base (the benchmark).
A new directive — introduced in a newer version of the service, from a third-party module, or
simply outside the benchmark — would have no rule and would be **invisible** to the scanner. The parser
reads it, but nothing examines it.

The solution works in **three layers**, designed to **not break the runtime's determinism**:

**Layer 1 — surfacing (deterministic, always on).** Every parsed directive that has no
rule in the base (neither *value* nor *absence*) is reported in an `UNCOVERED DIRECTIVES` panel. It isn't
scored — it's a coverage gap, made visible. Pure set-difference, no LLM.

**Layer 2 — heuristic triage (deterministic).** Among the uncovered ones, it flags *suspicious* ones via **14
auditable value patterns** + **27 security-related names** + **15 non-production names**: broad exposure
(`*`, `0.0.0.0`, `0.0.0.0/0`, `https://*`), obsolete protocols/ciphers (`TLSv1.0`, `SSLv3`, `RC4`,
`MD5`), plaintext secrets (`password=`, `api_key=`), shell in the value (`/bin/bash`, `eval`), `666`/`777`
permissions, temporary paths (`/tmp`, `/dev/shm`), non-production values (`trace`, `verbose`,
`development`), or a security-related directive name (`ssl`, `auth`, `cors`, `privilege`…) set to
`off`. Everything is **anchored to the whole value** to avoid false positives in token lists (e.g.:
`AddLanguage no .no`). Still no LLM.

```
UNCOVERED DIRECTIVES  (5)  3 suspicious
  ⚠ listen = 0.0.0.0:8080          ← binds to all interfaces (0.0.0.0)
  ⚠ weird_perm = 0777              ← world-writable permissions (777)
  ⚠ experimental_debug_mode = on   ← directive name suggests non-production ('debug')
  · worker_processes = 1
  · worker_connections = 1024
```

**Layer 3 — LLM + RAG assessment (non-deterministic, opt-in via `--assess-unknown`).** For each
unknown directive, the LLM (Ollama) is *grounded* in the **target's knowledge base** — the plugin's
benchmark, the service's manual ingested at build time, and the shared NISTIR 7502 (CCSS) reference — and
estimates whether it's a misconfiguration, with impact and justification. The results are **low-confidence
candidates, never added to the CCSS score**: they appear marked separately. It's essentially "generating a
candidate rule at scan time", which you can then validate and promote to the base with `caspar promote`.

**Knowledge is built once, consulted always.** This is the key point of CASPAR's RAG model:
you do **not** load documents on every scan. Knowledge is ingested at **build time** — when you add
the plugin — and is stored in the plugin's folder. Then, on any scan, `_find_knowledge_docs` discovers
those documents **from disk** (resolving `apache-httpd`↔`apache_httpd`) and the LLM retrieves from them. No
flag is needed: the RAG already has the knowledge it needs.

```bash
# BUILD-TIME — ingest the knowledge once, when adding the plugin
caspar plugin add -s CIS_Apache.pdf --manual manual_apache.pdf
caspar plugin add -s CIS_Apache.pdf --manual https://archive.apache.org/dist/httpd/docs/manual.pdf

# RUNTIME — Layer 3 already retrieves from the built knowledge, nothing passed in
caspar scan nginx.conf                    # Layers 1+2 (deterministic)
caspar scan nginx.conf --assess-unknown   # + Layer 3 (LLM+RAG, knowledge from disk)
```

`--manual` accepts **a local file OR a URL** (the service's manual, a STIG, text, or **PDF** — via
`pdftotext`, already in the image; e.g. the Apache docs at `archive.apache.org`). The document is copied to
the plugin's folder as `manual_*`, *chunked* by structure (headings/paragraphs), and indexed by TF-IDF; the
sections most relevant to each directive are retrieved and injected into the LLM prompt. `_CombinedRAG`
merges all the target's indexes (benchmark + manual + NISTIR), so the LLM answers grounded in all of them.

> **Escape hatch:** there's still `scan --assess-unknown --docs <doc>` to add an *ad hoc*
> extra document to a single scan, without ingesting it permanently. It's the exception, not the main
> mechanism — the normal path is `plugin add --manual`, which builds the base once.

**What about plugins already installed?** `caspar plugin manual <target> <path|url>` ingests the manual at
any time — the retroactive path for plugins added before the manual existed (or via
`fetch` without `--manual`):

```bash
caspar plugin manual nginx https://nginx.org/en/docs/dirindex.pdf
caspar plugin manual apache-httpd ./manual_apache.pdf
```

> **Design boundary (important for the defense):** RAG lives in **build-time** (ingestion) and in
> **Layer 3 (opt-in)** — **never** in the deterministic runtime scoring. More knowledge improves
> *rule extraction* and *assessment of unknowns*, but **by design it does not change the CCSS scores**
> (which are pure, reproducible arithmetic). `CCSS`/NISTIR is the *formula*; ingesting it into the base helps
> the LLM *justify* submetrics, not *calculate* the score.

> **Honesty note:** this is **not** a "zero-day detector". An unknown directive may be
> new, third-party, a typo, or perfectly benign — the mechanism reveals *coverage gaps* and,
> optionally, gives an informed guess. It never promises to detect unknown exploits, and that's why
> it preserves the credibility of the deterministic scoring: the LLM stays confined to clearly
> labeled candidates, outside the score.

---

## 17-B. `watch` engineering — problem → solution → how it was solved

This section documents the path of the **continuous audit** feature (`caspar watch`), from
requirement to final state. It's deliberately narrative: each line is an engineering decision with its
*why*, and most of the problems only surfaced when **validating in a real environment** (the test VM), not in
unit tests — which is the central lesson.

### Requirement

> *"Enable an automatic audit mode: when a config changes, trigger an alert about a possible
> misconfiguration and the impact it could have (content already in the database)."*

### The design decisions (problem → solution)

| # | Problem | Solution | How it was solved |
|---|--------------|---------|------------------|
| 1 | Detect changes without violating the *deterministic runtime* invariant | **Content-hash polling** loop, not `inotify` | I/O-only core (`core/watch.py`) that emits `ChangeEvent`; scoring still goes through `runtime.scan` (zero-LLM, zero-network). Works the same on native Linux, WSL2, and Docker volumes |
| 2 | A full report on every write is noise | A compact **single alert line**: score, delta, and the culprit directive | `_watch_alert_line`: red if the *aggregate* risk got worse, green if it improved, neutral if unchanged. Single criterion (global score) → defensible |
| 3 | In the background, `tail -f` duplicated lines and "locked" the prompt | **`--log FILE`** flag: alerts to a file (no color, grep-able); terminal only gets one pointer line | Replaces the `> log & tail -f` recipe; the daemon becomes stoppable with `docker stop caspar-watch` |
| 4 | Watching a **service** required knowing the config path | **`--live <service>`** flag | Reuses the `scan --live` resolver (`apache2 → /etc/apache2/…` mapping); labels the alert by service name |
| 5 | Covering new configs from an update | **Unknown directive detection** (§17) already runs on every re-scan | Deterministic Layers 1+2; `watch` inherits them automatically |

### The 6 Docker integration bugs (only visible running on the VM)

`watch` runs inside an isolated container. Every host/container boundary revealed a bug that **unit
tests couldn't catch** — and each was fixed with its own commit:

| # | Symptom on the VM | Root cause | Fix |
|---|---------------|-----------|----------|
| 1 | `watch /etc/apache2/…` → *"Not found"* | The wrapper only mounted the host's `/etc` with `--live` | Mount `/etc:ro` for `watch` too (it's a *live* view → polling sees the edits) |
| 2 | `--log ~/w.log` → traceback | The host's `~` doesn't exist inside the container | Clean error with guidance, instead of a traceback |
| 3 | `--log watch.log` → *"Read-only file system"* | The cwd is mounted `:ro` (correct for `scan`) | Mount the cwd `:rw` **only** for `watch --log` |
| 4 | `watch --live apache2` → *"No such option: --service-version"* | The wrapper injects `--service-version` for every `--live`, but `watch` didn't declare it | `watch` now accepts `--service-version` and passes it to the scan |
| 5 | Only worked from inside the config's folder | The wrapper only mounted the cwd | The wrapper detects the target's path, mounts **its folder**, and rewrites the argument to `/workspace/…`. Works from any directory |
| 6 | `--notify` silent on WSL2 | `wall` depends on `utmp`, which WSL2 doesn't populate | **Fallback**: write directly to `/dev/pts/*` (what `wall` does underneath, without `utmp`) → works on WSL2, containers, and real Linux |

### Final state

From the idea "automatic audit" to a production-grade feature: **3 targets** (file /
directory / `--live`), **compact colored alert**, **`--log`** and **`--notify`** for background use, a
stoppable daemon, and it works from any folder. **16 dedicated tests**; the three-layer notification
(`notify-send` → `wall` → write to `/dev/pts`) is robust and environment-independent.

> **Lesson for the dissertation:** passing unit tests prove the logic; **only empirical validation on
> the target machine reveals the boundary problems** (host/container, permissions, environment). The six bugs
> above are exactly that kind of rigor — each reproduced, diagnosed, and fixed with evidence.

---

## 18. Creating a plugin from scratch (advanced users)

Besides `add` (from a file) and `fetch` (discovery), you can write a plugin by hand — useful for a
service not in the catalog, an unusual config format, or a proprietary benchmark. A plugin is a
directory under `config_assessment/plugins/<service>/` with four files:

```
config_assessment/plugins/myservice/
├── __init__.py          # registers the plugin (register_plugin) + metadata
├── parser.py            # reads the config → list of Directive(name, value, file, line, context)
├── rules.py             # infers the SystemProfile (AV/Au) from the directives
└── build_myservice.py   # ENTRIES: list of (directive, bad, good, section) → populates the DB
```

Fastest path — **copy an existing plugin and adapt it**:

```bash
cp -r config_assessment/plugins/nginx config_assessment/plugins/myservice
# edit:
#  __init__.py      → change target_id/service_name/config_filenames
#  parser.py        → adapt to the config format (key-value, blocks, etc.)
#  build_*.py       → replace ENTRIES with your rules (directive, bad, good, section)
# then run the plugin's build to populate the DB from the ENTRIES
caspar targets                                            # confirm it shows up
```

`parser.py` already has reusable generic parsers (`config_assessment/parsers/`) for
key-value formats — in most cases it's just delegating. `rules.py` defines how the service is exposed
(network/local, authentication) for the AV/Au calculation. See `plugins/nginx/` as a minimal reference and
`plugins/apache_httpd/` as a complete example (with chains and narratives).

---

## 19. Troubleshooting — common errors

| Symptom | Likely cause | Solution |
|---------|----------------|---------|
| `Ollama not reachable at http://localhost:11434 — falling back to stub client` and **0 controls** extracted | The command ran without Ollama available (or on the `:latest` image instead of `:full`) | Use the `:full` image (has Ollama bundled) or start Ollama; the wrapper routes `plugin add`/`fetch --then-install` to `:full` automatically. |
| `model 'X' not found` from Ollama | The requested model isn't downloaded | `ollama pull <model>`, or pass `CASPAR_MODEL=<already installed model>`. In the `:full` image the entrypoint pulls it automatically. |
| `plugin fetch` fails with a network/HTTP error | stigviewer.com unreachable | Download the STIG by hand and use `caspar plugin add --source file.xml`. Some targets have an automatic fallback source (apache, mongodb, postgresql, rhel9, sqlserver, windows-server-2022). |
| `Error: cannot create report directory … Read-only file system` | `-o` pointing to a non-writable path | Use a path **relative** to the directory you're running `caspar` from (e.g. `-o reports_dir`), or omit `-o`. |
| `Warning: '…' is inside the container` | `-o` is absolute (e.g. `/tmp/x`): via Docker only the working directory is connected to your machine, everything else is lost on `--rm` | Use a path relative to the directory you're running `caspar` from. |
| `attempt to write a readonly database` / `permission denied` on `caspar_data` | Stale volume, created by an older image with a different owner (root) | CASPAR already **falls back automatically** to `/tmp` (non-persistent) and warns. To restore persistence: `docker volume rm caspar_data` and let the entrypoint recreate it. |
| The report (`--report`) doesn't show up on the host machine | Older version wrote inside the container (ephemeral) | Fixed: reports go to the `caspar_reports` volume (`CASPAR_REPORTS_DIR=/reports`). `docker pull` the latest image. See the file with `docker run --rm -v caspar_reports:/r --entrypoint ls alfilipe/caspar:latest /r`. |
| Plugin installed but `caspar targets` **doesn't show it** | The scan DB is out of sync, or the plugin was written inside the container without a volume | Confirm you're running with `-v caspar_data:/home/caspar/data`; a `plugin add`/`fetch` without that volume is lost on `--rm`. Check the DB: `sqlite3 ccss.db "SELECT target_name FROM misconfigurations GROUP BY target_name"`. |
| `pdftotext: command not found` on `plugin add` of a PDF | Missing poppler-utils | `sudo apt-get install poppler-utils` (the Docker image already has it). |

---

## 20. Positioning vs other tools

> **Note:** this table is *conceptual positioning*, not a benchmark. It reflects CASPAR's design;
> the third-party columns are our high-level reading, not a comparative test. Always confirm
> each tool's current capabilities at its own source.

| Tool | Approach | Quantitative scoring (CCSS) | Reproducible |
|------------|-----------|:---:|:---:|
| **CIS-CAT** | Compliance scanning (pass/fail vs CIS) | No (scores % compliance) | Yes |
| **OpenSCAP** | XCCDF/OVAL assessment | No | Yes |
| **Trivy** | Vulnerability (CVE) scanning in images/IaC | No (uses CVSS from CVEs, not from config) | Yes |
| **CASPAR** | **Quantitative configuration risk scoring (CCSS)** | **Yes** | **Yes (build/runtime)** |

CASPAR's distinction isn't "detecting" deviations (several tools do that well) but **quantifying the
risk** of each one on a comparable 0–10 score, with attack chains and CVEs — and doing so in a
deterministic and auditable way.

---

## 21. Roadmap / future work

> Directional vision, subject to validation. Not commitments.

- **Infrastructure-as-Code:** extend the scan to Terraform, Kubernetes YAML, and Dockerfiles (today the focus
  is config of already-installed services).
- **Offline mode for `fetch`:** local cache / mirror of STIGs for when stigviewer.com is
  unavailable (today the fallback is manual via `plugin add`, or automatic via a secondary source).
- **Confidence score per misconfig:** expose a certainty measure for the LLM extraction (e.g. consensus
  across multiple generations), for transparency about the build's non-determinism.
- **OSCAL / GRC export:** interoperate with enterprise compliance tools (Vanta, Drata) via
  NIST's OSCAL format.
- **Scoring refinement:** calibrate the submetrics with more CCE ground truth (today only
  apache-httpd has CCE for calibration).

*(Already implemented in this line:* `diff`, `suppress`, `history`, `explain`, `badge`, `fetch --search`,
differentiated exit codes, `fix` (remediation), `promote` (learning directives), `report` (merge),
`doctor` (integrity + narrative audit), `--profile` (environment baseline), and the
**complete `watch`** — continuous audit with 3 targets (file/directory/`--live`), compact alert,
`--log` and `--notify` (see §16 and the engineering in §17-B). Layer 2 triage strengthened to 14
value patterns — see §17.)*

---

## 21-A. Azure IaC — Terraform / Bicep / ARM (vocabulary mapping)

The challenge this target solves: CIS Azure writes controls in **portal** language ("Ensure
that 'Secure transfer required' is set to 'Enabled'"), but a `.tf` says `https_traffic_only_enabled`
and a `.bicep`/ARM says `supportsHttpsTrafficOnly`. Direct extraction would produce rules that never
match. The `azure-iac` build (`plugins/azure_iac/build_azure.py`) adds a **vocabulary
mapping** stage: the LLM, grounded via RAG in the benchmark section, emits the exact attribute
in each language + CCSS metrics → **one control = two rules** (terraform vocabulary + ARM), one
build serves all three languages. Honesty checks: "portal-only" controls are counted and skipped;
mappings with impact C:N/I:N/A:N or implausible names are rejected (observed with qwen2.5:7b).

```bash
# build (once, needs Ollama):
python -m config_assessment.plugins.azure_iac.build_azure \
  -b CIS_Microsoft_Azure/CIS_..._Storage_...pdf --model qwen2.5:14b --dry-run  # review first
# scan (deterministic, always):
caspar scan main.tf          # detects azurerm; findings with exact line + resource
caspar scan main.bicep
caspar scan azuredeploy.json
```

Parsers: `parsers/hcl_flat.py` (HCL subset, stdlib), `parsers/bicep_flat.py`, `parsers/arm_json.py`
— all three flatten to the same Directive model (leaf name; parents in the context). The
extraction's non-determinism stays confined to the build (as always); the DB freezes it and the
manifest attests to it.

---

## 21-B. IaC — Kubernetes and Dockerfile

The framework generalizes from runtime daemons to **Infrastructure-as-Code** without touching the core: two
generic parsers (`parsers/yaml_flat.py` flattens YAML manifests into Directives with context
`spec.containers[0].securityContext`; `parsers/dockerfile.py` emits instructions + synthetic
directives such as `from_tag=latest`) and two plugins (`kubernetes`, `dockerfile`) with **curated CIS
rules** and hand-reviewed CCSS metrics — 100% deterministic build (`build/curated_build.py`, no
LLM anywhere in this path).

```bash
caspar scan deployment.yaml     # privileged, hostNetwork, runAsUser 0, SYS_ADMIN…
caspar scan Dockerfile          # missing USER = root by default (absence rule!), implicit :latest
```

Highlights for the defense: `FROM ubuntu` **without a tag** is detected as implicit `:latest`; the
absence of `USER` triggers the existing absence-rule machinery; and the curated chain
`privileged+hostNetwork → node takeover` shows the amplification in IaC. All with exact line and context
in the report.

---

## 21-C. OS hardening — Ubuntu (config-based subset) + OpenSCAP baseline

The `ubuntu` target covers the **config-based subset** of CIS Ubuntu 22.04 L1 Server: kernel/network
hardening via `sysctl` (`/etc/sysctl.conf`, `sysctl.d/`) and password policy via
`/etc/login.defs`. Curated, deterministic, **separate from the `ssh` plugin** (which already covers `sshd_config`).

```bash
caspar scan /etc/sysctl.conf                       # real hardening of the machine
caspar scan test_target/ubuntu_demo/sysctl.conf    # demo fixture
```

**Scope boundary (a thesis finding):** OpenSCAP assesses the **live system state** (permissions,
kernel modules, running services); CASPAR assesses **configuration files**. The fair comparison
(`scripts/baseline_compare.py --oscap`) is on the overlapping subset — the controls both
read from a file. There, CASPAR's differential (reproducible CCSS score + narrative) contrasts with
OpenSCAP's binary pass/fail. Note: running OpenSCAP on WSL gives `notapplicable` (the OVAL probes
need a real system); for pass/fail numbers a provisioned Ubuntu VM is needed.

---

## 22. Where to make changes (quick map)

| I want to… | File |
|--------|----------|
| Add a target to `fetch` | `config_assessment/fetch/catalog.json` (just the slug) |
| Understand the download logic | `config_assessment/fetch/benchmark_fetcher.py` |
| Change benchmark extraction | `config_assessment/build/benchmark_extractor.py` |
| RAG: index benchmark / manual / CCSS | `config_assessment/build/rag.py` + discovery/ingestion in `cli/_knowledge.py` |
| Unknown directive detection rules | `config_assessment/core/unknown_directives.py` |
| Change CCSS formulas / chain impact cap | `config_assessment/core/ccss.py` |
| Environment profiles (production/internal/dev) | `config_assessment/core/runtime.py` (`ENV_PROFILES`) |
| Assisted remediation (`caspar fix`) | `config_assessment/reports/remediation.py` |
| Continuous audit (`caspar watch`) — loop and alert | `config_assessment/core/watch.py` + `cli/commands/scan_cmds.py` |
| DB integrity / narrative audit | `config_assessment/core/db/doctor.py` |
| Moderate Apache chain justifications | `config_assessment/plugins/apache_httpd/chains.json` |
| Add a CLI command | `cli/commands/*_cmds.py` (+ register in `cli/main.py`) |
| Change a report (HTML/dashboard/SARIF) | `config_assessment/reports/` |
| Versioned DB reseed (bump when changing the canonical) | `config_assessment/core/db/reseed.py` |
| See a plugin's interface | `config_assessment/plugins/<service>/` |
| Docker config / persistence / version-on-host | `docker/caspar/` + `install.sh` |

---

## 23. Executive summary

CASPAR turns a security benchmark (CIS/STIG) into a configuration scanner with reproducible risk
scoring. The **build-time (LLM, once) / runtime (deterministic, always)** separation gives it
auditability. The **`plugin fetch`** command closes the last manual step: it discovers and installs the
right benchmark for 43 targets with one command, and plugins persist in Docker. The result is a
report prioritized by real risk — not a list of rules, but *"this is what matters, and why"*.
