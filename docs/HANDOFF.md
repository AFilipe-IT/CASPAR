# CASPAR — Continuation Briefing (handoff)

> **Purpose:** hand this file to an AI (or to yourself, on another session/machine) at the
> start. It summarizes, with VERIFIED FACTS, what the project is, where it stands, the
> decisions and invariants that must not be violated, and what's left. For detail:
> [README.md](../README.md) (showcase + commands, with the numbered 01-06 reading order),
> [02_GUIA_CASPAR.md](02_GUIA_CASPAR.md) (user/demo),
> [05_GUIA_TECNICO.md](05_GUIA_TECNICO.md) (internal architecture),
> [03_GUIA_VM_UBUNTU22.md](03_GUIA_VM_UBUNTU22.md) (setup + Docker build + testing everything).
>
> **Last updated:** 2026-07-18. If the numbers below diverge from the repo, the repo wins — run
> the commands in the "Verification" section and update this file.
>
> **Post-closure addendum (INForum 2026):** the paper "Configuration Vulnerability Meter"
> (submission 58) was reviewed — 2× weak accept, 1× weak reject. The feedback produced two new
> pieces of evidence (NISTIR 7502 replication 18/18 and an LLM-extraction determinism experiment)
> and a writing-obligations checklist for the thesis.
>
> **Post-defense update (2026-11-29):** the dissertation was submitted and defended, final grade
> **17/20**. The practical and writing work described below is complete. This file stays as a
> historical/technical reference for anyone picking the codebase back up for further
> development — not as an active to-do list.

---

## 1. What CASPAR is

A Python framework that reads a service's configuration (file, directory, installed service,
Docker image, **or IaC file**), checks it against a security benchmark (CIS / DISA STIG) and
assigns each issue a **CCSS 0–10** score (Common Configuration Scoring System, **NISTIR 7502**)
— with a narrative, real CVEs (NVD + CISA KEV), and *attack chain* detection.

**The central architectural decision (the academic argument):** a strict **build-time / runtime**
separation.

- **Build-time** (runs ONCE, per service): local LLM (Ollama), RAG over the knowledge base,
  network lookups. Produces rules + scores saved to SQLite. Non-deterministic, heavy,
  offline-after-running.
- **Runtime** (every scan): parse → exact lookup → CCSS arithmetic → report.
  **100% deterministic, zero LLM, zero network.** Same input ⇒ same score, always — and this is
  **auditable** via the *reproducibility manifest* (see §5).

Status: **INForum 2026 submission already submitted**; dissertation since defended (see addendum
above). Original focus at the time of writing: dissertation (empirical evaluation) + IaC
extension.

---

## 1b. Feature inventory (what the project DOES)

A capability overview — the *what*, before the *where* (§4) and the *how-not-to-break-it* (§6).

**Analysis / scoring (core):**
- **CCSS 0–10** score per misconfiguration (NISTIR 7502), deterministic and reproducible; base +
  temporal (CVE GEL/GRL).
- **4 input modes:** file · directory (follows `include`s) · installed service (`--live`) ·
  Docker image (`docker://`).
- **Attack chain detection** — combinations of misconfigs that amplify each other (amplified
  score, not summed); 32 chains in the DB.
- **Real CVE enrichment** — NVD + CISA KEV, cross-referenced by detected version; exploits
  (Exploit-DB) when a version is available.
- **Unknown-directive detection (3 layers):** L1-2 deterministic (surfacing + heuristic triage,
  always on); L3 opt-in (`--assess-unknown`) uses LLM+RAG and produces low-confidence candidates
  **never added to the score**.
- **Environment profiles** (`--profile production|internal|dev`) adjust the exposure (AV) used
  in scoring.

**Supported targets (12):** apache-httpd, nginx, ssh, mysql, postgresql, redis, tomcat,
docker (daemon), ubuntu (OS hardening — sysctl/login.defs) · **IaC:**
kubernetes, dockerfile, azure-iac (Terraform/Bicep/ARM). Sources: CIS Benchmark
(PDF), DISA STIG (XCCDF), curated. Parsed formats: key-value, YAML,
Dockerfile, HCL, Bicep, ARM JSON.

**Evaluation / baselines** (`scripts/`): `evaluate.py` (KB composition, MAE vs
CCE, recall on fixtures); `baseline_compare.py` (CASPAR vs **Trivy** on IaC/
Docker; CASPAR vs **OpenSCAP** `--oscap` on Ubuntu OS). See §7.

**Plugin management (build-time):**
- `plugin add` (extracts rules from a CIS PDF or XCCDF STIG via LLM+RAG),
  `plugin fetch` (downloads public STIGs — catalog of **44 services** —,
  `--then-install`), `plugin manual` (ingests a service manual into the RAG base).
- `build_azure` — extraction + **vocabulary mapping** (portal→IaC, §6.7).
- `curated_build` — deterministic build for curated rulesets (k8s/dockerfile).

**Reports and output:**
- Colored terminal; rich **HTML**; **dashboard** (offline/online); **JSON**;
  **SARIF** (integrates with GitHub Code Scanning / PR annotations).
- **CI gates:** `--threshold`, `--exit-code` (Critical→2, >threshold→1).
- `report --merge` (multi-scan executive summary); `badge` (shields.io).

**Lifecycle / operation:**
- `watch` — continuous auditing (file/dir/`--live`), 1-line alert on change,
  `--log`, `--notify`; `history` (logs every scan); **`trend`** (score drift
  over time, sparkline).
- `fix` — assisted remediation (rewrites unsafe values; manual steps).
- `promote` — candidate (L3) → permanent deterministic rule; **`--stats`**
  measures the learning cycle.
- `suppress` — accept a known risk (excluded from future scans/exit-code).
- `explain` — a rule's full provenance (CIS section, CCSS, CVEs, narrative),
  no scan needed; `diff` (delta between two JSON scans); `doctor` (DB integrity).

**Cross-cutting guarantees:**
- **Reproducibility manifest** on every scan (§5) — auditable score.
- **Build-time RAG** — knowledge ingested once, looked up every time (§5).
- **Docker persistence** — plugins/DB survive `--rm` via the `caspar_data` volume.
- **823 tests** (+39 frontend) + CI; runtime **offline and deterministic** by construction.

---

## 2. Status at last verification (2026-07-18)

- **Branch:** `master`, clean working tree (everything committed) at the time.
- **Tests:** **623** collected, all green offline (includes the 18 from NISTIR
  7502 §4, `test_nistir7502_examples.py`, added 2026-07-14). CI on GitHub
  Actions (`.github/workflows/ci.yml`) runs the full suite on every push (it's
  offline-safe).
- **Canonical DB** (`data/ccss_canonical.sql`, restores to `ccss.db`): **488
  rules / 27 chains** across **11 targets** (2026-07-31 snapshot; the live
  `ccss.db` had since gained a 12th target, `postgresql`, 26 rules/5 chains,
  added to measure §4.2 of 06_VALIDACAO.md — **not yet propagated to the
  canonical snapshot** at that time, which still reflected the original 11
  targets until deliberately regenerated):

| Target | Rules | Rule provenance |
|---|---|---|
| apache-httpd | 35 | LLM (validated by MAE vs CCE) |
| nginx | 18 | LLM (manual review) |
| ssh | 17 | LLM |
| mysql | 23 | LLM |
| redis | 36 | STIG |
| tomcat | 49 | STIG |
| docker | 57 | LLM (daemon runtime config) |
| **ubuntu** | 18 | **curated** (CIS Ubuntu 22.04 L1, config subset) |
| **kubernetes** | 10 | **curated** (CIS K8s §5) |
| **dockerfile** | 5 | **curated** (CIS Docker) |
| **azure-iac** | 220 | **LLM + vocabulary mapping** (CIS Azure) |

- **3 knowledge provenances**, all feeding the SAME deterministic scoring:
  **LLM-extracted** · **curated** · **promoted** (`promote` cycle).

---

## 3. Environment

- **Directory:** `~/caspar/` (WSL2 Ubuntu). Venv at `.venv/`.
- **Command:** `caspar` (via `pip install -e .`) or `python -m cli.main …`.
  ⚠️ There is no global `python` with deps installed — **always** use the venv:
  `source .venv/bin/activate` (or `.venv/bin/python -m …`).
- **Runtime deps:** pydantic, click, **pyyaml** (K8s parser). Build: openpyxl,
  requests, pypdf. System: `poppler-utils` (pdftotext), `sqlite3`.
- **LLM:** local Ollama. `qwen2.5:14b` (best) or `7b` (~3-4× faster).
  ~1-2 min/section on the 14b on this machine (modest CPU/GPU) — LLM builds are
  slow and RAM-hungry (14b ≈ 9GB). **Always run tests one process at a time**
  (5 parallel pytests once exhausted RAM and crashed WSL).
- **DB:** `ccss.db` (SQLite) at the repo root; never committed (`*.db` gitignored),
  restored from the dump.

---

## 4. Architecture — what to touch where

**`config_assessment/core/`** — generic, depends on NO specific service:
- `target.py` — the `Target` interface (4 methods: `detect`, `parse_config`,
  `get_profile`, `metadata`). **Adding a target = creating a plugin, zero
  changes to the core.**
- `models.py` — dataclasses (Directive, Misconfiguration, SystemProfile,
  ScanResult[has `manifest`], AttackChain, TargetMetadata).
- `ccss.py` — NISTIR 7502 formulas (base_score, temporal_score). **Pure
  arithmetic — the deterministic heart.**
- `runtime.py` — the engine: `scan()`, `register_plugin()`, `_select_plugin()`,
  chain detection, unknown-directives (Layers 1-2).
- `manifest.py` — reproducibility manifest (§5).
- `db/database.py`, `db/schema.sql` — SQLite; `db/doctor.py` (integrity);
  `db/reseed.py` (seed the DB from the dump on a volume, idempotent).
- `input_resolver.py` (file/dir/live/docker), `watch.py`, `unknown_directives.py`.
- `enrichment/cve_enricher.py`, `version_prefetch.py` (NVD + KEV).
- `reports/` (html, dashboard, sarif via `_to_sarif`, scan_features, remediation).
- `build/` — `rag.py` (BenchmarkIndex/TF-IDF), `llm_client.py` (Ollama+stub),
  `benchmark_extractor.py` (CIS PDF + XCCDF STIG), `plugin_scaffolder.py`,
  `curated_build.py` (deterministic build for curated rules), `generic_build.py`.
- `fetch/benchmark_fetcher.py` + `catalog.json` (fetching public STIGs).

**`config_assessment/parsers/`** — generic parsers, one per format:
- `key_value.py` (apache/nginx/ssh/…), `yaml_flat.py` (K8s),
  `dockerfile.py`, `hcl_flat.py` (Terraform), `bicep_flat.py`, `arm_json.py`.

**`config_assessment/plugins/<target>/`** — one dir per target. Minimal pattern:
`__init__.py` (subclasses `Target` + `register_plugin(...)`), `parser.py` (thin,
delegates to a generic parser), `rules.py`, `chains.json` (optional). The
`apache_httpd/` dir also hosts **shared build code** (see invariant §6.3).

**`cli/`** — `main.py` is just the entry point (group + command registration;
re-exports historical names). Implementation in:
`_output.py` (terminal+SARIF), `_discovery.py` (plugin auto-discovery),
`_knowledge.py` (build-time RAG base), and `commands/{scan,plugin,build,report,
manage}_cmds.py`. **Adding a command = `commands/*_cmds.py` + register it in
`main.py`.**

**Commands:** scan, watch · plugin (add/fetch/manual) · build, fetch-exploits,
refresh · targets, diff, badge, explain, history, **trend**, report ·
suppress, doctor, fix, **promote** (`--stats`).

---

## 5. Key recent features (don't reinvent these)

- **Reproducibility manifest** (`core/manifest.py`): every `ScanResult` saves
  the CASPAR version + **knowledge-base SHA-256** + rule count. Shown in the
  scan footer and the `manifest` field in the JSON. *Same manifest + same
  input ⇒ same scores*, verifiable by third parties. **This is the thesis's
  auditable mechanism.**
- **Build-time RAG** (`cli/_knowledge.py`): knowledge (benchmark + manual +
  NISTIR) ingested ONCE (`plugin add --manual`, `plugin manual <target>
  <path|url>`), discovered from disk on every scan via `_find_knowledge_docs`
  — **no runtime flag**. `--docs` is just an escape hatch. PDFs get a `.md`
  sidecar (pdftotext, deterministic, auditable) at ingestion time.
- **`trend`** — score drift over time (sparkline per input; `history` logs
  every scan automatically).
- **`promote --stats`** — measures the learning cycle: how many rules came
  from promoted candidates (flagged in the justification), how many are
  waiting for review.
- **NISTIR 7502 ships in the repo and in the Docker image** (an explicit
  exception to `*.pdf` in `.gitignore` and `.dockerignore`) — Layer 3's shared
  CCSS base has to exist on any machine, offline.

---

## 6. Invariants and pitfalls (READ before touching anything)

1. **Runtime is deterministic and LLM-free.** No network/LLM/randomness on the
   `scan` path. RAG and the LLM live only at build-time and in Layer 3 (opt-in,
   `--assess-unknown`, whose results are low-confidence candidates **never
   added to the CCSS score**).

2. **Lookup is an EXACT match** `(target_name, directive, bad_value)`. If the
   parser stores a value different from what's in the DB, the rule doesn't
   fire. This has already broken `LoadModule` (`.so` path vs module name) and
   the Azure vocabulary. **See invariant 7.**

3. **Shared build code lives in `plugins/apache_httpd/`** but serves several
   plugins (`llm_pipeline.py`, `chain_pipeline.py`, `narrative_pipeline.py`).
   Nginx/SSH import it from there. Do NOT duplicate it. Migrating it to
   `core/build/` is a pending refactor (see §8).

4. **Builds are idempotent** (upsert by key / delete-not-in). Each
   `build_*.py`'s `ENTRIES` list is the source of truth. `curated_build.py`
   and `build_azure.py` do upserts — re-running doesn't duplicate.

5. **Worst-case for AV/Au:** a non-loopback `Listen`/`listen` ⇒ AV=Network for
   every misconfig in the service; a KEV match forces GEL:High. IaC assumes
   AV=N/Au=N.

6. **Plugins self-register on import.** `_discover_plugins()` imports every
   `plugins.*`, triggering `register_plugin()`. In tests that call
   `runtime.scan` directly, import `cli.main as m; m._discover_plugins()`
   first (see `tests/test_iac_plugins.py`, `test_azure_iac_plugin.py`).

7. **Azure IaC — the vocabulary problem (important for the defense).** CIS
   Azure speaks the *portal's* language ("Ensure 'Secure transfer required' is
   Enabled"); the files speak `https_traffic_only_enabled` (Terraform) or
   `supportsHttpsTrafficOnly` (Bicep/ARM). `build_azure.py` adds a
   **vocabulary mapping** stage: the LLM (grounded via RAG in the benchmark)
   maps each control to the exact attribute in BOTH vocabularies → 1 control =
   2 rules, 1 build serves `.tf`/`.bicep`/`.json`. Validations learned from
   real runs (qwen2.5): rejects paths with dots (keeps the leaf — parsers put
   parents in the context), rejects a `bad_value` that's None/a JSON blob/prose/
   pipe-alternatives (`_is_matchable_value`), rejects C:N/I:N/A:N impact
   (score 0 = a dead rule). `canon.py` normalizes boolean synonyms
   (`off`/`OFF`/`Disabled` → `false`) on BOTH sides (the rule and the parsed
   config), so they match in a canonical form — **without touching the runtime
   or other targets**.

8. **Regenerate the canonical DB after a build.** After `build_azure`/curated
   write to `ccss.db`, **you have to** regenerate the dump for the rules to
   ship:
   ```bash
   # caspar_meta is needed (reseed) and .dump only includes it if it exists in the DB:
   sqlite3 ccss.db "CREATE TABLE IF NOT EXISTS caspar_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); INSERT OR REPLACE INTO caspar_meta VALUES('base_db_version','2');"
   sqlite3 ccss.db .dump > data/ccss_canonical.sql
   ```
   Without `caspar_meta` in the dump, `tests/test_reseed.py` breaks. (Already
   bitten by this once.)

9. **Benchmark PDFs are licensed material** — gitignored, they do NOT ship in
   git or in the image (except NISTIR). That's why 13 Apache RAG tests get
   *skipped* on a clean clone/CI — normal, not a failure. Copying the PDFs by
   hand is only needed to run an LLM build.

10. **Docker images: `latest` first, `full` second** (`caspar:full` is
    `FROM caspar:latest`). Reverse order = stale code in `full`. The LLM build
    (`plugin add`, `build_azure`) needs `:full` (Ollama bundled in). New
    commands/rules only land in the images after a **rebuild** — see
    [03_GUIA_VM_UBUNTU22.md](03_GUIA_VM_UBUNTU22.md) §2.5.

---

## 7. Methodology validation (status + results)

**Run everything:** `python -m scripts.evaluate` (consolidated report) and
`python -m scripts.baseline_compare [--oscap]` (baseline comparison).

**Verified results (2026-07-09, + 2026-07-14/18 addendum):**
- **CCSS engine correctness — NISTIR 7502 replication** (`tests/test_nistir7502_examples.py`,
  2026-07-14): **18/18 exact** against the specification's own worked vectors
  (NVD calculator). Validates the arithmetic, independently of the LLM.
- **LLM extraction stability — determinism experiment**
  (`scripts/determinism_experiment.py`, 2026-07-18): 30 Apache entries × 5
  runs (qwen2.5:14b, temp 0.1, production config) = 150 calls, **0
  fallbacks**. **29/30 unanimous CCSS vectors (96.7%)**; AC/C/I/A/GRL 100%
  agreement; the one divergence (`SSLProtocol +SSLv3`'s GEL, M↔H) **didn't
  change any score** — base/temporal score amplitude = 0.0 across the 30
  entries. **Caveat:** 6/30 entries coincide with the prompt's few-shot
  examples; excluding them, 23/24 (95.8%) — both numbers are reported in the
  thesis.
- **Correctness — MAE vs CCE ground truth** (`plugins/apache_httpd/validate_mae.py`):
  Apache **20/20 matched, 0 mismatch (0.0%), gate PASS** against the official
  CCE dataset's DISA severity ranges. The strongest quantitative evidence.
  (Needs `openpyxl` — already installed in the venv.)
- **Detection — recall on vulnerable fixtures** (`scripts/evaluate.py`):
  **100% (14/14)** — nginx, azure-iac, kubernetes, dockerfile.
- **Reproducibility** (manifest, §5): verifiable internal consistency.
- **Trivy baseline** (`scripts/baseline_compare.py`): CASPAR vs Trivy on the
  SAME file — `azure_storage_vulnerable.tf` (9 vs 13), `Dockerfile.vulnerable`
  (4 vs 5). Finding: Trivy caught `https_traffic_only_enabled`, which the LLM
  build missed (it mapped the synonym `secure_transfer_required` instead) —
  distinct blind spots.
- **OpenSCAP baseline** (`--oscap`): runs `oscap` on the live system (CIS L1),
  filtering down to the config-based subset the `ubuntu` target covers.
  **Validated on a real Ubuntu 22.04 (2026-07-09): 38 overlapping rules, 24
  REAL fail / 1 REAL pass** (on the dev WSL it returned `notapplicable` — the
  OVAL probes need a real system). The scope difference (CASPAR scores
  FILES; OpenSCAP audits the live system's STATE) is itself a thesis finding.

**→ THE PRACTICAL PART IS CLOSED AND VALIDATED** on a real Ubuntu 22.04: 823 tests,
13/13 smoke, NISTIR 18/18, determinism 29/30, MAE 0%, recall 100%, and 3
baselines (Trivy IaC, Trivy Docker, OpenSCAP OS with real pass/fail). This
material fed directly into the defended thesis (see the post-defense update
at the top of this file).

**Demo fixtures** in `test_target/`: `azure_storage_vulnerable.tf`,
`pod_vulnerable.yaml`, `Dockerfile.vulnerable`, `ubuntu_demo/sysctl.conf`.

**Options for further work** (to strengthen the research line further):
Precision/Recall/F1 on a larger labeled corpus · `promote --stats` measuring
the LLM's incremental value · inter-rater agreement (Cohen's κ) on the CIA
sub-metrics · ablation (with/without RAG, 7b vs 14b). **Limitation to state:**
azure-iac/k8s/dockerfile/ubuntu have no CCE ground truth — they're validated
by recall on fixtures + baselines, not by MAE.

---

## 8. What's left / possible next steps (by value)

> **CODE CLOSED (2026-07-11), THESIS DEFENDED (2026-11-29).** The practical
> part is complete and validated (see §7), and the dissertation built on it
> has been submitted and successfully defended. The items below are optional
> polish for anyone picking the codebase back up for further development —
> none of them block anything anymore.

Optional polish that remains (by value):
1. **Rebuild + push the Docker images** — only matters if the PUBLIC images
   are used (the evaluation was done natively). `latest`→`full` (invariant 10).
2. **Azure collisions** — `pricing_tier Free/free` etc.: `canon.py` covers
   booleans, SKUs/tiers are still missing. Cosmetic.
3. **Refactor:** move the shared build code from `apache_httpd/` → `core/build/`
   (invariant 3).
4. **More attack chains** (nginx/azure/k8s have few; the mechanism is already
   proven).
5. Minor debts: 2 pytest deprecation warnings (class-scoped fixture in
   `test_llm_pipeline.py`); duplicated `0.1.0` version string
   (`pyproject.toml` + `manifest.py`) — sync them on the next bump.

---

## 9. Verification (run this to confirm the current state)

```bash
cd ~/caspar && source .venv/bin/activate

python3 -m pytest tests/ -q                # 823 passed, 1 skipped
caspar doctor                              # ✓ healthy
caspar targets                             # 12 targets (+ dummy), incl. ubuntu/azure-iac/k8s/dockerfile/postgresql
caspar scan test_nginx.conf                # ≈5.7 [Medium]
caspar scan test_target/azure_storage_vulnerable.tf   # ≈8.5 [High] (Terraform)
caspar scan test_target/pod_vulnerable.yaml           # ≈10.0 [Critical] + chain
caspar scan test_target/ubuntu_demo/sysctl.conf       # ≈5.8 [Medium] (Ubuntu OS)

# evaluation + baselines:
python -m scripts.evaluate                 # KB · MAE 0% · recall 100%
python -m scripts.baseline_compare --oscap # CASPAR vs Trivy / OpenSCAP
python scripts/determinism_experiment.py analyze  # 29/30 unanimous (re-run: run --runs 5, ~2h with Ollama)

# DB counts (should match the table in §2):
sqlite3 ccss.db "SELECT target_name, count(*) FROM misconfigurations GROUP BY target_name"
```

## 10. Working preferences

- **The dissertation was written in ENGLISH, and the project guides have since
  been translated to English too** (as of the 2026-11-29 cleanup, following
  the thesis defense) — this file and the rest of `docs/` are no longer kept
  in European Portuguese. Code comments/output not yet touched by that pass
  may still be in Portuguese.
- Surgical patches > rewriting whole files. ALWAYS validate with a real
  functional test/scan before calling something done.
- Tests: **one process at a time** (WSL RAM). Check `free -h` around LLM
  builds.
- When touching rules/DB: regenerate the dump (invariant 8) and run the suite.
