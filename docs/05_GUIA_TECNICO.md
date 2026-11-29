# CASPAR — Technical Guide to the Project

> **Status: August 2026, prior to release 1.0.0 (`542286d`, 2026-08-12) and the
> alignment of the GEL/GRL coefficients with NISTIR 7502 §3.2.2 (`ec42921`,
> 2026-09-12).** The architecture and commands remain valid; standalone
> numbers — rule counts, test counts, ports, DB digests — may be outdated
> relative to what the dissertation publishes. The current executable
> reference is [`assets/reproducao/verificar.sh`](../assets/reproducao/verificar.sh),
> which checks the ten corpus pairs against the published values. Header
> added 2026-11-15.

> A document for understanding the project end to end: how it's organized,
> how data flows, where to make changes for each kind of modification, and what each
> file does. Read it top to bottom once; then use it as a reference.

---

## 1. The idea in three sentences

CASPAR reads a service's configuration (12 plugins with rules — Apache, Nginx, MySQL, PostgreSQL, Redis, SSH, Tomcat, Docker, Dockerfile, Kubernetes, Ubuntu OS, Azure IaC, plus a `dummy` test plugin that `caspar targets` doesn't list), compares each directive/rule against the source CIS Benchmark or DISA STIG, and assigns a 0–10 security score based on the NISTIR 7502 (CCSS) standard. The heavy lifting — understanding what each misconfiguration means, assigning metrics, writing narratives, looking up CVEs — happens **once** at *build time*, using a local LLM (Ollama), and is saved to a SQLite database. Every subsequent *scan* is then **100% deterministic**: it reads the config, looks it up in the database, does arithmetic, produces the report — no LLM, no internet, same result always.

This build/runtime separation is the project's most important architectural decision and what makes it academically defensible: the scores are reproducible and auditable (a manifest with a SHA-256 hash of the knowledge base content, see §7 of [03_GUIA_VM_UBUNTU22.md](03_GUIA_VM_UBUNTU22.md)).

---

## 2. The system's two timeframes

### Build time (runs rarely — when you add or update a plugin)

```
CIS Benchmark PDF (or DISA STIG XCCDF XML) + CCE XLS + NISTIR 7502
        │
        ├─ RAG (TF-IDF, build/rag.py) extracts the relevant section of the benchmark
        │           per directive/rule
        │
        ├─ STAGE 1 (llm_pipeline.py, generic): the LLM reads each recommendation and
        │           assigns the base metrics AC, C, I, A + a short justification.
        │           Optional self-consistency (consensus_samples>1): samples
        │           N times, runs a majority vote per metric, and persists the
        │           agreement rate as `confidence` (1.0 = unanimous, 0.0 =
        │           conservative deterministic fallback)
        │
        ├─ STAGE 2 (chain_pipeline.py, generic): the LLM looks at all the
        │           already-scored misconfigs and identifies dangerous
        │           combinations (attack chains)
        │
        ├─ STAGE 3 (narrative_pipeline.py, generic): the LLM writes, per
        │           misconfig, the rich narrative — description, impact,
        │           exploitation scenario, detailed justification
        │
        └─ Enrichment (enrichment/): cve_enricher.py looks up real CVEs in
                    NVD + CISA KEV and adjusts the GEL/GRL temporal metrics;
                    ttp_enricher.py maps CVEs to known MITRE ATT&CK
                    techniques and refines GEL with that context
        │
        ▼
   ┌──────────────┐
   │  ccss.db     │   514 misconfigs + metrics + narratives + 32 attack
   └──────────────┘   chains, across 11 plugins with rules (+ 1 test dummy)
```

The purely **curated** plugins (kubernetes, dockerfile, ubuntu) don't go through the LLM-based Stages 1-3 — the rules come directly from a hand-curated CIS Benchmark in `build_<plugin>.py`/`chains.json`, keeping that path 100% deterministic even at build time. `azure-iac` is the opposite: it's the most LLM+RAG-dependent plugin, because it performs *extraction with vocabulary mapping* from the CIS Azure benchmark (see `build_azure.py`/`canon.py`) to handle the naming variation between Terraform/Bicep/ARM.

### Runtime (runs on every scan — fast, deterministic)

```
input (file / folder / live service / docker image / IaC)
   │
   ├─ input_resolver.py  → resolves the input to a concrete config path
   ├─ parser.py          → reads the config and produces a list of Directives (per plugin)
   ├─ rules.py            → decides AV and Au based on the concrete config (worst-case,
   │                        incl. static evaluation of SSH `Match` blocks)
   ├─ ccss.db lookup     → for each bad directive, fetches the pre-computed entry
   ├─ ccss.py            → recomputes the scores with this system's real AV/Au
   ├─ chain detection    → checks which combinations are all present
   ├─ aggregation         → global score = worst case
   │
   ▼
ScanResult → terminal / HTML / JSON / SARIF + reproducibility footer
             (version · SHA-256 hash of the KB content · number of rules for the plugin)
```

**Why are AV and Au runtime and not build time?** Because they depend on the concrete system. The same `AllowOverride All` directive is more dangerous if the server is exposed to the network (AV=Network) than if it only listens on localhost (AV=Local). The LLM can't know this at build time — only scanning the real system does. That's why the build computes AC/C/I/A (intrinsic to the directive) and the runtime computes AV/Au (environment-dependent) and combines the two.

---

## 3. File map — what to touch for each thing

### Generic core (`config_assessment/core/`) — doesn't depend on any plugin

| File | Responsibility | You touch this when… |
|---|---|---|
| `target.py` | The abstract `Target` interface every plugin implements + `detection_confidence` constants | Adding a new concept to all plugins |
| `models.py` | Dataclasses: `Directive`, `Misconfiguration`, `SystemProfile`, `ScanResult` | Adding a new field to the data (e.g.: `confidence`, `narrative`) |
| `ccss.py` | The NISTIR 7502 formulas and metric weights | Changing how scores are computed |
| `runtime.py` | The scan engine — orchestrates parse→lookup→score→aggregation | Changing what happens during a scan |
| `input_resolver.py` | Resolves input modes (file/folder/live/docker) to a path | Adding a new scan mode |
| `manifest.py` | Builds the reproducibility manifest (SHA-256 hash of the KB content) | Changing what goes into the reproducibility hash |
| `unknown_directives.py` | Detection of directives absent from the knowledge base (3 layers) | Changing the "unknown directive" heuristic |
| `watch.py` | `caspar watch` mode (continuous monitoring daemon) | Changing the monitoring cycle |
| `db/schema.sql` | Table definitions (`misconfigurations`, `attack_chains`, `version_exploits`, metadata) | Adding/changing columns (remember: you also need to migrate) |
| `db/database.py` | All queries and `_row_to_misconfiguration` | Adding a field (you also have to read it here!) |
| `db/doctor.py` | DB integrity check (`caspar doctor`) | Adding a new health check |
| `db/reseed.py` | Restoring/updating the canonical DB | Changing the reseed process |

### Generic build (`config_assessment/build/`) — reused by every LLM-based plugin

| File | Responsibility |
|---|---|
| `llm_client.py` | Ollama wrapper (+ stub for tests) |
| `rag.py` | TF-IDF over the benchmark, `BenchmarkIndex` |
| `benchmark_extractor.py` | PDF/XCCDF section extraction |
| `curated_build.py` | Build path for curated plugins (no LLM) |
| `generic_build.py` | Shared build orchestration |
| `chain_pipeline.py` | Stage 2 — attack chains via LLM (generic) |
| `plugin_detector.py` / `plugin_scaffolder.py` | Auto-detects the source format + scaffolds a new plugin (`caspar plugin add`) |

### Enrichment (`config_assessment/enrichment/`)

| File | Responsibility |
|---|---|
| `cve_enricher.py` | NVD API v2 + CISA KEV → GEL/GRL |
| `ttp_enricher.py` | Maps CVEs to known MITRE ATT&CK techniques, refines GEL |
| `exploit_enricher.py` | Enrichment from known exploits |
| `version_prefetch.py` | Pre-computes `version_exploits` per service version |

### Plugins (`config_assessment/plugins/<name>/`)

Each plugin implements `Target` and typically has a `parser.py` (reads the config, produces `Directive`s) and a `rules.py` (decides AV/Au from the concrete config). The LLM-based plugins (`apache_httpd`, `nginx`, `mysql`, `redis`, `ssh`, `tomcat`, `docker`) reuse the generic `llm_pipeline.py`/`chain_pipeline.py`/`narrative_pipeline.py`, which today live in `plugins/apache_httpd/` (see the architecture note below). The curated plugins (`kubernetes`, `dockerfile`, `ubuntu`) have their rules written directly in `build_<plugin>.py`/`chains.json`, with no LLM call at build time. `azure_iac` is the only "generic" IaC plugin (Terraform/Bicep/ARM), with LLM+RAG extraction and its own vocabulary mapping (`canon.py`).

| Plugin | Source | Build |
|---|---|---|
| `apache_httpd` | CIS Apache HTTP Server 2.4 Benchmark | LLM (Stages 1-3) — reference target, has CCE ground truth |
| `nginx` | CIS NGINX Benchmark v3.0.0 | LLM (Stages 1-3) |
| `mysql` | CIS Oracle MySQL 5.6 Benchmark (STIG) | LLM (Stages 1-3) |
| `redis` | DISA Redis Enterprise 6.x STIG | LLM (Stages 1-3) |
| `ssh` | CIS Ubuntu 24.04 Benchmark §5.1 | LLM (Stages 1-3) + static worst-case evaluation of `Match` blocks |
| `tomcat` | DISA Apache Tomcat 9 STIG | LLM (Stages 1-3) |
| `docker` | CIS Docker Benchmark v1.8.0 | LLM (Stages 1-3) |
| `dockerfile` | CIS Docker Benchmark (curated) | curated |
| `kubernetes` | CIS Kubernetes Benchmark v1.9 §5 (curated) | curated |
| `ubuntu` | CIS Ubuntu 22.04 LTS Benchmark L1 Server (config-based subset, curated) | curated |
| `azure-iac` | CIS Microsoft Azure Benchmarks | LLM + RAG, vocabulary mapping (Terraform/Bicep/ARM) |
| `dummy` | test fixture (Phase 1) | — |

> **Architecture note (known technical debt):** `llm_pipeline.py`, `chain_pipeline.py`/`narrative_pipeline.py`, and the `build_llm.py`/`build_narratives.py` entry points are **generic** — they serve any LLM-based plugin — but they still physically live in the `plugins/apache_httpd/` folder, since that was the first plugin implemented. Every other LLM plugin (nginx, mysql, redis, ssh, tomcat) imports them from there. Moving them to `core/` or `build/` is a low-risk future refactor, not yet done.

### CLI (`cli/`)

`cli/main.py` is just the entry point: it defines the `cli` group and registers the commands (and re-exports
historical names, so `from cli.main import X` still works). The implementation lives in:

| Module | Contains |
|--------|--------|
| `cli/_output.py` | Terminal printing + SARIF export |
| `cli/_discovery.py` | Plugin auto-discovery (`_plugin_dirs`, `_discover_plugins`) |
| `cli/_knowledge.py` | Build-time RAG knowledge base (Layer 3 — discovery + manual ingestion for `--assess-unknown`) |
| `cli/commands/scan_cmds.py` | `scan`, `watch` |
| `cli/commands/plugin_cmds.py` | `plugin add` / `fetch` / `manual` |
| `cli/commands/build_cmds.py` | `build`, `fetch-exploits`, `refresh` |
| `cli/commands/report_cmds.py` | `targets`, `diff`, `badge`, `explain`, `history`, `trend`, `report` |
| `cli/commands/manage_cmds.py` | `suppress`, `doctor`, `fix`, `promote` |

The `scan` function orchestrates: resolve input → run runtime → print to terminal → generate reports → clean up temp files.

---

## 4. The data flow of a misconfiguration (concrete example)

Follow `AllowOverride All` from build to report (plugin `apache_httpd`):

1. **Build, Stage 1**: the LLM reads section 4.4 of the CIS Benchmark, understands that `AllowOverride All` lets `.htaccess` files override the config, and assigns `AC=M, C=P, I=P, A=N`. It computes `base_score = 5.8`. If `consensus_samples>1`, this value is the result of a majority vote across N independent samples; the agreement rate is saved in `confidence`. It's written to `ccss.db`.

2. **Build, Stage 3**: the LLM writes the narrative — description, impacts, a scenario with an example of a malicious `.htaccess`, and a justification for each metric. It's written to the `narrative` field (JSON).

3. **Build, enrichment**: there's no CVE associated with this directive, so it stays at `GEL=L, GRL=H` (no TTP refinement, due to the absence of a CVE). `temporal_score = 5.8 × 0.93 × 1.0 = 5.4`.

4. **Runtime, scan**: the parser finds `AllowOverride All` in two `<Directory>` blocks in the file. `rules.py` sees there's a `Listen 80` (network) and no `AuthType`, so `AV=N, Au=N`. The runtime fetches the `AllowOverride All` entry from the database, applies the real AV/Au, and confirms `temporal_score = 5.4`.

5. **Report**: the HTML shows the score 5.4, the metrics with their justification, the impacts, the scenario, the entry's `confidence`, and — thanks to the snippet — the real block from both `<Directory>`s with the line highlighted. The footer shows the reproducibility manifest.

---

## 5. The CCSS metrics explained

Each misconfiguration has 8 metrics that combine into two scores.

**Exploitability (how easy it is to exploit):**
- **AV** (Access Vector): where it's attacked from. Local / Adjacent / Network. *Runtime.*
- **Au** (Authentication): how many credentials are needed. Multiple / Single / None. *Runtime.*
- **AC** (Access Complexity): how hard it is. High / Medium / Low. *Build time.*

**Impact (what happens if exploited):**
- **C / I / A** (Confidentiality / Integrity / Availability): None / Partial / Complete. *Build time.*

**Temporal (adjust the base score over time):**
- **GEL** (Exploit Level): does an active exploit exist? None→High. *CVE + TTP enrichment.*
- **GRL** (Remediation Level): is there an official fix? Unavailable→Official. *CVE enrichment.*

**Build-time meta-information (not part of the CCSS formula, but travels with the entry):**
- **confidence**: the agreement rate from self-consistency voting (1.0 = unanimous/no LLM, 0.0 = conservative deterministic fallback after exhausting retries).

**The formulas** (in `ccss.py`):
```
f_impact  = 10.41 × (1 − (1−C)(1−I)(1−A))
f_exploit = 20 × AV × Au × AC
BaseScore = ((0.6 × f_impact) + (0.4 × f_exploit) − 1.5) × 1.176
TemporalScore = BaseScore × GEL × GRL
```

Special rules worth knowing:
- **Worst-case AV/Au**: if the service is exposed to the network, every misconfig gets AV=Network. On SSH, this is evaluated statically per `Match` block (`_match_applies_worst_case`), without probing real sessions.
- **KEV forces GEL=High**: if a CVE is in the CISA Known Exploited Vulnerabilities catalog, GEL rises to High regardless of CVSS.
- **TTP enrichment**: when a CVE is associated, `ttp_enricher.py` looks up known MITRE ATT&CK techniques to refine GEL beyond what CVSS/KEV alone would indicate.

---

## 6. Attack chains — and the delicate point

A chain is a combination of misconfigs that together are more dangerous than the sum. E.g.: `User=root` + `Group=root` = total privilege escalation.

Stage 2 asks the LLM to identify these combinations and assign an **amplification factor** (×1.2 to ×1.8) based on the severity of the parts. The chain's score is `worst_part × factor`, capped at 10. In curated plugins, the chains come directly from `chains.json` (hand-reviewed), without going through Stage 2.

**What you need to know for the thesis:** this amplification factor is a **heuristic proposed by you**, it doesn't come from NISTIR 7502. The standard defines how to score isolated misconfigs but is silent on how to compose them into chains. This is an original contribution — good for the paper, but it needs to be justified (why these bands? ideally some validation). In the reports the multiplier isn't shown as a standalone number; only the final score appears.

---

## 7. How to operate the project (commands)

```bash
# Activate the environment (always first)
cd ~/caspar && source .venv/bin/activate

# ── Add/update a plugin (build time) ──
caspar plugin fetch mongodb --then-install   # discovers the STIG/benchmark, generates the plugin, builds
caspar refresh                               # CVE + TTP enrichment for all plugins

# ── Run scans (runtime) ──
caspar scan /tmp/httpd.conf                 # file
caspar scan /etc/apache2/                   # folder
caspar scan --live apache2                  # installed service
caspar scan docker://httpd:2.4              # docker image
caspar scan test_target/pod_vulnerable.yaml # IaC (kubernetes/dockerfile/azure-iac)

# ── With a report ──
caspar scan /etc/apache2/ --report --format json
caspar scan /etc/apache2/ --threshold 7.0   # exit 1 if score > 7 (CI/CD)

# ── Utilities ──
caspar targets                              # lists the 12 plugins with rules
caspar doctor                               # DB integrity
pytest tests/ -q                            # runs the 823 tests
```

---

## 8. Common modification recipes

**"I want to add a new misconfiguration to an LLM plugin"**
→ Don't edit code. Run `caspar build`/`plugin fetch --then-install` again (the LLM extracts from the benchmark). Then `refresh` for CVEs/TTP.

**"I want to change how the HTML looks"**
→ Just `core/report_html.py` (or the equivalent output module in `cli/_output.py`). The `generate_html` function builds everything; `render_issue` makes each card; `mrow` makes each metric row.

**"I want to change what the LLM writes in the narratives"**
→ `narrative_pipeline.py` (in `plugins/apache_httpd/`, reused by all), function `_build_prompt` (what's asked) and `_SYSTEM_PROMPT` (the rules). Then re-run the build.

**"I want to add a new field to the data"**
→ Always three places: (1) the dataclass in `models.py`, (2) `schema.sql` + a migration in `database.py`, (3) `_row_to_misconfiguration` in `database.py` to read it. Forgetting (3) caused the `confidence` bug we caught in this session (tests already referenced the field before it existed in the model).

**"I want to add a new service"**
→ `caspar plugin add`/`plugin fetch` does automatic scaffolding (`plugin_detector.py` + `plugin_scaffolder.py`), detecting whether the source is a CIS Benchmark PDF or a DISA STIG XCCDF. It creates `plugins/<name>/` with the parser + rules + build entry point. Zero changes to `core/` for the common case (LLM-based plugin); curated plugins require writing `build_<name>.py`/`chains.json` by hand.

**"My new plugin is competing with another one for the same file"**
→ Override `detection_confidence(path)` in your plugin class, using the shared
constants from `core/target.py` (the scale is defined there, once, for everyone):

| Constant | Value | When to use |
|---|---|---|
| `CONFIDENCE_EXACT_FILENAME` | 90 | Unambiguous filename (`nginx.conf`, `httpd.conf`) |
| `CONFIDENCE_SYNTAX_MARKER`  | 70 | Syntax exclusive to this technology (`server {`, `<VirtualHost`) |
| `CONFIDENCE_DIRECTORY`      | 60 | Associated directory name (`conf.d/`, `nginx/`) |
| `CONFIDENCE_WEAK`           | 20 | Generic word in the content (could be in a comment) |

The runtime calls `detection_confidence(path)` on every candidate that passed `detect()` and picks the one with the highest confidence. Without an override, the plugin inherits `metadata().priority` (backward-compatible but without granularity per evidence type). The contract guarantees the comparison is between evidence types — not between arbitrary numbers each plugin chooses on its own.

**"I want to change the scoring formulas"**
→ Just `core/ccss.py`. But be careful: it changes the validation against the CCE ground truth (`scripts/evaluate.py`).

**"I want to add self-consistency to an LLM plugin"**
→ Pass `consensus_samples>1` to the pipeline constructor (`llm_pipeline.py`); the majority-vote and `confidence` computation are already generic (`_vote`), you don't need to reimplement them per plugin.

---

## 9. Current status

**Core and runtime — closed and validated:**
- 4+ scan modes (file, folder, live, docker, IaC), tested on a real machine (Ubuntu 22.04)
- The 3 LLM pipeline stages (metrics, chains, narratives), generic and shared by all LLM plugins
- Optional self-consistency (majority-vote, persisted `confidence`)
- CVE enrichment (NVD + KEV) and TTP enrichment (MITRE ATT&CK)
- Terminal / HTML / JSON / SARIF reports, with a reproducibility manifest (SHA-256 hash of the KB content)
- 0% mismatch (MAE) against the CCE ground truth on Apache; 100% recall on the vulnerable fixtures (96/96)
- 823 automated tests, all offline-safe, incl. a replica of the 18 official NISTIR 7502 §4 examples

**12 plugins with rules** (plus a test `dummy`, not listed): apache-httpd, nginx, mysql, postgresql, redis, ssh, tomcat, docker, dockerfile, kubernetes, ubuntu, azure-iac. 514 catalogued misconfigurations, 32 attack chains, distributed very unevenly (azure-iac 220, docker 57, tomcat 49… dockerfile 5) — a direct reflection of each source benchmark's richness, not of uneven effort.

**Known, honest technical debt:**
- `llm_pipeline.py`/`chain_pipeline.py`/`narrative_pipeline.py` still live in `plugins/apache_httpd/` despite being generic — candidates for moving to `core/` or `build/`.
- Not every plugin has CCE ground truth (only Apache) — the others are validated through manual review + coverage/recall tests on dedicated fixtures.
- Attack chains only exist where the source benchmark or Stage 2 supports them; not every plugin has the same chain density.
- The chains' amplification factor is a heuristic proposed in this work, with no direct grounding in NISTIR 7502 — it's identified and justified in the dissertation (see [FCUP_thesis_layout_2026_EN/](../FCUP_thesis_layout_2026_EN/)), but still lacks external validation.

---

## 10. Quick glossary

- **CCSS**: Common Configuration Scoring System (NISTIR 7502) — the standard that produces the score.
- **CIS Benchmark / DISA STIG**: the source documents that state what a good/bad configuration is.
- **CCE**: Common Configuration Enumeration — configuration IDs, used as ground truth (Apache only).
- **CVE / NVD / KEV**: known vulnerabilities / the national database / the list of actively exploited ones.
- **TTP**: Tactics, Techniques and Procedures (MITRE ATT&CK) — used to refine GEL from known CVEs.
- **RAG**: Retrieval-Augmented Generation — extracting the right section of the knowledge base (benchmark, service manual ingested at build time, NISTIR/CCSS) to feed the LLM. Lives at build time and in Layer 3 (`--assess-unknown`), never in the scoring.
- **Self-consistency**: sampling the LLM N times and taking a majority vote per metric; the agreement rate is persisted as `confidence`.
- **Build time vs runtime**: the central separation — heavy work once, deterministic scans always.
- **Attack chain**: a combination of misconfigs more dangerous than the sum of the parts.
- **Profile (AV/Au)**: the metrics that depend on the concrete system, decided at scan time.
- **Reproducibility manifest**: a SHA-256 hash of the knowledge base content (rules/chains/enrichment), printed in the footer of every scan — same hash ⇒ same scores, by construction.
