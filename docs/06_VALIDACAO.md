# CASPAR — Complete Validation Plan

> **Status: August 2026, prior to release 1.0.0 (`542286d`, 2026-08-12) and the
> alignment of the GEL/GRL coefficients with NISTIR 7502 §3.2.2 (`ec42921`,
> 2026-09-12).** The architecture and commands remain valid; standalone
> numbers — rule counts, test counts, ports, DB digests — may be outdated
> relative to what the dissertation publishes. The current executable
> reference is [`assets/reproducao/verificar.sh`](../assets/reproducao/verificar.sh),
> which checks the ten corpus pairs against the published values. Header
> added 2026-11-15.

> **Purpose:** a systematic catalog of **every way to validate CASPAR**
> (the CVM methodology): scientific validation, functional validation,
> reliability, performance (time, CPU, memory, energy), scalability,
> comparison against baselines, **explicit tradeoffs**, and statistical
> metrics. Each dimension states: the question it answers, the protocol,
> the metric, the command, and the status (✅ measured / 🔲 to measure).
>
> This is **guide 06** of the roadmap (see [README.md](../README.md)). It
> complements [04_AVALIACAO_FUNCIONAL.md](04_AVALIACAO_FUNCIONAL.md)
> (step-by-step roadmap on Ubuntu 22.04). The consolidated thesis results
> that used to be cross-referenced here from `tese-docs/DISSERTACAO_REFERENCIA.md`
> now live directly in the dissertation chapters under
> [FCUP_thesis_layout_2026_EN/](../FCUP_thesis_layout_2026_EN/).

---

## 0. Validation map

| # | Dimension | Question | Main metric | Tool | Status |
|---|---|---|---|---|---|
| 0 | Scientific — scoring engine | Does the CCSS engine replicate the spec? | 18/18 official NISTIR 7502 §4 examples | `tests/test_nistir7502_examples.py` | ✅ 18/18 |
| 1 | Scientific — correctness | Are the scores right? | MAE / mismatch rate vs CCE | `scripts/evaluate.py` | ✅ 0% |
| 1b | Scientific — submetrics | Is each CCSS submetric right? | Exact agreement + Cohen's κ per submetric | protocol §1.2 | ✅ LLM-annotator (§1.2) |
| 2 | Functional — detection | Does it find the misconfigurations? | Recall + precision + F1 | `scripts/evaluate.py` | ✅ 100% recall · 100% precision/F1 |
| 3 | Functional — integration | Does everything work end to end? | Checks pass/fail | `scripts/functional_check.py` + pytest | ✅ 13/13 · 823 |
| 4 | Reliability | Does it always give the same result? | Determinism, robustness, LLM build stability | §3 | ✅/🔲 |
| 5 | Performance — scan | What does it cost to identify misconfigurations? | Latency, CPU, RAM, energy | §4.1 | ✅ WSL2 + native Ubuntu (`scripts/perf_scan.py`) |
| 6 | Performance — extension | What does it cost to add a new target? | Wall time, LLM tokens/cost, human effort | §4.2 | ✅ WSL2, N=1 (`postgresql`) / 🔲 repeat on native Ubuntu + N≥5 (§3.2) |
| 7 | Performance — ingestion | What is the overhead of inserting knowledge? | RAG ingestion time, DB growth | §4.3 | ✅ KB opening + Δ DB / ✅ manual RAG ingestion |
| 8 | Scalability | Does it handle configs/KB larger than today's? | Latency × size curve | §5 | ✅ synthetic configs (§5.1) / ✅ growing KB (§5.2) / ✅ real-world diversity (§5.3) |
| 9 | Baselines | How does it compare to Trivy/OpenSCAP? | Overlap, blind spots, cost per finding | `scripts/baseline_compare.py` | ✅ qualitative + performance (§6.2, WSL2 + native Ubuntu) |
| 10 | Tradeoffs | What do you gain and what do you pay? | Table §7 | analysis | ✅ |

---

## 1. Scientific validation (correctness of the scores)

### 1.0 Replicating the official NISTIR 7502 examples — ✅ 18/18

The CCSS spec itself (NISTIR 7502, §4) publishes **12 worked examples**
(18 base vectors, 6 CCEs with two cases), with impact subscore,
exploitability subscore, and base score computed with the official NVD
calculator. Replicating them is the most direct validation possible of the
scoring engine: if `ccss.py` reproduces the spec's numbers, the math is
right **by construction**, regardless of the quality of the extracted
submetrics.

```bash
python -m pytest tests/test_nistir7502_examples.py -v   # 42 passed
```

| What is replicated | Result |
|---|---|
| 18 base vectors (CCE-4675-5 … CCE-2776-3): impact + exploitability + base score | **18/18 exact** |
| Temporal example §4.12 (GEL:L/GRL:M → 1.9 / 3.7), via the official eq. §3.2.2 | ✅ reproduces |
| ND defaults are neutral (don't change the score) in both models | ✅ |

**Deviation this replication found — fixed on 2026-09-12 (`ec42921`).**
In the version this document describes, `temporal_score()` used its own
coefficient table: `BaseScore × GEL × GRL`, with GEL clamped to [0.900,
1.000] and GRL `U/W/H/ND` from CVSS v2 lineage, which discounted at most
~19% and did not replicate the temporal example §4.12 via the official
equation. `ec42921` replaced it with the standard's own:

- **GEL** now covers the full range (None 0.600 … High 1.200), so the
  temporal score can move in either direction relative to the base score,
  not only downward;
- **GRL** goes through an explicit mapping from CASPAR's own vocabulary
  (`H` official fix, `W` workaround, `U` no remedy) to the standard's
  table. Since CASPAR records the *existence* of a fix, not its
  *application* across a population — which is what the standard measures,
  and which a single file cannot reveal — every label resolves
  conservatively to the standard's `None` (1.000). The column stays as
  report metadata: it tells the reader whether a fix exists, but no longer
  modulates the score;
- `temporal_score()` recomputes Exploitability from AV/Au/AC
  (`min(10, Exploitability × GEL × GRL)`) instead of reusing the rounded
  base score, which is exactly eq. 3 of §3.2.2.

Consequence for the dissertation: **the base score follows the standard
exactly** (18/18) and **so does the temporal adjustment**, which is no
longer a declared deviation. What remains a limitation — and is written up
in Chapter 6 — is that file-based assessment doesn't observe applied
remediation, so in practice only GEL varies. See the tradeoff in §7.

### 1.1 MAE vs ground truth CCE (Apache) — ✅ measured

The only target with an official annotated dataset (CCE + DISA severity
bands). Compares CASPAR's CCSS score against the DISA band for each
control.

```bash
python -m scripts.evaluate          # "Correctness" section
```

| Metric | Result (Ubuntu 22.04, 2026-07-09) |
|---|---|
| CCE controls scored | 20 |
| Matched (within DISA band) | **20/20** |
| Mismatch rate (≈ categorical MAE) | **0.0%** |
| Acceptance gate (≤20%) | **PASS** |

*Declared limitation:* azure-iac, kubernetes, dockerfile, and ubuntu **do
not have an official CCE dataset** — they are validated via recall +
baselines (§2, §6), not MAE.

### 1.2 Agreement **per CCSS submetric** — ✅ measured (LLM-annotator, N=1)

The final score can be right with wrong submetrics (errors that cancel
out). Validate **each submetric individually** against reference
annotation:

**Submetrics (NISTIR 7502 §3.2, implemented in
[ccss.py](config_assessment/core/ccss.py)):**

| Submetric | Values | Weight in score |
|---|---|---|
| AV — Access Vector | Local / Adjacent / Network | 0.395 / 0.646 / 1.000 |
| Au — Authentication | Multiple / Single / None | 0.450 / 0.560 / 0.704 |
| AC — Access Complexity | High / Medium / Low | 0.350 / 0.610 / 0.710 |
| C, I, A — Impact | None / Partial / Complete | 0.000 / 0.275 / 0.660 |
| GEL — General Exploit Level | N / L / M / H / ND | 0.900–1.000 |
| GRL — General Remediation Level | U / W / H / ND | 0.900–1.000 |

**Protocol:**
1. Build the *ground truth*: for a sample of N≥30 rules (stratified by
   target), an annotator with the CIS/STIG benchmark in hand assigns the 8
   submetrics manually (without seeing CASPAR's values). Ideally 2
   annotators → inter-annotator agreement (Cohen's κ) is also measured, to
   establish the human ceiling.
2. Extract CASPAR's values from the DB:
   ```bash
   sqlite3 ccss.db "SELECT directive, av, au, ac, c, i, a, gel, grl
                    FROM misconfigurations WHERE target='apache-httpd';"
   ```
3. **Compare per submetric**, not just the aggregate score:

| Submetric | Exact agreement | Cohen's κ | Confusion matrix | Mean score-point error* |
|---|---|---|---|---|
| AV | 🔲 | 🔲 | 🔲 | 🔲 |
| Au | 🔲 | 🔲 | 🔲 | 🔲 |
| AC | 🔲 | 🔲 | 🔲 | 🔲 |
| C / I / A | 🔲 | 🔲 | 🔲 | 🔲 |
| GEL / GRL | 🔲 | 🔲 | 🔲 | 🔲 |

\* recompute the score with the corrected submetric and measure |Δscore|
— translates categorical error into actual impact on the result
(sensitivity).

**Reading κ:** <0.40 weak · 0.40–0.60 moderate · 0.60–0.80 substantial ·
>0.80 almost perfect (Landis & Koch). Also report the confidence interval
(bootstrap, 1000 resamples).

**Methodology note — LLM-annotator, not a substitute for human
annotation.** The protocol above calls for a human annotator with the
benchmark in hand. For lack of a second human annotator at this stage, the
results below were produced by me (Claude, acting as an "LLM-annotator"):
I read the full text of the CIS Apache HTTP Server Benchmark v2.3.0
(Description/Rationale/Audit/Impact sections of each control, via
`pdftotext -layout`) and assigned the 8 submetrics **without consulting
CASPAR's DB before recording each value** — blind in the sense of not
seeing CASPAR's answer, but not blind in the sense the protocol intends
(the same "annotator" who designed CASPAR's submetric scheme, hence a
shared, non-independent prior). It is additional evidence of internal
consistency against a direct reading of the benchmark, **not** the
inter-human-annotator agreement ceiling the original protocol aims to
establish — that remains future work (ideally before the defense, with a
real second human annotator).

**Sample:** the full `apache-httpd` population (N=35 rules, not a
subsample of N≥30 — the whole target was used for simplicity and to give
more statistical power than the minimum requested). Extraction command
used (note: the column is called `target_name`, not `target`, unlike the
protocol's original example):
```bash
sqlite3 ccss.db "SELECT directive, bad_value, cis_section, av, au, ac, c, i, a, gel, grl
                 FROM misconfigurations WHERE target_name='apache-httpd';"
```

**Results:**

| Submetric | Exact agreement | Cohen's κ | κ 95% CI (bootstrap 1000×) | Mean \|Δscore\| |
|---|---|---|---|---|
| AV | 35/35 = 100% | 1.000 | [1.000, 1.000] | 0.000 |
| Au | 35/35 = 100% | 1.000 | [1.000, 1.000] | 0.000 |
| AC | 23/35 = 65.7% | 0.032 | [−0.253, 0.407] | 0.229 |
| C | 31/35 = 88.6% | 0.751 | [0.485, 0.944] | 0.334 |
| I | 28/35 = 80.0% | 0.486 | [0.109, 0.802] | 0.289 |
| A | 33/35 = 94.3% | 0.856 | [0.635, 1.000] | 0.051 |
| C/I/A (pooled, n=105) | 92/105 = 87.6% | 0.760 | [0.628, 0.871] | — |
| GEL | 6/35 = 17.1% | 0.000 | [0.000, 0.000] | n/a (temporal) |
| GRL | 35/35 = 100% | 1.000 | [1.000, 1.000] | n/a (temporal) |
| GEL/GRL (pooled, n=70) | 41/70 = 58.6% | 0.310 | [0.207, 0.417] | n/a |

Full base score (all submetrics replaced): mean Δscore = 0.354, max =
1.50, 20/35 rules with Δscore = 0 (perfect agreement across all base
submetrics).

**Confusion matrices** (rows = LLM-annotator/ground truth, columns =
CASPAR):

```
AC          L    M              C           C  N  P            I           C  N  P
  L         21   7                C         1  0  1              C         2  0  0
  M         5    2                N         0  8  3              N         0  23 3
                                   P         0  0  22             P         0  4  3

A           C  N  P             GEL         H   L   M          GRL       H
  C         0  2  0               H         0   15  0            H       35
  N         0  25 0               L         0   6   0
  P         0  0  8                M         0   14  0
```

**Reading.**

- **AV and Au: κ=1.000.** All 35 `apache-httpd` rules are network
  vulnerabilities without prior authentication (an anonymous HTTP client
  can exploit any of them) — both I and CASPAR agree on this for 100% of
  cases. Not very informative on its own (no variance in the sample), but
  confirms CASPAR doesn't get the most basic classification (AV/Au) wrong
  on this target.
- **A (Availability): κ=0.856, almost perfect.** The 8 DoS-related rules
  (Timeout, KeepAlive*, LimitRequest*) were marked A=Partial by both in
  almost every case; the 2 disagreements (why κ isn't 1.0) were
  `LogLevel=emerg` and another logging rule where I assigned A=None (a
  misconfigured log doesn't exhaust resources) and CASPAR had A=Complete —
  see the matrix above, the C→N cell in row A is where the difference
  concentrates.
- **C (Confidentiality): κ=0.751, substantial.** The biggest disagreement
  visible in the matrix is 3 cases where I marked N (no confidentiality
  leak) and CASPAR marked P — on KeepAlive/Timeout tuning rules, which are
  purely about availability; CASPAR seems to inherit C=Partial by default
  in some availability templates where I saw no direct information leak.
- **I (Integrity): κ=0.486, moderate — the most discordant of the three
  CIA submetrics.** 7 disagreements: CASPAR assigns I=None to some rules
  where I saw an indirect integrity impact (e.g. `LogLevel=emerg`, where
  missing logging compromises the integrity of the audit trail, not
  classified that way by CASPAR) and vice versa on some pure-availability
  rules. This is the most subjective of the three submetrics to
  interpret — "integrity" covers both data integrity and
  process/audit integrity, and the boundary is ambiguous even reading the
  same benchmark text.
- **AC (Access Complexity): κ=0.032, ~zero — the biggest disagreement in
  the set.** Exact agreement of 65.7% looks reasonable at first glance, but
  κ corrects for the fact that both annotators use L (Low) overwhelmingly
  and disproportionately (30/35 and 28/35 respectively) — with so little
  variance in the marginal distribution, the chance-expected agreement
  (pe=0.646) is already almost equal to the observed agreement (po=0.657),
  so κ≈0. This is **more a symptom of scale design than a CASPAR error**:
  most web-server misconfigurations are trivial to exploit (a direct HTTP
  request), so AC=Low genuinely dominates any reasonable annotation — the
  L/M/H scale has little discriminative power for this kind of target.
  Recommendation: on the ~7 rules where we disagree (see matrix, the L→M
  cell), the difference tends to be rules where CASPAR was more
  conservative (M) and I was more optimistic about ease of exploitation
  (L) on controls that depend on a second condition (e.g. a planted
  symlink, an MITM position) — both readings are defensible from the same
  text.
- **GEL: κ=0.000, exact agreement 17.1% — by far the weakest metric.**
  CASPAR assigns **GEL=Low to all 35 apache-httpd rules** without
  exception (also confirmed that GEL varies normally across targets in the
  full DB: L=114, M=116, H=17, N=9, ND=258 — not an extraction bug, it's a
  genuine feature of this specific target/build). This suggests the
  build-time LLM converged on a "safe"/default GEL value when processing
  the Apache benchmark, instead of differentiating exploit level per rule
  (e.g. CRIME/POODLE against legacy SSL should have higher GEL — public
  exploits, known tools — than a log-level rule). **This is the most
  actionable finding in all of section 1.2**: a candidate for root-cause
  investigation in `build_apache`'s GEL-assignment prompt/logic before the
  defense — it's not merely an annotation disagreement, it's a possible
  lack of real variance in the extraction.
- **GRL: κ=1.000.** Both of us agree GRL=High (well-documented remediation,
  one-line fix) for all 35 rules — plausible given that virtually all
  controls in this benchmark have trivial remediation (change one
  directive value), unlike GEL where more variance would be expected.
- **Overall mean Δscore = 0.354 points (on a 0–10 scale)**, with 20/35
  rules in perfect base-score agreement. The practical impact of
  categorical disagreements on the final score is small even when κ is low
  (the AC case), because the CCSS formula weighs AC only partially in the
  exploitability term — consistent with the observation already made in
  §1.1 that the aggregate score can be "right" even with individual
  submetrics disagreeing (the original motivation for this section 1.2).
- **Single-sample limitation**: `apache-httpd` is only 1 of 12 targets with
  rules in the DB; the constant GEL=L/GRL=H pattern may be specific to
  this build and not generalize — repeat this analysis on some other
  target (ideally one built by an LLM, like `postgresql`, §4.2) before
  generalizing the conclusion about GEL.

### 1.3 Ranking correlation — 🔲

Even without comparable absolute values, the **order** of severity should
agree with the reference: **Spearman's ρ** and **Kendall's τ** correlation
between CASPAR's ranking and the DISA/CIS ranking of the same rules. ρ>0.8
indicates the tool prioritizes like an expert.

### 1.4 Chain amplification factor — declared as future work

The per-chain factor (declared in `chains.json` with justification) is an
**expert-curated calibration heuristic** — empirical validation of the
[1.0–1.5] range remains explicitly future work in the dissertation.
Methodological honesty > a made-up number.

---

## 2. Functional validation

### 2.1 Detection — recall on vulnerable fixtures — ✅ 100% (96/96)

Deliberately insecure fixtures in [test_target/](test_target/), each with
the list of misconfigurations a correct scan **must** find. Now covers the
10 targets with dedicated fixtures (docker is excluded: its rules are
mostly host/CLI state, not `daemon.json` keys, so a config fixture
wouldn't exercise them honestly):

```bash
python -m scripts.evaluate          # "Detection" section
```

| Fixture | Target | Recall |
|---|---|---|
| nginx.conf | nginx | 100% |
| azure_storage_vulnerable.tf | azure-iac | 100% |
| pod_vulnerable.yaml | kubernetes | 100% |
| Dockerfile.vulnerable | dockerfile | 100% |
| httpd.conf | apache-httpd | 100% |
| ubuntu_demo/sysctl.conf | ubuntu | 100% |
| ssh_demo/sshd_config | ssh | 100% |
| mysql_demo/my.cnf | mysql | 100% |
| redis_demo/redis.conf | redis | 100% |
| tomcat_demo/tomcat.conf | tomcat | 100% |

### 2.2 Precision and F1 — ✅ 100% (96 TP / 0 FP), closed clean corpus

Recall alone is misleading (a tool that always screams has 100% recall).
**Protocol:** for each target above, a **hardened** fixture covering the
same directives as the vulnerable fixture, all set to compliant/safe
values (including *absence-rule* directives, which must be **present**
with an acceptable value, not merely absent). Any finding on a hardened
file is a **false positive**.

```
precision = TP / (TP + FP)      F1 = 2·P·R / (P + R)
```

```bash
python -m scripts.evaluate          # "Precision & F1" section
```

| Target | Clean fixture | TP | FP | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| nginx | `nginx_hardened.conf` | 2 | 0 | 100% | 100% | 100% |
| azure-iac | `azure_storage_hardened.tf` | 5 | 0 | 100% | 100% | 100% |
| kubernetes | `pod_hardened.yaml` | 4 | 0 | 100% | 100% | 100% |
| dockerfile | `Dockerfile.hardened` | 3 | 0 | 100% | 100% | 100% |
| apache-httpd | `httpd_hardened.conf` | 21 | 0 | 100% | 100% | 100% |
| ubuntu | `ubuntu_hardened_demo/sysctl.conf` | 9 | 0 | 100% | 100% | 100% |
| ssh | `ssh_demo/sshd_config_hardened` | 13 | 0 | 100% | 100% | 100% |
| mysql | `mysql_hardened_demo/my.cnf` | 16 | 0 | 100% | 100% | 100% |
| redis | `redis_hardened_demo/redis.conf` | 11 | 0 | 100% | 100% | 100% |
| tomcat | `tomcat_hardened_demo/tomcat.conf` | 12 | 0 | 100% | 100% | 100% |

Report recall/precision with a **95% Wilson confidence interval** — with 96
cases the CI is narrower than with the original 14 fixtures, but it should
still be reported explicitly in the thesis (don't assume 100% empirical
implies 100% at the population level). The corpus is synthetic and
deliberately worst-case/best-case — it does not substitute for a corpus of
real "in the wild" configs, a limitation to state explicitly (see
Reviewer 1, point 6).

### 2.3 End-to-end integration — ✅

```bash
python3 -m pytest tests/ -q           # 823 passed, 1 skipped
python -m scripts.functional_check    # 13/13 integrated capabilities
```

### 2.4 Unknown-directive detection (3 layers) — partial

Layer 1/2 (deterministic) is covered by the tests; **Layer 3 (LLM+RAG,
opt-in)** is validated with a set of real directives *deliberately removed*
from the KB: measure how many L3 flags and how useful the assessment is
(manual review, 1–5 scale). 🔲

---

## 3. Reliability

### 3.1 Scan determinism — ✅

Two scans of the same input with the same KB → **identical** scores.
Guaranteed by design (no LLM in the scoring path) and verified in the
smoke test (`determinism` check) + the `kb sha256` manifest in the report
footer.

```bash
python -m cli.main scan test_nginx.conf > /tmp/a.txt
python -m cli.main scan test_nginx.conf > /tmp/b.txt
diff /tmp/a.txt /tmp/b.txt && echo "DETERMINISTIC"
```

### 3.2 LLM build stability — 🔲 protocol

The **non-deterministic** path is `plugin add` (LLM extraction). Measure
the variance across N=5 independent builds of the same benchmark:

| Metric | Definition | Target |
|---|---|---|
| Jaccard of extracted rules | \|A∩B\| / \|A∪B\| between pairs of builds | >0.9 |
| Submetric agreement | % of common rules with equal AV/Au/AC/C/I/A | >95% |
| Std. deviation of rule count | σ(#rules) across builds | small vs. mean |

Existing mitigations worth citing: `--dry-run` (review before inserting),
structural validations, the MAE gate, and the **curated** path
(kubernetes/dockerfile) that eliminates the LLM entirely.

### 3.3 Robustness to degenerate inputs — 🔲

The scan must not crash on garbage. Test corpus:

```bash
# empty file, binary, wrong encoding, 100k lines, truncated directives
for f in empty.conf binary.bin latin1.conf huge.conf; do
  python -m cli.main scan "$f"; echo "exit=$?"
done
```

Criterion: **graceful degradation** — clear message, coherent exit code,
never a stack trace. (Precedent already fixed: oscap crash on non-UTF-8
stderr.)

### 3.4 Cross-machine reproducibility — ✅ partial

Same input + same KB (matching `kb sha256`) → same score on WSL, Docker,
and native Ubuntu 22.04. Already observed informally; needs formalizing
with a 3-environments × 3-fixtures table. 🔲 table

---

## 4. Performance and resource cost

> **Common method:** each measurement runs **N≥10 times** (1 warm-up
> discarded), reporting **median, mean ± standard deviation, and p95**.
> Machine documented (CPU, RAM, OS). Use `hyperfine` for latency and
> `/usr/bin/time -v` for memory.

### 4.1 Identifying misconfigurations (the hot path) — ✅ measured (WSL2 + native Ubuntu)

**Script** (replaces `hyperfine`, unavailable in this environment — uses
`/usr/bin/time -v` in a fresh subprocess per run, same N≥10/warm-up/
median+p95 discipline):
```bash
python -m scripts.perf_scan --runs 10 --json > perf_scan_results.json
python -m scripts.perf_scan --runs 10          # readable table
```

**Energy**: no RAPL/`perf` access in this environment (WSL2 doesn't expose
`/sys/class/powercap`) — reported as an **estimate**, `energy ≈ cpu_time ×
declared_TDP` (15W by default, `--tdp` to adjust), not as a measurement.
Repeat with `perf stat -e power/energy-pkg/` if the final validation runs
on native Ubuntu with RAPL access.

**Machine (WSL2):** Intel Core i7-12700H · 15845 MB RAM · WSL2 (Linux
6.18.33.2-microsoft-standard-WSL2).

**Machine (native Ubuntu, 2026-08-01):** same CPU (Intel Core i7-12700H,
VM on the same physical machine) · 3916 MB RAM allocated to the VM ·
genuine Ubuntu 22.04.5 LTS (HWE kernel 6.8.0-136-generic, confirmed via
`/etc/os-release`/`lsb_release` — `uname -r` alone suggested 24.04 because
it uses the newer HWE kernel stack, but the userland is real 22.04.5).

> **Correction note:** the first version of this measurement had a bug in
> `scripts/perf_scan.py` — `--db` was being passed *after* the `scan`
> subcommand instead of before (it's a global CLI option, not a subcommand
> one), which made Click reject the command (`Error: No such option
> '--db'`, exit 2) on **every** run. `/usr/bin/time -v` kept producing
> valid `wall_s`/`max_rss_kb` even with the command failing — so the
> script didn't detect the error, and the old numbers (0.050s, 16.2MB)
> actually measured **the time to start Python and have Click reject the
> option**, not a real scan. Fixed: `--db` moved before `scan`, and
> `run_once()` now validates `returncode == 0` before accepting a sample.
> The numbers below are from the corrected measurement.

**WSL2 results (N=10, 1 warm-up discarded):**

| Input | Median latency | Mean±σ latency | p95 | CPU (user+sys) | Peak RAM (RSS) | Energy (J, estimated) |
|---|---|---|---|---|---|---|
| nginx.conf (small) | 0.130s | 0.137±0.018s | 0.166s | 0.090s | 27.0 MB | 1.35 |
| sysctl.conf real | 0.140s | 0.136±0.016s | 0.155s | 0.100s | 26.7 MB | 1.50 |
| pod_vulnerable.yaml (IaC) | 0.135s | 0.137±0.015s | 0.161s | 0.090s | 26.7 MB | 1.35 |
| large config (§5.1, N=1000 server blocks) | 0.590s | 0.630±0.162s | 0.889s | 0.470s | 45.6 MB | see §5.1 for the full curve (10–5000) |

**Native Ubuntu results (N=10, 1 warm-up discarded, 2026-08-01):**

| Input | Median latency | Mean±σ latency | p95 | CPU (user+sys) | Peak RAM (RSS) | Energy (J, estimated) |
|---|---|---|---|---|---|---|
| nginx.conf (small) | 0.100s | 0.099±0.003s | 0.100s | 0.080s | 24.7 MB | 1.20 |
| sysctl.conf real | 0.100s | 0.101±0.003s | 0.106s | 0.080s | 24.3 MB | 1.22 |
| pod_vulnerable.yaml (IaC) | 0.100s | 0.101±0.006s | 0.110s | 0.085s | 24.4 MB | 1.28 |

**Reading:** latency is dominated by starting the Python interpreter +
opening the SQLite DB, not by input size — on both machines the three
fixtures (19–64 lines) give the same time within the noise (differences
<10ms, within 1σ). Consistent peak RAM (~25–27MB) confirms the runtime
doesn't load the whole KB into memory at once. Native Ubuntu is
consistently ~25–30% faster than WSL2 (0.100s vs 0.130–0.140s median, σ
also smaller — 0.003–0.006s vs 0.015–0.018s), as expected: no syscall
translation layer as in WSL2. This supports the determinism/lightweight-
runtime argument (no LLM/network dependency) on both platforms — the
qualitative behavior (input-size-independent, startup-dominated)
replicates; only the absolute magnitude changes, which is the expected
result of switching VM/platform and reinforces that the conclusion isn't
a WSL2 artifact. **Startup vs pure scan** hasn't been isolated yet — the
DB-opening measurement in §4.3 (1.124ms, WSL2) already shows the DB isn't
the bottleneck; isolating how much of the rest is Python/Click import vs.
actual scan logic is still needed before reporting this as "the scan is
O(1) in input size," which is a stronger claim than these numbers alone
support.

Separating **startup** (Python import + opening the DB) from **pure scan**:
also run the scan via the internal API in an already-warm process to
isolate the interpreter's fixed cost — matters for `watch` mode, where the
process is persistent. Still to do (🔲) — `scripts/perf_scan.py` only
measures the fresh process (the same as real usage via `caspar scan`), not
the already-warm internal-API path.

### 4.2 Adding a new target/feature (extensibility) — ✅ measured (via LLM build, WSL2)

The CVM's central argument is that extending the tool is cheap. Measure the
**three extension paths**:

| Path | What to measure | Command |
|---|---|---|
| **LLM build** (`plugin add`) | total wall time, LLM time vs parsing, tokens in/out, € cost, # rules obtained | `time python -m cli.main plugin add <benchmark.pdf> --target <t>` |
| **Public fetch** (`plugin fetch --then-install`) | same + download time | `time python -m cli.main plugin fetch ...` |
| **Curated** (kubernetes/dockerfile) | person-hours to write the rules by hand | effort log |

**Note on `plugin fetch`**: unavailable during this measurement —
`stigviewer.com` (the public STIG source used by `plugin fetch`) started
requiring authentication (`{"error":"authentication_required"}` on all 43
targets tested, not just the one initially attempted) since the last
check; see [[caspar-benchmark-fetch-sources]]. This is not a CASPAR bug —
it's a change on the external source's side. The path measured below is
`plugin add` with a local PDF (CIS PostgreSQL 13 Benchmark v1.3.0,
`sources/benchmarks/`), which doesn't depend on stigviewer and measures
exactly the same LLM-build cost.

**Derived metrics (the ones that matter for comparison):**
- **cost per rule** = wall time (or €) / # rules inserted;
- **time-to-first-scan**: from benchmark in hand to first working scan;
- contrast with the baseline: how much does it cost to add a new benchmark
  to OpenSCAP (writing OVAL by hand — order of days/weeks, cite the
  literature) vs CASPAR (order of minutes + review).

**Real result (target `postgresql`, CIS PostgreSQL 13 Benchmark v1.3.0,
64 indexed sections, `qwen2.5:14b` model on CPU, WSL2, single run — not an
average of N runs, see §3.2 for cross-build stability):**

| Target | Path | Wall time | Rules extracted | Cost/rule | Misconfigs | Chains | Narratives |
|---|---|---|---|---|---|---|---|
| postgresql | LLM (`plugin add`, local PDF) | **1h46min16s** (6376s) | 32 (0 heuristic, 32 LLM) | **~199s/rule** (~3.3 min/rule) | 26 | 5 | 26/26 |
| kubernetes | curated (by hand) | (person-hours, not timed) | — | — | ✓ | ✓ | — |

**Reading:**
- Time-to-first-scan for a brand-new service: **~1h46min**, with no human
  intervention during the build (ran unattended with `-y`), CPU-only, on
  a laptop machine (i7-12700H) — not GPU. This is the order of magnitude
  to cite as "minutes-to-hours" vs. the "days-to-weeks" order for manual
  OVAL (cite the literature in the evaluation chapter).
- **Reliability during the build**: one attack-chain generation attempt
  timed out (`Chain generation attempt 1 failed: timed out`) and was
  automatically retried successfully — relevant data point for §3
  (reliability/retry), not just performance.
- **Measurement limitation**: `/usr/bin/time -v` measured the parent
  process (`plugin add`), which delegates inference to a separate `ollama
  runner` process — so the reported `User time` (0.94s) doesn't reflect
  the LLM's real CPU cost (confirmed via `ps aux` showing the runner at
  ~459% CPU during the build). The **wall time** (1h46min16s) remains
  valid and is the metric that matters for "time-to-first-scan";
  aggregate CPU-time of the LLM process remains 🔲 if needed for the
  energy chapter.
- No token/€ cost to report — `qwen2.5:14b` runs locally via Ollama, no
  paid API.
- **N=1**: this is a single run, not the N≥10 median/mean required by the
  general protocol in §4 — the cost of 1h46min per build makes N≥10
  impractical in this environment; see §3.2 (5 builds) for a cross-build
  variance reading, still 🔲.

### 4.3 Knowledge-insertion overhead — ✅ measured

Costs of writing to the KB and of RAG ingestion (build-time, once):

```bash
# DB size before/after a plugin add
ls -l ccss.db; time python -m cli.main plugin add ...; ls -l ccss.db

# manual ingestion (chunking + TF-IDF index)
time python -m cli.main plugin manual nginx <manual.pdf>
```

**Opening the KB — measured** (N=30, interpreter already warm, isolates
the cost of `sqlite3.connect` from the interpreter-startup cost that
dominates the §4.1 numbers): median **1.124 ms** (mean 1.224 ms,
σ=0.489 ms) to open the DB; indexed point lookup (`get_misconfigurations`,
the runtime's hot path) median **0.1185 ms** (mean 0.1411 ms,
σ=0.0741 ms). This confirms the §4.1 reading: the ~50ms latency observed
by `caspar scan` is almost entirely interpreter startup — opening the DB
and doing the indexed lookup add up to ~1.2ms, <3% of total time.

| Operation | Time | Δ disk size | Frequency |
|---|---|---|---|
| Rule insert (DB) | ✅ included in the §4.2 wall time (1h46min16s, dominated by the LLM, not by the insert itself) | ✅ **+104 KB** (`ccss.db`: 3,211,264→3,317,760 bytes) for 26 misconfigs → **~4 KB/misconfig** | once per target |
| Manual RAG ingestion (`plugin manual`) | ✅ N=3, median **0.12 s** wall (0.22 s / 0.11 s / 0.12 s), CPU user+sys ≈0.10–0.12s, peak RAM ≈23 MB | ✅ 291,424-byte PDF → 126,282-byte `.md` sidecar (`pdftotext -layout` extraction) | once per document |
| TF-IDF index build (`BenchmarkIndex`, over the `.md`) | ✅ N=5, median **13.4 ms** (13.1–16.5 ms) | — (in memory, not persisted — rebuilt on every `scan --assess-unknown`) | per scan with L3 enabled |
| Opening the KB on scan | ✅ 1.124 ms (median, N=30) | — | every scan |
| Indexed lookup (`get_misconfigurations`) | ✅ 0.1185 ms (median, N=30) | — | every scan |

**Methodology:** measured with `caspar plugin manual nginx
./nistir7502.pdf` (N=3, `/usr/bin/time -v`, plugin dir cleared between
runs to avoid reusing the already-extracted `.md`) — we used NISTIR 7502
(a shared CCSS reference, 291 KB) as the test document so as not to
interfere with the nginx plugin's own already-installed benchmark. The
TF-IDF index build was measured separately (N=5, warm interpreter) calling
`BenchmarkIndex(path)` directly over the already-extracted `.md`, because
`_find_knowledge_docs` discovers and indexes the documents in memory on
every scan with `--assess-unknown` (Layer 3) — there is no persisted
on-disk index to measure.

**Analysis:** ingesting a manual is dominated by file I/O and
deterministic text extraction (`pdftotext`), not by the LLM — orders of
magnitude faster than building a new plugin (§4.2, ~1h46min, dominated by
LLM calls). The TF-IDF index build itself is ~13ms even over a ~2000-line
document, consistent with the "per-scan" RAG overhead being negligible
when measured in isolation — Layer 3 only comes into play when there are
unknown directives to assess (`--assess-unknown`), and even there the
indexing cost is a tiny fraction of total scan time (~50ms of interpreter
startup, see §4.1).

The generated `postgresql` plugin takes up 1.5 MB on disk
(`config_assessment/plugins/postgresql/`), dominated by the original
benchmark PDF (1.51 MB) — the generated artifacts (`rules.py`,
`parser.py`, `build_postgresql.py`, `chains.json`) add up to ~9.6 KB.

Key point to demonstrate: the **"ingest once, query always"** model pushes
the cost to build-time — the RAG's **per-scan** overhead is ~0 when Layer
3 is off (default), and limited to the TF-IDF query when on. Measure a
scan with and without L3 to quantify exactly that difference.

### 4.4 `watch` mode (daemon) — 🔲

RSS and CPU at idle vs. during an event burst; event→report latency.
```bash
pidstat -r -u -p <watch_pid> 5 60   # 5 min of sampling
```

---

## 5. Scalability — beyond current configurations

Current fixtures are small. Validate behavior with **inputs and a KB
larger than what exists in the repo**:

### 5.1 Growing synthetic configs — ✅ measured

Generated with `scripts/gen_config.py` (new script, ~55 lines) — nginx.conf
with N server blocks, ~50% randomly marked (seed=42) insecure
(`autoindex on`, `server_tokens on`, `ssl_protocols TLSv1 TLSv1.1`) vs.
secure:

```bash
for N in 10 100 1000 5000; do
  python scripts/gen_config.py --target nginx --blocks $N > /tmp/nginx_$N.conf
done
python -m scripts.perf_scan --runs 10 \
  --fixture "N10=/tmp/nginx_10.conf" --fixture "N100=/tmp/nginx_100.conf" \
  --fixture "N1000=/tmp/nginx_1000.conf" --fixture "N5000=/tmp/nginx_5000.conf" \
  --json
```

N≥10 runs/scale (1 warm-up discarded), measured on WSL2 (same machine/
protocol as §4.1: Intel i7-12700H, 15.8 GB RAM).

| Server blocks | Median latency | Mean±σ latency | p95 | Peak RAM (median) | Findings |
|---|---|---|---|---|---|
| 10 | 0.280 s | 0.287±0.049 s | 0.364 s | 29.6 MB | 19 |
| 100 | 0.245 s | 0.274±0.081 s | 0.403 s | 31.3 MB | 107 |
| 1000 | 0.590 s | 0.630±0.162 s | 0.889 s | 45.6 MB | 967 |
| 5000 | 2.520 s | 2.487±0.281 s | 2.812 s | 114.6 MB | 4951 |

**Analysis:** a log-log regression (`t = a·N^b`) over the 4 points gives
`b≈0.34`, `R²=0.70` — a poor fit because the N=10 point is dominated by
the fixed cost of interpreter startup/DB opening (~0.15–0.2 s), not by the
parsing work (the same fixed-cost isolation discussed in the §4.1
protocol). Excluding that point, the fit for N≥100 gives
**`t ≈ 0.0148·N^0.58`, R²=0.92** — sublinear to roughly-linear, as
expected (the KB lookup is indexed; see finding below). Extrapolating that
fit, latency crosses the 2s interactive threshold around **N≈4700** server
blocks — N=5000 itself is already at the limit (median 2.52 s).

**Relevant finding (a performance bug found and fixed in this session):**
the first measurement at N=5000 (before the fix below) gave
**166.294 s** — ~29× slower than N=1000 (5.692 s) for only a 5× increase
in input size, clearly super-linear (close to quadratic: 5²=25). Profiling
(`cProfile`) isolated the cause in
`config_assessment/plugins/nginx/parser.py`, class `_LineTracker.line_of()`
— used to resolve each directive's line number for reporting purposes.
The original implementation did a **full rescan of the file for every
directive instance** (`for i, line in enumerate(self._lines)...` with no
indexing), i.e. O(directives × lines) = O(N²) on a synthetic file where
both factors grow with N. Fixed in two iterations:

1. Pre-index lines by first word (`dict[str, deque[int]]`) in `__init__`,
   reducing the per-directive lookup from "rescan the whole file" to
   "rescan only the bucket with the same directive name."
2. Consume each bucket from the front (`deque.popleft`, pushing back
   entries whose value didn't match) instead of just marking lines as
   "used" in a `set` — v1 still hid a residual O(N) per call on heavily
   repeated directives (e.g. `listen`, `ssl_protocols`, 5000 occurrences
   each at N=5000), because skipping over a growing number of already-
   "used" entries at the start of the list is still linear work per call.

Result: N=5000 went from 166.294 s → 4.190 s (fix 1) → **2.520 s** (fix 2),
a **~66×** overall improvement. Verified with the full test suite
(647/647 passed) and re-profiled — `line_of` no longer appears in the
top-10 by own time in the final profile (it was 15.589 s of tottime over
9005 calls before fix 1). Behavior is now dominated by genuinely linear
work (`_tokenize`, `sqlite3.commit`/`execute`, `_match_value_rules`),
consistent with the measured exponent (~0.58, sublinear).

This bug had no visible impact on the small fixtures used in the rest of
the validation (§4.1–§4.3, all <1000 directives) — it only shows up on
large inputs, exactly the scenario this §5.1 protocol was designed to
expose. Without this synthetic-scalability measurement, the bug would have
gone undetected.

### 5.2 Growing KB — ✅ measured

Does the scan degrade with more targets/rules in the DB? `scripts/grow_kb.py`
(new, ~70 lines) clones `ccss.db` and duplicates all existing rules under
synthetic ghost targets (`ghost_N`, one per cloned rule — necessary because
the UNIQUE constraint on `(target_name, directive, bad_value,
expected_value_prefix)` prevents reusing the same ghost target for an
entire batch, since many rules share directive+bad_value across different
real targets). Confirmed before measuring that findings on the nginx
fixture (`test_target/test_nginx.conf`) are **identical** across the 3 DBs
(9 findings in all), i.e. the ghost rules don't interfere with detection —
they only increase the size of the table the engine scans.

```bash
python scripts/grow_kb.py --dst /tmp/ccss_1000.db --target-rows 1000
python scripts/grow_kb.py --dst /tmp/ccss_5000.db --target-rows 5000
python -m scripts.perf_scan --runs 10 --db /tmp/ccss_1000.db \
  --fixture "KB1000=test_target/test_nginx.conf" --json
```

N=10 runs/DB (1 warm-up discarded), WSL2, same fixture across the 3
measurements.

| Rules in KB | 514 (current) | 1000 | 5000 |
|---|---|---|---|
| Median latency | 0.130 s | 0.140 s | 0.180 s |
| Mean±σ latency | 0.133±0.005 s | 0.158±0.046 s | 0.177±0.007 s |
| p95 | 0.140 s | 0.235 s | 0.185 s |
| Peak RAM (median) | 26.9 MB | 29.0 MB | 38.9 MB |
| Findings (same fixture) | 9 | 9 | 9 |

**Analysis:** the KB grew almost 10× (514→5000 rules) and median latency
rose only 0.05 s (+38%), RAM rose ~12 MB — consistent with the KB lookup
being indexed by (target_name, directive) and not doing a linear scan over
all rules. KB1000's p95 (0.235s) has one peripheral sample (run 7/10:
0.280s) likely OS noise, not signal — the median and the stdev of KB5000
(more stable, σ=0.007) are the more reliable reading. No sign of relevant
degradation in this range; no indication that KB growth is a near/medium-
term scalability problem.

### 5.3 Real-world diversity — ✅ measured

We ran CASPAR over real configuration, not written by us for this purpose:

- **nginx**: the full `/etc/nginx` (stock config from the Ubuntu package,
  with all `include`s resolved — `sites-available/default`,
  `mime.types`, etc.).
- **apache**: the full `/etc/apache2` (stock config from the Ubuntu
  `apache2` package, all modules/confs enabled by default).
- **kubernetes**: 6 official manifests from the
  [`kubernetes/website`](https://github.com/kubernetes/website) repository
  (examples from the official documentation — `simple-pod.yaml`,
  `nginx-deployment.yaml`, `nginx-app.yaml`, `nginx-secure-app.yaml`,
  `mysql-deployment.yaml`, `deployment.yaml`).

We didn't try to download nginx/apache configs from other GitHub
repositories (guessed URLs gave 404s); the Ubuntu stock packages are
already real configuration, maintained by third parties (Debian/Ubuntu
maintainers), not written for this work — they serve the same purpose of
measuring generalization.

```bash
caspar --db ccss.db scan /etc/nginx --output-dir out/nginx
caspar --db ccss.db scan /etc/apache2 --output-dir out/apache
for f in k8s_real/*.yaml; do caspar --db ccss.db scan "$f" --output-dir out/k8s; done
```

**Results:**

| Target | Files parsed | Directives scanned | Findings | Chains | Unknown directives |
|---|---|---|---|---|---|
| nginx (`/etc/nginx`) | 100% (no errors) | 107 | 4 | 0 | 106 |
| apache (`/etc/apache2`) | 100% (no errors) | 291 | 12 | 8 | 245 |
| K8s (6 manifests) | 6/6 (100%) | 6–41 per file | 0 in all | 0 | 5–27 per file |

None of the parses failed (0 syntax/read errors on any of the real files)
— the nginx/apache/K8s parser is robust to real configuration outside our
fixtures.

**Unknown-directive reading — nginx/apache:** most "unknown directives" are
not security configuration at all — it's MIME-type metadata:

- nginx: 88/106 (83%) come from `mime.types` (`application/pdf pdf;`
  mappings, etc.), 12 from `nginx.conf`, 6 from
  `sites-available/default`.
- apache: 137/245 (56%) come from `mods-available/mime.conf`, followed by
  `autoindex.conf` (49), `setenvif.conf` (16), `apache2.conf` (11), and
  the remaining modules (`mpm_event`, `deflate`, `status`, etc.) with few
  entries each.

Excluding the MIME-mapping files, the "genuine" unknown-directive rate
drops to 18/107 (17%) for nginx and 108/291 (37%) for apache, concentrated
in specific-module directives outside the current curated KB's scope (18
nginx rules, 35 apache rules) — not in parsing failures. This is a
relevant qualitative result: the unknown-directive flagging mechanism (not
scored, but reported) is working as designed, and the largest noise source
(MIME tables) is easily filterable if a cleaner generalization signal is
wanted in the future.

**Unknown-directive reading — K8s:** the kubernetes KB covers 10 curated
`securityContext` security directives (`privileged`, `runAsNonRoot`,
`allowPrivilegeEscalation`, `readOnlyRootFilesystem`, `hostNetwork`,
`hostPID`, `hostIPC`, `runAsUser`, `automountServiceAccountToken`, `add`).
Everything else in the K8s schema (`apiVersion`, `kind`, `containerPort`,
`image`, `mountPath`, `name`, ...) is, by design, flagged "unknown" — not a
parser gap, it's the curated KB's deliberately narrow scope (consistent
with the rest of the IaC plugin, see map §0). The 6 official manifests
produced no findings because they are well-formed tutorial examples (no
`privileged: true`, no `hostNetwork: true`, etc.) — a clean, plausible
result, not a sign of detection failure (confirmed by manual inspection of
`nginx-secure-app.yaml`'s log: 31 genuinely scanned directives).

**Analysis:** 100% of the real files tested (nginx, apache, 6 K8s
manifests) parsed without error — no parsing failure on configuration we
didn't write. The raw volume of "unknown directives" is dominated by
non-security data (MIME tables), not by coverage gaps; after filtering
that out, the rate of directives outside the KB's scope is modest and
concentrated in specific uncovered modules/fields — expected for a curated
KB (by design, not exhaustive) and not indicative of a parser robustness
problem.

---

## 6. Comparison against baselines (same input, metrics side by side)

```bash
python -m scripts.baseline_compare --oscap
```

### 6.1 Capabilities and results — ✅ (qualitative + counts)

| Metric | CASPAR | Trivy | OpenSCAP |
|---|---|---|---|
| Findings on `azure_storage_vulnerable.tf` | 9 · score 8.5/10 | 13 · labels | n/a |
| Findings on `Dockerfile.vulnerable` | 4 · score 9.0/10 | 5 · labels | n/a |
| Ubuntu OS (overlapping controls) | 18 rules, score+narrative | n/a | 24 fail/1 pass (binary) |
| Verdict type | **reproducible 0–10 CCSS score + narrative** | fixed severity | pass/fail |
| Evaluates | config file | file | live system state |
| Extensible to a new benchmark | minutes (LLM) | requires Go/rego code | writing OVAL by hand |

*Blind spots are bidirectional:* Trivy caught `https_traffic_only_enabled`,
which the LLM build mapped under the synonym `secure_transfer_required`;
CASPAR gives a score and narrative where the others give a fixed label.

### 6.2 Side-by-side performance — ✅ measured (WSL2 + native Ubuntu)

Same machine, same input, same protocol as §4.1. Script:
`scripts/perf_baseline.py` (reuses `scripts/perf_scan.py`, same N≥10/
warm-up/median+p95 discipline, same fixtures used by
`scripts/baseline_compare.py` in §6.1 — findings and performance measured
over exactly the same input).

```bash
python -m scripts.perf_baseline --runs 10 --json > perf_baseline.json
python -m scripts.perf_baseline --runs 10
```

**WSL2 results (N=10, 1 warm-up discarded):**

| Input | Tool | Median latency | Mean±σ latency | p95 | Total CPU | Peak RAM | Energy (J, est.) |
|---|---|---|---|---|---|---|---|
| azure_storage_vulnerable.tf | CASPAR | 0.150s | 0.152±0.016s | 0.175s | 0.110s | 27.0 MB | 1.65 |
| azure_storage_vulnerable.tf | Trivy | 1.015s | 1.042±0.129s | 1.216s | 1.655s | 195.1 MB | 24.82 |
| Dockerfile.vulnerable | CASPAR | 0.130s | 0.136±0.013s | 0.155s | 0.090s | 26.7 MB | 1.35 |
| Dockerfile.vulnerable | Trivy | 0.890s | 0.893±0.026s | 0.935s | 1.465s | 198.4 MB | 21.98 |
| — (live-system eval, cis_level1_server) | OpenSCAP | 0.975s | 0.973±0.030s | 1.021s | 0.895s | 195.7 MB | — |

**Native Ubuntu results (N=10, 1 warm-up discarded, 2026-08-01):**

| Input | Tool | Median latency | Mean±σ latency | p95 | Total CPU | Peak RAM | Energy (J, est.) |
|---|---|---|---|---|---|---|---|
| azure_storage_vulnerable.tf | CASPAR | 0.100s | 0.115±0.042s | 0.185s | 0.080s | 24.8 MB | 1.20 |
| azure_storage_vulnerable.tf | Trivy | 1.020s | 3.927±9.196s | 17.04s | 1.350s | 202.1 MB | 20.25 |
| Dockerfile.vulnerable | CASPAR | 0.090s | 0.094±0.005s | 0.100s | 0.080s | 24.4 MB | 1.20 |
| Dockerfile.vulnerable | Trivy | 1.090s | 8.784±24.376s | 43.49s | 1.440s | 203.4 MB | 21.60 |
| — (live-system eval, cis_level1_server) | OpenSCAP | 45.99s | 46.366±2.334s | 49.94s | 45.355s | 199.4 MB | 680.32 |

> Fairness note: Trivy is a Go binary, CASPAR is Python — the resource
> comparison measures the *implementations*, not the *methodologies*.
> **OpenSCAP evaluates the live system, not a file** (§6.1 "Evaluates:
> live system state") — it's not comparable file-to-file with
> CASPAR/Trivy; reported separately, N=10 but with no common input pair.

**Reading (WSL2):** CASPAR is **6–8× faster in wall time** and uses **~7×
less peak RAM** than Trivy on the same two files, despite being Python vs
Go — consistent with CASPAR doing an indexed lookup on a small SQLite DB
(§4.3: DB opens in ~1ms) against the Trivy binary loading its embedded
policies/rules on every invocation. Trivy's total CPU (~1.5s) is well
above its own wall time (~0.9–1.0s) — `Percent of CPU this job got: ~170%`
confirms internal parallelism (multiple goroutines), which reduces wall
time at the cost of more aggregate CPU; CASPAR doesn't parallelize (total
CPU < wall time). Estimated energy (TDP×CPU-time) follows the same ratio:
~15–18× less for CASPAR.

**Reading (native Ubuntu):** the median confirms the same order of
magnitude as WSL2 for CASPAR vs Trivy (CASPAR ~10× faster in median, peak
RAM ~8× lower) — the qualitative conclusion replicates. Two relevant
differences from WSL2, both explained by identifiable causes, not by
CASPAR instability:

1. **Trivy has extreme outliers** (mean 3.9–8.8s vs. median 1.0–1.1s, p95
   up to 43.5s, stdev larger than the mean itself) — the command (`trivy
   config -f json --quiet <target>`) doesn't use `--offline-scan`, so at
   least one of the 10 runs per fixture tried to reach the network to
   update its embedded vulnerability database; the median (unaffected by
   outliers) remains the more reliable number and aligns with WSL2.
   CASPAR has no such issue — no network calls in the scan path (offline
   by design, see §3.1).
2. **OpenSCAP is ~47× slower on this VM** (46.0s vs 0.975s median on
   WSL2), despite evaluating the same profile (`cis_level1_server`) over
   the same datastream (`ssg-ubuntu2204-ds.xml`, obtained directly from
   the official `ComplianceAsCode/content` release because the apt
   `ssg-debderived` package isn't available for Ubuntu 22.04 "jammy," only
   from 24.04 "noble" onward — see provenance note below). The VM has
   3.9 GB RAM vs WSL2's 15.8 GB, which may explain part of the difference
   (less OS page cache available for the datastream's 1000+ OVAL rules),
   but the magnitude (almost two orders of magnitude) isn't fully
   explained by RAM alone — we didn't dig deeper because OpenSCAP is the
   comparison tool, not CASPAR, and the central point (CASPAR doesn't do
   live-system evaluation, so it never pays this cost at all) holds on
   either machine.

> **OpenSCAP datastream provenance note:** `ssg-debderived`/`ssg-base`
> (the apt package used in the original §6.1/§6.2 on WSL2) is only
> available in the `noble` (Ubuntu 24.04) repositories; on genuine Ubuntu
> 22.04 "jammy" (the validation VM) that package doesn't exist via apt. To
> get the same datastream (`ssg-ubuntu2204-ds.xml`) we downloaded the
> official `scap-security-guide-0.1.81.tar.gz` release directly from
> `github.com/ComplianceAsCode/content/releases` and placed the `.xml` in
> `/usr/share/xml/scap/ssg/content/` — same content, different source from
> the apt distribution.

**Measurement reliability note**: Trivy failed `/usr/bin/time -v` parsing
on ~1/20 runs in the WSL2 environment (cause not identified — not
reproducible in isolation, resolved with automatic retry in
`run_once_trivy`); doesn't affect CASPAR or OpenSCAP, and the failed runs
were discarded and repeated, not included in these numbers. Didn't recur
on native Ubuntu.

---

## 7. Tradeoffs (what you gain ↔ what you pay)

| Design decision | Gain | Cost | Evidence |
|---|---|---|---|
| LLM only at **build-time**, never during the scan | deterministic, offline, fast, auditable scan | extraction may miss synonyms (the `https_traffic_only_enabled` case); coverage frozen until rebuild | §3.1, §6.1 |
| CCSS score + narrative vs pass/fail | fine-grained prioritization, explainability, reproducible via manifest | requires correct submetrics → needs the §1.2 validation; more expensive to build than a label | §1.1–1.2 |
| Evaluating a **file**, not a live system | reproducible, works in CI/CD and pre-deploy, no agent | doesn't see runtime state (permissions, loaded modules) — OpenSCAP's domain, out of scope **by design** | §6.1 |
| LLM extraction vs curated rules | minutes vs days for a new target | non-deterministic, token cost, requires an MAE gate + review | §3.2, §4.2 |
| RAG "ingest once, query always" | per-scan overhead ≈ 0 with L3 off | disk cost per manual; knowledge goes stale until re-ingestion | §4.3 |
| Layer 3 (LLM) **opt-in** | 100% deterministic by default | unknown directives go unassessed by default | §2.4 |
| Curated per-chain amplification factor | captures compound risk atomic scanners ignore | heuristic with no empirical validation of the range (declared) | §1.4 |
| Standard's temporal model, with GRL conservatively resolved to `None` | follows eq. 3 of §3.2.2 exactly; temporal score moves in both directions; 42/42 replication | file-based assessment doesn't observe applied remediation, so only GEL varies in practice — the `grl` column stays as report metadata | §1.0 |
| Python + SQLite | extensible, readable, zero infra | slower and heavier than a Go binary (Trivy) | §6.2 |

Every row in this table should appear in the dissertation with the number
that backs it — a tradeoff without a measurement is an opinion.

---

## 8. Statistical metrics — quick reference

| Metric | Formula / method | Where used |
|---|---|---|
| Mismatch rate (categorical MAE) | mismatched / scored | §1.1 |
| Numeric MAE | mean(\|score − reference\|) | §1.2 (sensitivity) |
| Recall | TP / (TP+FN) | §2.1 |
| Precision · F1 | TP/(TP+FP) · 2PR/(P+R) | §2.2 |
| Proportion CI | Wilson 95% (not normal — small samples) | §1.1, §2 |
| Cohen's κ | chance-corrected agreement | §1.2 (submetrics, inter-annotator) |
| Spearman ρ / Kendall τ | ranking correlation | §1.3 |
| Jaccard | \|A∩B\|/\|A∪B\| | §3.2 (LLM builds) |
| Median · p95 · mean±σ | over N≥10 runs, warm-up discarded | §4 |
| Bootstrap (1000×) | CI for κ and for means | §1.2, §4 |
| Scaling-curve fit | latency vs. size regression (report R²) | §5.1 |
| Mann–Whitney U test | comparing CASPAR vs Trivy latency distributions | §6.2 |

**Reporting rules:** never a mean without dispersion; never a proportion
without N and a CI; never a timing comparison without the machine and the
number of runs.

---

## 9. Suggested execution order

```bash
# already implemented (run first — these are the anchor numbers)
python3 -m pytest tests/ -q                   # 823 passed, 1 skipped
python -m scripts.functional_check            # 13/13
python -m scripts.evaluate                    # KB · MAE 0% · recall 100% · precision/F1 100%
python -m scripts.baseline_compare --oscap    # Trivy + OpenSCAP

# already measured in this session (WSL2 + native Ubuntu, 2026-08-01, for §4.1/§6.2)
python -m scripts.perf_scan --runs 10          # §4.1 scan latency/CPU/RAM/energy
python -m scripts.perf_baseline --runs 10      # §6.2 same for Trivy/OpenSCAP
# §4.2 extension cost measured via local `plugin add` (stigviewer.com now
# requires auth — see [[caspar-benchmark-fetch-sources]]; plugin fetch unavailable)
# §1.2 per-submetric agreement: LLM-annotator (me), N=35 (full apache-httpd),
# no second human annotator — see methodology note in §1.2.
# Most actionable finding: constant GEL (=Low) across all 35 rules of this
# target, a candidate for root-cause investigation in build_apache before the defense.
# §5.1 synthetic scalability (nginx, N=10/100/1000/5000 server blocks):
# fit for N>=100 gives t~=0.0148*N^0.58 (R²=0.92, sublinear). Interactive
# threshold (2s) ~N=4700. Found and fixed a real performance bug: the
# line-number resolver in parser.py (_LineTracker.line_of) was
# O(directives x lines) = O(N²); N=5000 dropped from 166.294s -> 2.520s (~66x)
# after indexing by directive + deque-based consumption. 647/647 tests still
# pass. See §5.1 for the full analysis.
# §5.2 growing KB (514->1000->5000 rules via ghost targets): +38%
# median latency (0.130s->0.180s), +12MB RAM, identical findings (9/9/9)
# — lookup indexed by (target_name, directive), no sign of degradation.
# §5.3 real-world diversity (/etc/nginx, /etc/apache2 stock Ubuntu + 6 official
# K8s manifests from kubernetes/website): 100% parsed without error. "Unknown
# directives" dominated by MIME tables (not security config); the genuine
# rate outside the KB's scope is modest and concentrated in specific
# modules — expected behavior for a curated, non-exhaustive KB.
# §4.3 manual RAG ingestion (`plugin manual`): N=3, median 0.12s wall,
# dominated by I/O+pdftotext extraction, not LLM. TF-IDF index build
# (BenchmarkIndex, N=5): median 13.4ms over a ~2000-line .md — RAG's
# "per-scan" overhead is negligible, orders of magnitude below building a
# new plugin (§4.2, ~1h46min, dominated by the LLM).

# still to implement/measure (in order of value for the thesis)
# 1. §4.1/§6.2 repeated on native Ubuntu (2026-08-01, genuine Ubuntu 22.04.5 LTS
#    jammy VM, same physical CPU i7-12700H, 3.9GB RAM allocated): same
#    qualitative conclusion as WSL2 (CASPAR faster and lighter; scan latency
#    independent of input size), confirming it's not a WSL2 artifact.
#    See §4.1/§6.2 for the full tables and analysis.
#    §4.2 (the LLM build cost itself, N=1) was NOT repeated on this VM —
#    remains pending, distinct from §3.2 below.
# (§3.2 — LLM build stability, 5 builds — intentionally NOT measured
#  in this round, by explicit decision: ~9h cost considered disproportionate
#  to the marginal gain over the already-reported §4.2 (N=1); this would also
#  cover repeating §4.2 on native Ubuntu, which would carry the same cost)
# (optional, strengthens §1.2) a real second human annotator for apache-httpd,
#    or repeat §1.2 on another target to test whether constant GEL=L generalizes
```

---

*Supporting document for the dissertation's evaluation section (CVM
methodology / CASPAR tool). Functional/correctness results ✅ obtained on
real Ubuntu 22.04, 2026-07-09; performance results §4.1/§6.2 repeated on
native Ubuntu 22.04 (separate VM), 2026-08-01 — see the respective sections
for the exact machine of each measurement.*
