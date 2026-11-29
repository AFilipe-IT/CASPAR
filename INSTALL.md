# INSTALL — from clone to the first scan

This document takes a freshly installed Linux machine through to a reproducible CVM scan. It's
the minimal path: **clone → install → seed → scan**.

Every command below was run exactly as written. Where there's an expected result, it's
transcribed from the real run, not paraphrased.

> **Naming.** CVM (*Configuration Vulnerability Meter*) is the methodology; CASPAR is the
> reference implementation. That's why the command is called `caspar` and the database
> `ccss.db` — the program's names don't change, even when the documentation talks about CVM.

**Validated environments:** Ubuntu 22.04 LTS, Ubuntu 24.04 LTS, Debian 12.
See [docs/06_VALIDACAO.md](docs/06_VALIDACAO.md) for the results matrix.

---

## 0. Prerequisites

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git sqlite3
```

| Package | Why | Required |
|---|---|---|
| `python3` ≥ 3.10 | `pyproject.toml` requires `>=3.10`. Ubuntu 22.04 ships 3.10, Ubuntu 24.04 ships 3.12 — both work. | yes |
| `python3-venv` | Isolated install, without touching the system Python. | yes |
| `git` | Clone the repository. | yes |
| `sqlite3` | Apply the canonical knowledge base (step 3). | yes |
| `poppler-utils` | Only for `caspar build --benchmark <pdf>` (extracting text from PDFs). Not needed to run scans. | no |
| Docker | Only for `caspar scan docker://...`. See [section 6](#6-alternative-path-docker). | no |

Check the Python version:

```bash
python3 --version    # must be 3.10 or higher
```

---

## 1. Clone the repository

```bash
git clone https://github.com/AFilipe-IT/CASPAR.git caspar
cd caspar
```

---

## 2. Install

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
```

**Expected:** finishes in a few seconds with `Successfully installed ... caspar-0.1.0 ...`. There
are only three base dependencies (`pydantic`, `click`, `pyyaml`), so the install is quick.

Confirm:

```bash
caspar --help
```

**Expected:** the help text. After the `Usage:` line, the description is
`CASPAR — Configuration Vulnerability Meter (CVM) reference implementation.`, followed by the
list of commands (`scan`, `build`, `plugin`, `watch`, …).

> If `CASPAR — Configuration Analysis, Security Posture Assessment and Reporting` shows up
> instead, the clone predates the naming unification to CVM (before `66f1159`). Confirm with
> `git log --oneline -1`: an old version lacks the determinism fix and may fail the check in
> section 4.

> ⚠️ **The `pip install --upgrade pip` above isn't decorative.** With Ubuntu 22.04's stock pip,
> `pip install -e ".[dev]"` fails with `ResolutionTooDeep`. With an updated pip it resolves in
> seconds. If you hit that error, upgrade pip before trying anything else.

---

## 3. Seeding the knowledge base

**This step is mandatory.** Without it, any scan fails with:

```
DB 'ccss.db' not found.
Run: caspar build --benchmark <pdf>
```

That message points to `caspar build`, which rebuilds the knowledge base with a local LLM and
takes about **1h46min** (measured). That's not necessary: the repository already includes the
canonical knowledge base, and applying it takes under a second.

```bash
sqlite3 ccss.db < data/ccss_canonical.sql
```

Confirm:

```bash
caspar doctor      # database integrity
caspar targets     # supported technologies
```

**Expected:** `doctor` finishes with `✓ Database is healthy — no issues found.` and `targets`
lists 13 plugins:

```
  apache-httpd  azure-iac  docker    dockerfile  dummy   kubernetes  mysql
  nginx         postgresql redis     ssh         tomcat  ubuntu
```

> The knowledge base lives in `ccss.db` **in the folder where you run the command**. To use it
> from anywhere, set `export CASPAR_DB=$PWD/ccss.db` or pass `--db /path/to/ccss.db` (note:
> global options come *before* the subcommand — `caspar --db X scan f.conf`, never
> `caspar scan f.conf --db X`).

---

## 4. First scan

Create a deliberately vulnerable Apache configuration:

```bash
cat > apache.conf <<'EOF'
ServerTokens Full
ServerSignature On
TraceEnable On
EOF

caspar scan apache.conf
```

> **For a more realistic test**, `caspar demo` writes four sample configurations — Apache and
> NGINX, each in a vulnerable and a hardened version — with nothing to clone:
>
> ```bash
> caspar demo
> caspar scan caspar-demo/apache-vulnerable.conf   # 8.7 HIGH,   4 chains
> caspar scan caspar-demo/apache-hardened.conf     # 4.7 MEDIUM, 0 chains
> ```
>
> The vulnerable/hardened pair shows the score moving for a known reason, which is more
> informative than a single isolated number. The three lines above cover the minimal path;
> `demo` is for understanding what the tool does.

**Expected** — the CASPAR identity, the score panel, and then:

```
  Highest finding 6.0   Highest chain 6.1   Chains triggered 1   → score from findings; chains not scored

  TOP FINDINGS

  #  Severity  Directive      Score  CCSS Vector                   File / Location
  ──────────────────────────────────────────────────────────────────────────────────
  1  MEDIUM    Header           6.0  AV:N AC:L Au:N C:P I:P A:N    -
  2  MEDIUM    ServerTokens     4.7  AV:N AC:L Au:N C:P I:N A:N    apache.conf:1
  3  MEDIUM    ServerSign...    4.7  AV:N AC:L Au:N C:P I:N A:N    apache.conf:2
  4  MEDIUM    TraceEnable      4.0  AV:N AC:M Au:N C:P I:N A:N    apache.conf:3

  ATTACK CHAINS TRIGGERED

  [MEDIUM] info-disclosure-chain: ServerTokens -> ServerSignature   Score: 6.1

  RECOMMENDATION

  !  This configuration scores 6.0 — MEDIUM overall vulnerability.
     Highest-value fix: Header (6.0)
     → Add 'Header always append Content-Security-Policy …'

     Note: these findings compose into info-disclosure-chain, rated 6.1 —
     higher than any single finding.
     Chain: ServerTokens + ServerSignature

  COVERAGE

  3 of 3 directives read from the configuration were matched against the
  knowledge base

  reproducible: caspar 0.1.0 · kb sha256:37087229989b · 35 rules (apache-httpd)
```

> The exact numbers depend on the temporal factors in your knowledge base; the `kb sha256:` in
> the footer identifies it. The output above is the operational summary — `--verbose` shows every
> finding in detail, `--show-chains` the full chain analysis.

**The exit code is 0.** By default `caspar scan` doesn't fail on finding problems — to use it as
a CI gate, pass `--exit-code` (returns 2 on a Critical finding) or `--threshold N` (returns 1
above N).

Note the methodology's central result. The global score (6.0) comes from the **worst individual
finding**, and remains always attributable to a concrete directive you can fix. But the
`info-disclosure-chain` is rated **6.1** — above any finding that composes it (4.7 + 4.7).
`ServerTokens` and `ServerSignature` in isolation are information disclosure; combined, they give
the attacker the exact version *and* confirmation of the software.

That composition is what a pass/fail compliance scanner doesn't capture, and it's CVM's central
contribution. Chains are **reported but not added to the score**: a number that can't be traced
back to a fixable directive is a number you can't act on. The chain shows up as an explicit
warning in the recommendation, precisely so that whoever fixes only the table's first line knows
there's a bigger problem left unresolved.

> **Scores depend on the temporal factors** (`GEL`/`GRL`, visible with `--verbose`). Right after
> seeding they reflect the canonical base; `caspar refresh` (NVD + CISA KEV) and
> `caspar fetch-exploits` incorporate public exploitation data and push those same findings up.
> **Don't run those commands if you want to compare against the output above**: they need network
> access and change the values. The base path is deliberately offline and deterministic.

### Verifying reproducibility

The same input has to produce exactly the same output. To confirm it:

```bash
for i in 1 2 3 4 5; do
  caspar scan apache.conf --report -f json -o out$i >/dev/null 2>&1
done

python3 - <<'EOF'
import json, hashlib, glob
VOLATILE = {"scan_date", "timestamp", "target_path", "scan_id",
            "duration_seconds", "file_path", "date", "generated_at", "path"}
def clean(o):
    if isinstance(o, dict):
        return {k: clean(v) for k, v in o.items() if k not in VOLATILE}
    if isinstance(o, list):
        return [clean(x) for x in o]
    return o
for i in range(1, 6):
    d = json.load(open(glob.glob(f"out{i}/*.json")[0]))
    h = hashlib.sha256(json.dumps(clean(d), sort_keys=True, default=str).encode())
    print(f'run {i}: score={d["global_temporal_score"]}  sha={h.hexdigest()[:16]}')
EOF
```

**Expected:** the five lines with the same score and the **same hash**. Volatile fields (date,
path, id) are excluded from the hash since they vary by construction; everything else — scores,
findings, chains, justifications — has to be identical.

```
run 1: score=6.1  sha=c6ec56b851fc812d
run 2: score=6.1  sha=c6ec56b851fc812d
run 3: score=6.1  sha=c6ec56b851fc812d
run 4: score=6.1  sha=c6ec56b851fc812d
run 5: score=6.1  sha=c6ec56b851fc812d
```

If the hashes diverge, **don't continue** — it's a reproducibility problem and should be
reported, not worked around.

> The hash above matches the canonical base right after seeding (`kb sha256:37087229989b`), with
> no network enrichment. If you've run `refresh` or `fetch-exploits`, the scores go up and the
> hash changes — that's expected. The criterion that always has to hold is that the five lines are
> **identical to each other**; the absolute value is only comparable across identical bases, and
> each scan's `reproducible:` line identifies which one was used. This test isn't decorative: it's
> what exposed a real source of non-determinism (the order of directives in an attack chain varied
> with the process's `PYTHONHASHSEED`), fixed in
> `config_assessment/core/engines/attack_chain.py` and now covered by
> `tests/test_chain_determinism.py`.

---

## 5. (Optional) Running the test suite

```bash
pip install -e ".[dev]"
python3 -m pytest tests/ -q
```

**Expected:** `755 passed, 22 skipped`, with no failures or collection errors.

The skips are expected and don't indicate a problem. The suite adapts to what the environment
has:

| Scenario | Result | Why |
|---|---|---|
| Clean clone + `[dev]` | `755 passed, 22 skipped` | the skips depend on source files the repository doesn't redistribute (CIS Benchmark PDFs in `sources/benchmarks/`) |
| Just `pytest`, without `[dev]` | `692 passed, 4 skipped` | the 4 REST API modules need FastAPI |
| With all source files present | `777 passed` | nothing left to exercise |

To see the reason for each skip in your environment:

```bash
python3 -m pytest tests/ -q -rs 2>&1 | grep SKIPPED | sort | uniq -c
```

The acceptance criterion is **zero failures and zero errors**, not an exact test count. A
`passed` alongside some `skipped` is a valid result; a `failed` or `error` is not.

If this fails with `ResolutionTooDeep`, pip is outdated — run `pip install --upgrade pip` and
repeat (see section 2).

---

## 6. Alternative path: Docker

No Python needed, no repo clone, no seed step — the image already carries the knowledge base and
seeds it on first use.

**Before starting**, confirm your user can talk to Docker:

```bash
docker info >/dev/null 2>&1 && echo "OK" || echo "no Docker access"
```

If you don't have access, add yourself to the `docker` group — installing Docker doesn't do this
automatically:

```bash
sudo usermod -aG docker $USER
getent group docker      # confirm your user shows up in the list
sudo reboot
```

After rebooting, confirm:

```bash
id -nG                   # 'docker' has to show up
docker ps                # has to run with no permission error
```

> **Why reboot instead of just logging back in.** Groups are fixed at session startup. In a
> graphical environment, a new terminal inherits the groups of the X/Wayland session that
> launched it, which predates the `usermod` — so it can still lack access even after "opening
> another terminal". `newgrp docker` gives immediate access, but only to the sub-shell it opens,
> and doesn't survive past that session. Rebooting is the only path that applies to everything at
> once.

> `sudo curl … | sh` does **not** solve this problem: `sudo` applies to `curl`, not to the shell
> running the script, so the install still runs without privileges.

```bash
curl -fsSL https://raw.githubusercontent.com/AFilipe-IT/CASPAR/master/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"

caspar targets
caspar scan apache.conf
```

The full Docker path, including installing Docker Engine and the comparison against Trivy and
OpenSCAP, is in [docs/03_GUIA_VM_UBUNTU22.md](docs/03_GUIA_VM_UBUNTU22.md).

---

## 7. Next steps

| I want to… | See |
|---|---|
| Understand what the scores mean | [docs/02_GUIA_CASPAR.md](docs/02_GUIA_CASPAR.md) |
| Reproduce the dissertation's results | [docs/04_AVALIACAO_FUNCIONAL.md](docs/04_AVALIACAO_FUNCIONAL.md) |
| Measurement and validation protocol | [docs/06_VALIDACAO.md](docs/06_VALIDACAO.md) |
| Internal architecture | [docs/05_GUIA_TECNICO.md](docs/05_GUIA_TECNICO.md) |
| Web console (React) | `caspar serve`, then `http://127.0.0.1:2027/app` |

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `DB 'ccss.db' not found` | The seed (step 3) wasn't applied, or you're in a different folder. | `sqlite3 ccss.db < data/ccss_canonical.sql`, or set `CASPAR_DB` with the absolute path. |
| `ResolutionTooDeep` on `pip install` | Ubuntu 22.04's stock pip is too old to resolve the `[dev]` extra. | `pip install --upgrade pip` and retry. |
| `caspar: command not found` | The venv isn't active. | `source .venv/bin/activate` |
| The scan returns 1 | Normal behavior — it found problems. | Nothing to do; use `--threshold` to set your own gate. |
| `--db` seems ignored | Global options come before the subcommand. | `caspar --db X scan f.conf` |
| `caspar build` takes hours | Expected — it rebuilds the base with a local LLM. | Use the seed (step 3) instead of `build`. |
