# CASPAR — Functional Evaluation (Ubuntu 22.04)

> **Status: August 2026, prior to release 1.0.0 (`542286d`, 2026-08-12) and the
> alignment of the GEL/GRL coefficients with NISTIR 7502 §3.2.2 (`ec42921`,
> 2026-09-12).** The architecture and commands remain valid; standalone
> numbers — rule counts, test counts, ports, DB digests — may be outdated
> relative to what the dissertation publishes. The current executable
> reference is [`assets/reproducao/verificar.sh`](../assets/reproducao/verificar.sh),
> which checks the ten corpus pairs against the published values. Header
> added 2026-11-15.

> **Purpose:** a reproducible script for evaluating CASPAR end to end
> on a real Ubuntu 22.04 machine (native, git clone + venv), and collecting the
> results for the dissertation's evaluation section. Each step states what to
> run, what to expect, and what to **capture** for the thesis.
>
> This is **guide 04** of the roadmap (see [README.md](../README.md)) — it follows
> [03_GUIA_VM_UBUNTU22.md](03_GUIA_VM_UBUNTU22.md) (install + test everything); it uses
> [scripts/evaluate.py](../scripts/evaluate.py) / [scripts/baseline_compare.py](../scripts/baseline_compare.py).

---

## 0. Why Ubuntu 22.04 (and not the dev WSL)

Real Ubuntu 22.04 is the environment where:
- **OpenSCAP gives real pass/fail results** (on WSL it gave `notapplicable` — the
  OVAL probes need a system with a real systemd/kernel and applied config);
- the SSG has a datastream for 22.04 (there isn't one for 24.04 — hence the version choice);
- end-to-end validation reflects what a real user would do.

---

## 1. Setup (once)

```bash
# system dependencies
sudo apt-get update && sudo apt-get install -y \
  python3-venv poppler-utils sqlite3 openscap-scanner ssg-debderived trivy
# (trivy: if not in apt, see https://trivy.dev/latest/getting-started/installation/)

# clone + environment
git clone https://github.com/AFilipe-IT/CASPAR.git caspar && cd caspar
python3 -m venv .venv && source .venv/bin/activate

# IMPORTANT: upgrade pip first. The old pip shipped with python3.10-venv (Ubuntu
# 22.04) has a resolver that enters infinite backtracking on an `-e ".[dev]"`
# (ResolutionTooDeep). Upgrading + installing deps directly avoids this:
pip install --upgrade pip
pip install "pydantic>=2.0" "click>=8.1" "pyyaml>=6.0" pytest pytest-cov \
            openpyxl requests pypdf
pip install -e . --no-deps          # installs the CASPAR package without re-resolving

# import sanity check
python -c "import click, pydantic, yaml, cli.main; print('imports OK')"

# restore the knowledge base
sqlite3 ccss.db < data/ccss_canonical.sql
```

**Note:** the benchmark PDFs (licensed material) don't come with the clone — 13
Apache RAG tests get *skipped*, which is normal. Nothing that follows needs them.

---

## 2. Sanity check (unit + smoke)

```bash
python3 -m pytest tests/ -q                   # 823 passed, 1 skipped
python3 -m scripts.functional_check           # 13/13 checks (end-to-end)
```

✓ **Capture:** the `functional_check` output (13/13 PASS) — proof that every
capability works integrated on the test machine.

---

## 3. Methodology evaluation (the anchor numbers)

```bash
python -m scripts.evaluate
```

✓ **Capture** (for the thesis):
- **KB composition:** 12 targets, 514 rules, 32 chains, with provenance.
- **Correctness:** MAE vs CCE (Apache) — expected **20/20, 0% mismatch, gate PASS**.
- **Detection:** recall on the fixtures — expected **100% (14/14)**.

---

## 4. Comparison against baselines

### 4.1 Trivy (IaC + Docker) — works on any machine

```bash
python -m scripts.baseline_compare
```

✓ **Capture:** the CASPAR vs Trivy table (`.tf` 9-vs-13, Dockerfile 4-vs-5) and the
observation about *blind spots* (Trivy catches `https_traffic_only_enabled`, which the
LLM build mapped as the synonym `secure_transfer_required`).

### 4.2 OpenSCAP (Ubuntu OS) — **this is where real 22.04 matters**

First, run CASPAR over the machine's **real** `sysctl.conf`. `/etc/sysctl.conf`
is readable without privileges, so **you don't need sudo** here:

```bash
python -m cli.main scan /etc/sysctl.conf
# (the short 'caspar' command only exists after 'pip install -e .'; and with sudo the
#  venv isn't visible — use 'sudo .venv/bin/python -m cli.main …' if you need it)
```

Then OpenSCAP on the same system, and the automatic comparison:

```bash
python -m scripts.baseline_compare --oscap
```

✓ **Capture:** OpenSCAP should now give **real pass/fail results** (not
`notapplicable`) on the overlapping config-based subset. Compare:
- the number of controls both tools assess (overlapping subset);
- OpenSCAP: binary pass/fail · CASPAR: CCSS score + narrative per finding.

For a browsable OpenSCAP report (optional, a good figure for the thesis):

```bash
DS=/usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml
sudo oscap xccdf eval \
  --profile xccdf_org.ssgproject.content_profile_cis_level1_server \
  --results oscap-results.xml --report oscap-report.html "$DS"
# open oscap-report.html in the browser
```

---

## 5. Qualitative demonstration (case study)

Shows the detect → remediate → re-scan cycle (good narrative material for the thesis). The
`fix` command rewrites insecure values to the CIS ones (ASLR, syncookies, redirects…).

> Paths **relative to the directory you run `caspar` from**, on purpose: with the
> Docker installation only that directory is connected to your machine, and an
> absolute path like `/tmp/r/` would write inside the container (CASPAR
> warns when that happens). Native works either way.

```bash
# use a copy with the CANONICAL NAME (the 'ubuntu' target detects 'sysctl.conf')
mkdir -p case && cp test_target/ubuntu_demo/sysctl.conf case/sysctl.conf

# 1. scan the insecure config → high score
caspar scan case/sysctl.conf --report -f json -o r

# 2. assisted remediation (generates .fixed, doesn't touch the original)
caspar fix case/sysctl.conf --dry-run    # see the proposed diff
caspar fix case/sysctl.conf              # writes case/sysctl.conf.fixed

# 3. re-scan the fixed version → low/zero score
#    (rename to the canonical name so the scan detects it again)
mkdir -p fixed && cp case/sysctl.conf.fixed fixed/sysctl.conf
caspar scan fixed/sysctl.conf --report -f json -o r2

# 4. diff between the two scans (quantified delta)
caspar diff r/ccss_*.json r2/ccss_*.json
```

✓ **Capture:** the before/after (high score → low) and the `diff` — evidence
that the methodology doesn't just detect, but quantifies the improvement in posture.

---

## 6. Reproducibility (the central claim)

```bash
# the same scan on two machines / two different times → identical manifest and score
caspar scan test_target/nginx.conf | grep reproducible
```

✓ **Capture:** the line `reproducible: caspar 0.1.0 · kb sha256:… · N rules`.
If the `kb sha256` matches the one in this documentation (same canonical DB), the scores
are identical by construction — the determinism claim, verifiable.

---

## 7. Collection checklist for the thesis

| # | Artifact | Command | Status |
|---|---|---|---|
| 1 | Green unit tests | `pytest tests/ -q` | ☐ |
| 2 | Smoke test 13/13 | `scripts.functional_check` | ☐ |
| 3 | MAE 0% + recall 100% | `scripts.evaluate` | ☐ |
| 4 | Trivy vs CASPAR | `scripts.baseline_compare` | ☐ |
| 5 | **Real OpenSCAP pass/fail** | `scripts.baseline_compare --oscap` | ☐ |
| 6 | OpenSCAP HTML report | `oscap xccdf eval --report` | ☐ |
| 7 | Detect→fix→re-scan case study | §5 | ☐ |
| 8 | Reproducibility manifest | §6 | ☐ |

## Troubleshooting

- **`caspar: command not found`** → use `python -m cli.main …`, or make sure
  `~/.local/bin` is on the PATH (native install).
- **OpenSCAP still gives `notapplicable`** → confirm you're running with `sudo` (the
  probes need to read system state) and on real Ubuntu (not WSL).
- **`trivy` won't install via apt** → follow the official installer (aquasec repo).
