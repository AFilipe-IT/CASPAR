# CASPAR — Testing on a clean Ubuntu 22.04 VM, from scratch to the final comparison

> **Status: August 2026, prior to release 1.0.0 (`542286d`, 2026-08-12) and the
> alignment of the GEL/GRL coefficients with NISTIR 7502 §3.2.2 (`ec42921`,
> 2026-09-12).** The architecture and commands remain valid; standalone
> numbers — rule counts, test counts, ports, DB digests — may be outdated
> relative to what the dissertation publishes. The current executable
> reference is [`assets/reproducao/verificar.sh`](../assets/reproducao/verificar.sh),
> which checks the ten corpus pairs against the published values. Header
> added 2026-11-15.

> **Role of this document:** a single, sequential path — a freshly installed VM, with nothing of the
> project on it, through to: installing CASPAR, **inserting a real vulnerability** into a service, running the scan,
> opening the report, going through **every CLI command**, and finishing with the **final comparison
> against Trivy and OpenSCAP** on the same target. You don't need to jump between files — everything
> you need is here, in order.
>
> This is **guide 03** of the roadmap (see [README.md](../README.md) for the full list). After
> this one, go on to **guide 04** ([04_AVALIACAO_FUNCIONAL.md](04_AVALIACAO_FUNCIONAL.md)) to
> collect results in the format used in the dissertation. Concepts/architecture are in
> [02_GUIA_CASPAR.md](02_GUIA_CASPAR.md); the performance measurement protocol is in
> [06_VALIDACAO.md](06_VALIDACAO.md).

Normal internet access is assumed (`apt`, `curl`, `docker pull`, `ollama pull` — no proxy or
isolated network).

---

## 0. Roadmap

1. Update the system
2. Install CASPAR (Docker, one command)
3. Install a real service (nginx) and **insert a vulnerability** into its config
4. Scan + HTML report — see the result
5. Go through **every CLI command**
6. Install Trivy + OpenSCAP and run the **final comparison**
7. Closing checklist

---

## 1. Update the system

```bash
sudo apt-get update && sudo apt-get upgrade -y
```

---

## 2. Install CASPAR — Docker, one command

### 2.1 Docker Engine

Ubuntu 22.04 ships an outdated `docker.io` in its default repositories; use the official Docker
repository instead:

```bash
sudo apt-get install -y ca-certificates curl gnupg

sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
```

Run without `sudo` (recommended):

```bash
sudo usermod -aG docker "$USER"
```

⚠️ This only applies in a **new session** — logout/login (or `newgrp docker` in the current session):

```bash
docker version   # should respond without sudo and without a permission error
```

### 2.2 Install CASPAR

```bash
curl -fsSL https://raw.githubusercontent.com/AFilipe-IT/CASPAR/master/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"   # only if the script warns it's not on the PATH yet
```

This confirms Docker exists, does `docker pull` of the two public images
(`alfilipe/caspar:latest` light, `alfilipe/caspar:full` with Ollama bundled), and installs the
`caspar` wrapper to `~/.local/bin`.

### 2.3 Clone the repository (to have the example fixtures and the comparison scripts)

```bash
git clone https://github.com/AFilipe-IT/CASPAR.git caspar
cd caspar
```

The `caspar` wrapper (§2.2) already works without this — but steps 5 and 6 below use files from this
repository (`test_target/`, `scripts/baseline_compare.py`).

### 2.4 Validate the installation

```bash
caspar doctor       # DB integrity
caspar targets      # 12 plugins listed: apache-httpd, azure-iac, docker, dockerfile,
                     # kubernetes, mysql, nginx, postgresql, redis, ssh, tomcat, ubuntu
```

✓ **Expected:** `doctor` returns `✓ Database is healthy`; `targets` lists the 12 plugins with rules.

### 2.5 (Optional) Build the images from local code, instead of the published ones

Only needed if you're testing changes to the source code (not the normal user case —
skip to section 3 if you installed with `install.sh` without changes).

`caspar:full` is `FROM caspar:latest` → **always build `latest` first**, otherwise `full`
ends up with old code. The build context is the root of the repo cloned in §2.3:

```bash
cd caspar

# 1st — runtime image (light: scan/report/watch/trend; no Ollama)
docker build -t caspar:latest -f docker/caspar/Dockerfile .

# 2nd — build-time image (with Ollama bundled: plugin add/fetch --then-install, azure build)
docker build -t caspar:full -f docker/caspar/Dockerfile.full .
```

The `caspar` wrapper uses the names `alfilipe/caspar:latest|full` — tag the local images with those names:

```bash
docker tag caspar:latest alfilipe/caspar:latest
docker tag caspar:full   alfilipe/caspar:full
```

⚠️ Reinstalling with the normal `install.sh` would do a `docker pull`, which would **replace** the images you
just built with the ones published on Docker Hub. To keep using the local images,
skip the pull when (re)installing the wrapper:

```bash
sed '/docker pull/d' install.sh | sh
```

Publishing to Docker Hub (when you want to update the public images):

```bash
docker login
docker push alfilipe/caspar:latest
docker push alfilipe/caspar:full
```

---

## 3. Install a real service and insert a vulnerability

Instead of just using the example fixtures, install a real service on the VM and misconfigure it by hand —
it's the most convincing test that CASPAR reads live configuration, not a lab case.

### 3.1 Install nginx

```bash
sudo apt-get install -y nginx
sudo systemctl status nginx --no-pager   # confirm it's running
```

### 3.2 Scan the default config (baseline, before touching anything)

```bash
caspar scan /etc/nginx/nginx.conf
```

Keep the score in mind — you'll compare it after inserting the vulnerability.

### 3.3 Insert the vulnerability

Edit `/etc/nginx/nginx.conf` (`sudo nano /etc/nginx/nginx.conf` or your editor of choice) and inside the
`http { ... }` block add/change these lines (all are real misconfigurations covered by the
`nginx` plugin's knowledge base):

```nginx
http {
    # ... (existing lines stay) ...

    server_tokens on;              # exposes the nginx version in headers/errors (information disclosure)
    autoindex on;                  # directory listing without an index.html — exposes files
    keepalive_timeout 300;         # excessive timeout — makes exhaustion easier (low-effort DoS)
    ssl_protocols TLSv1 TLSv1.1;   # obsolete and insecure SSL/TLS protocols
}
```

Confirm the syntax before reloading (nginx refuses to start with a syntax error):

```bash
sudo nginx -t
sudo systemctl reload nginx
```

### 3.4 Scan after the vulnerability — compare

```bash
caspar scan /etc/nginx/nginx.conf
```

✓ **Expected:** a much higher score than the §3.2 baseline, with 4 new findings
(`server_tokens`, `autoindex`, `keepalive_timeout`, `ssl_protocols`), each with a narrative,
a CCSS vector, and the line `reproducible: caspar … · kb sha256:… · N rules (nginx)` in the footer.

---

## 4. Report — see the result in a browser

```bash
caspar scan /etc/nginx/nginx.conf --report -f html -o reports
ls reports/
```

Open the generated HTML (`ccss_nginx.conf_<timestamp>.html`):

```bash
# if the VM has a graphical environment:
xdg-open reports/ccss_nginx.conf_*.html
# if the VM is headless, copy it to the host machine:
python3 -m http.server 8000 --directory reports   # then open http://<VM-IP>:8000 in the host's browser
```

✓ **Expected:** a dashboard with the overall score, a chart per submetric (AV/AC/Au/C/I/A/GEL/GRL), a
findings list sorted by severity, and, where applicable, highlighted attack chains.

It's also worth generating `dashboard` (interactive charts) and `sarif` (standard format,
CI/GitHub Code Scanning integration):

```bash
caspar scan /etc/nginx/nginx.conf --report -f dashboard -o reports
caspar scan /etc/nginx/nginx.conf --report -f sarif -o reports
```

---

## 5. Going through every CLI command

With the vulnerability already inserted (§3.3), every command below has real data to work with.
Run them in order — the history/trend ones depend on you already having run the previous scans.

### 5.1 Discovery / general status

```bash
caspar --help
caspar targets
caspar doctor
caspar doctor --strict    # also audits narratives with impact claims that lack conditional language
```

### 5.2 Scan — the 4 modes

```bash
caspar scan /etc/nginx/nginx.conf                       # mode 1: single file (already run above)
caspar scan test_target/                                # mode 2: whole directory (repo fixtures)
caspar scan --live nginx                                 # mode 3: live service, detects the config on its own
caspar scan docker://nginx:latest                        # mode 4: Docker image (automatic pull if needed)
```

Useful options (all against the same target, so you can see the effect of each flag):

```bash
caspar scan /etc/nginx/nginx.conf --show-uncovered        # lists ALL directives outside the base
caspar scan /etc/nginx/nginx.conf --profile internal       # AV:Adjacent instead of Network
caspar scan /etc/nginx/nginx.conf -f json --report         # generates JSON (used by diff/report/badge — next steps)
caspar scan /etc/nginx/nginx.conf --threshold 5.0           # exit 1 if score > 5 (for CI use)
caspar scan /etc/nginx/nginx.conf --exit-code                # exit 2 if Critical, 1 if > threshold, 0 otherwise
caspar scan /etc/nginx/nginx.conf --assess-unknown           # LLM assesses unknown directives (requires Ollama — see §5.7)
```

### 5.3 Explain a rule without running a scan

```bash
caspar explain server_tokens --target nginx
caspar explain ssl_protocols --target nginx
```
✓ **Expected:** bad→good value, full CCSS vector, base/temporal score, source benchmark,
narrative, and justification per submetric.

### 5.4 Automatic fix

```bash
caspar fix /etc/nginx/nginx.conf --dry-run    # shows the diff, writes nothing
```
✓ **Expected:** a `@@ line N (directive, score)` diff with the insecure value struck through and the safe
value proposed for each of the 4 inserted misconfigurations.

If you want to see the fix applied to a file (without touching the real `/etc/nginx`):

```bash
cp /etc/nginx/nginx.conf /tmp/nginx_test.conf
caspar fix /tmp/nginx_test.conf              # writes /tmp/nginx_test.conf.fixed
diff /tmp/nginx_test.conf /tmp/nginx_test.conf.fixed
```

### 5.5 History, trend, diff, badge, combined report

```bash
caspar history --last 10
caspar trend
```
✓ **Expected (`trend`):** a sparkline for the input `/etc/nginx/nginx.conf` with the starting score
(§3.2 baseline) → final score (§3.4) and the direction `▲` (worsened).

```bash
# generate two JSONs for the diff: one before, one after the vulnerability
# (if you still have the git stash/backup of the original config, or use two different fixtures)
caspar scan test_target/nginx_hardened.conf -f json --report -o reports
caspar scan /etc/nginx/nginx.conf -f json --report -o reports
caspar diff reports/ccss_nginx_hardened.conf_*.json reports/ccss_nginx.conf_*.json
```
✓ **Expected:** `Resolved: N   New: M   Unchanged: K` and the score delta between the two JSONs.

```bash
caspar report reports/*.json
```
✓ **Expected:** a combined executive summary — average score, worst target, issue/chain totals.

```bash
caspar badge reports/ccss_nginx.conf_*.json
```
✓ **Expected:** markdown ready for the README, e.g.
`![CASPAR Score](https://img.shields.io/badge/CASPAR-...)`.

### 5.6 Accepted risk (suppressions)

```bash
caspar suppress --list                                          # "No suppressions." if empty
caspar suppress server_tokens -r "Approved by architecture"
caspar suppress --list                                           # now lists the entry
caspar scan /etc/nginx/nginx.conf                                 # lower score — server_tokens excluded
caspar suppress --remove server_tokens
```

### 5.7 Continuous monitoring

```bash
caspar watch /etc/nginx/nginx.conf --log /tmp/watch.log &   # in the background
# in another terminal: revert one of the lines inserted in §3.3 and run `sudo systemctl reload nginx`
cat /tmp/watch.log     # should show the detected change with the new score
kill %1                # stop the background watch
```

### 5.8 Build-time — Ollama and knowledge base construction

On the first use of a build-time command (`plugin add`, `build`, `fetch --then-install`),
the wrapper switches to the `:full` image on its own, which starts Ollama and downloads `qwen2.5:14b`
(~9GB — takes a while, depending on the connection) before running the command. You don't need to
install Ollama separately on the VM.

```bash
ollama list 2>/dev/null || echo "(Ollama runs inside the :full container, not directly on the VM)"
```

```bash
caspar fetch-exploits -p nginx                # pre-fetches NVD/Exploit-DB (network)
caspar refresh -t nginx --dry-run             # updates GEL/GRL with NVD+KEV, without writing
caspar promote --stats                        # learning-loop scoreboard (0% is normal with no promotions)
```

```bash
caspar build --benchmark <path-to-a-CIS-Benchmark.pdf> --target apache-httpd --dry-run
```
> **Note:** `--benchmark` expects a **real CIS/STIG benchmark PDF** (extracted via
> `pdftotext`), not a configuration file — don't run this against `test_target/*.conf`. Without
> a real PDF on hand, just confirm the command appears in `caspar --help` and move on.

### 5.9 New plugins

```bash
caspar plugin --help
caspar plugin add --benchmark <PDF>            # installs a plugin from a CIS benchmark (LLM)
caspar plugin fetch <source>                    # downloads a known public benchmark
caspar plugin manual nginx <manual.pdf>        # adds a service manual to the RAG of an already-installed plugin
```

---

## 6. Final comparison — CASPAR vs Trivy vs OpenSCAP

This is the closing test: the same type of target assessed by CASPAR and by two established
tools, to position the methodology qualitatively and quantitatively.

### 6.1 Install Trivy

```bash
sudo apt-get install -y wget apt-transport-https gnupg
wget -qO - https://aquasecurity.github.io/trivy-repo/deb/public.key | sudo gpg --dearmor -o /usr/share/keyrings/trivy.gpg
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] https://aquasecurity.github.io/trivy-repo/deb $(. /etc/os-release && echo "$VERSION_CODENAME") main" | \
  sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update
sudo apt-get install -y trivy
trivy --version
```

### 6.2 Install OpenSCAP

```bash
sudo apt-get install -y libopenscap8
```

The SCAP content (`ssg-ubuntu2204-ds.xml`) **is not available via apt on Ubuntu 22.04 "jammy"**
(only from 24.04 "noble" onward). Get it directly from the official release:

```bash
LATEST_URL=$(curl -s https://api.github.com/repos/ComplianceAsCode/content/releases/latest \
  | grep "browser_download_url.*tar.gz" | cut -d '"' -f4)
wget -q "$LATEST_URL" -O /tmp/scap-content.tar.gz
tar xzf /tmp/scap-content.tar.gz -C /tmp
sudo mkdir -p /usr/share/xml/scap/ssg/content/
sudo cp /tmp/scap-security-guide-*/ssg-ubuntu2204-ds.xml /usr/share/xml/scap/ssg/content/
ls -la /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml
```

### 6.3 Run the qualitative comparison (overlap/blind spots)

```bash
cd caspar   # root of the repo cloned in §2.3
source .venv/bin/activate 2>/dev/null || true   # if you also installed the native path; optional
python3 -m scripts.baseline_compare --oscap
```

✓ **Expected:** for each comparable fixture (Terraform, Dockerfile), a section with CASPAR's
findings (score + narrative) side by side with Trivy's (fixed severity) and, if the
datastream is present, `oscap`'s result from the live system assessment. The goal isn't
"who finds more" — it's to show that both detect issues, but only CASPAR assigns a reproducible
CCSS score with narrative to each finding.

### 6.4 Run the performance comparison (latency/CPU/RAM/energy)

```bash
python3 -m scripts.perf_baseline --runs 10 --json > /tmp/perf_baseline_native.json
cat /tmp/perf_baseline_native.json
```

✓ **Expected:** JSON with `caspar`, `trivy`, and (if the OpenSCAP datastream is present)
`oscap_live_eval`, each with median/mean±σ/p95 latency, total CPU, peak RAM, and estimated
energy, per fixture. This is the same protocol documented in
[06_VALIDACAO.md §6.2](06_VALIDACAO.md) — the numbers you collect here are comparable to the ones already
reported there (same methodology, N=10, 1 warm-up run discarded).

> If you want to report these numbers in the thesis, copy the JSON and the `--oscap` output from step 6.3
> the same way you did for the §4.1/§6.2 data already in 06_VALIDACAO.md.

---

## 7. Final checklist

| # | Check | How | Expected |
|---|---|---|---|
| 1 | Docker without sudo | `docker version` | responds without a permission error |
| 2 | CASPAR installed | `caspar doctor` | ✓ healthy |
| 3 | Plugins | `caspar targets` | 13 |
| 4 | Vulnerability inserted | `caspar scan /etc/nginx/nginx.conf` | higher score than the §3.2 baseline, 4 new findings |
| 5 | HTML report | `reports/ccss_nginx.conf_*.html` opens in a browser | dashboard with score, submetrics, findings |
| 6 | All CLI commands | section 5 complete, no traceback | each command returns what's expected |
| 7 | Reproducibility | `reproducible:` footer with the SAME `kb sha256` across successive runs | same manifest ⇒ same scores |
| 8 | Docker persistence | `docker volume ls` | `caspar_data`, `caspar_ollama_models` exist |
| 9 | Trivy installed | `trivy --version` | responds |
| 10 | OpenSCAP + datastream | `ls /usr/share/xml/scap/ssg/content/ssg-ubuntu2204-ds.xml` | file present |
| 11 | Qualitative comparison | `python3 -m scripts.baseline_compare --oscap` | overlap/blind spots reported for all 3 |
| 12 | Performance comparison | `python3 -m scripts.perf_baseline --runs 10 --json` | latency/CPU/RAM/energy per tool |

---

## Quick troubleshooting

- **`permission denied` running `docker`** → missing logout/login (or `newgrp docker`) after the
  `usermod -aG docker`.
- **`docker: command not found`** after installing → confirm `dpkg -l | grep docker-ce`; on VMs without
  nested virtualization enabled, `containerd` may fail to start — confirm
  `sudo systemctl status docker`.
- **`curl: (6) Could not resolve host`** → the VM has no network — check the network adapter (NAT/
  bridged) in the hypervisor settings.
- **`nginx -t` fails after editing** → review the syntax (braces, `;` at the end of each directive);
  nginx won't reload with a syntax error, which is expected and safe.
- **Ollama model download slow/interrupted** → `caspar_ollama_models` is a
  persistent volume; repeating the command resumes without re-downloading layers already fetched.
- **`ssg-debderived`/`ssg-base` "Unable to locate package"** → normal on jammy (22.04); it's
  exactly for this reason that §6.2 uses the GitHub release instead of apt.
- **`ssg-ubuntu2204-ds.xml` not found by `baseline_compare.py`/`perf_baseline.py`** → confirm
  it ended up exactly in `/usr/share/xml/scap/ssg/content/` (that's where `_oscap_datastream()`
  looks); `oscap`/OpenSCAP itself may need to run as root (`sudo`) for the live eval.
- **`kb sha256` different from expected** → confirm the DB came from the same `data/ccss_canonical.sql`
  with no manual changes to the rule tables; the hash ignores scan history, so running
  scans doesn't change it, but editing a rule or restoring a different dump does.
- **`ModuleNotFoundError: yaml`** → `pip install pyyaml` (native path) or rebuild the image (the
  Dockerfiles' pip line already includes it).
- **`pdftotext: not found`** → `sudo apt-get install poppler-utils`.
- **`caspar` uses old images after you rebuild (§2.5)** → check `docker images` and
  redo the tagging; remember: `latest` first, `full` after.
