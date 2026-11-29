# Complete testing guide — CVM/CASPAR

> **Status: August 2026, prior to release 1.0.0 (`542286d`, 2026-08-12) and the
> alignment of the GEL/GRL coefficients with NISTIR 7502 §3.2.2 (`ec42921`,
> 2026-09-12).** The architecture and commands remain valid; standalone
> numbers — rule counts, test counts, ports, DB digests — may be outdated
> relative to what the dissertation publishes. The current executable
> reference is [`assets/reproducao/verificar.sh`](../assets/reproducao/verificar.sh),
> which checks the ten corpus pairs against the published values. Header
> added 2026-11-15.

This guide walks through the **entire** platform: real installed services, the
20 CLI commands, the REST API, and the Web management console. It serves two
purposes: validating an installation and producing reproducible evidence for
the dissertation.

Unlike [INSTALL.md](../INSTALL.md), which is the minimal path to the first
scan, here the installation is assumed to already work.

> **Record what goes wrong.** Every divergence between what this guide
> promises and what your machine does is a result, not a setback. Validation
> on clean environments has already exposed seven issues the development
> machine would never show.

**Before starting**, confirm which installation you're testing:

```bash
which caspar          # .venv/bin/caspar (pip) or ~/.local/bin/caspar (Docker)
caspar targets        # must list 12 targets
```

Every scan prints a `reproducible: … kb sha256:…` line at the end. **Write it
down.** It's what lets you compare results across machines: scores are only
comparable between identical knowledge bases.

---

## Part 1 — Setting up real services

File mode (`caspar scan f.conf`) exercises the parser and the scoring engine.
`--live` mode exercises much more: discovering the installed service,
locating its configuration, detecting the running version, and cross-
referencing it against known CVEs and exploits. It's the difference between
evaluating a file and evaluating a system.

### 1.1 Install Apache and NGINX

```bash
sudo apt-get update
sudo apt-get install -y apache2 nginx
```

**Both compete for port 80 and cannot be active at the same time.** Whichever
starts first keeps it; the other fails to start.

**Do this now, before any test** — move NGINX to port 8080, so both can run
at the same time:

```bash
sudo sed -i 's/listen 80 default_server;/listen 8080 default_server;/; s/listen \[::\]:80 default_server;/listen [::]:8080 default_server;/' \
    /etc/nginx/sites-enabled/default
sudo nginx -t && sudo systemctl restart nginx
sudo systemctl start apache2

systemctl is-active apache2 nginx     # must say "active" twice
sudo ss -lptn 'sport = :80'           # only apache2 here
```

This isn't just convenience. `systemctl stop nginx` only holds until the next
reboot: both come with automatic startup, nginx usually wins the race, and
Apache ends up down again — but `--live` scans keep producing plausible
numbers by reading the disk (§1.3), so the failure goes unnoticed and `watch`
never sees the service change. This is exactly what happened on one of the
validation VMs, twice.

If you'd still rather toggle between them instead of changing the port, the
price is confirming the state before **each** scan:

```bash
sudo systemctl stop nginx && sudo systemctl start apache2   # Apache tests
sudo systemctl stop apache2 && sudo systemctl start nginx   # NGINX tests
```

**Always confirm before each `--live` scan:**

```bash
systemctl is-active apache2      # must say "active"
```

> **Why this isn't a minor detail.** With the service stopped,
> `caspar scan --live apache2` doesn't fail or warn: it falls back to reading
> the on-disk configuration and returns a plausible score. The numbers come
> out comparable, but don't measure what you think — and the
> file-vs-service distinction is precisely one of the properties under
> evaluation. See §1.3.

Confirm the versions — these are what CASPAR cross-references against CVEs:

```bash
apache2 -v
nginx -v
```

### 1.2 Initial state: how much is a default install worth?

Before degrading anything, measure the starting point. This number is
interesting on its own: it shows what a typical Debian/Ubuntu install brings.

```bash
caspar scan --live apache2
```

Note the score. A default Ubuntu install isn't a hardened configuration, but
it isn't the worst case either — expect an intermediate value.

### 1.3 What `--live` observes (and what it doesn't)

Worth getting this straight before interpreting any result, because it
defines the scope of the conclusions you can draw.

`--live` **discovers the installed service**: locates the binary, asks it for
its effective configuration (on Apache via `apache2ctl -V`, which returns the
real `ServerRoot` even if it isn't the package's), detects the running
version, and cross-references it against known CVEs and exploits. None of
this is observable from a standalone file, and that difference is what
justifies the mode.

What it **doesn't** do is check whether the service is running —
`resolve_live_service` in `config_assessment/core/input_resolver.py` doesn't
consult `systemctl`. A scan against a stopped Apache runs to completion and
returns a normal score, labeling the mode as `installed service`, which is
literally true: the service is installed. Verified: with `apache2` in
`failed` state, `caspar scan --live apache2` returned `7.1/10` with no
warning at all.

The practical consequence is the one from §1.1 — confirm `systemctl
is-active` before each `--live` scan, or you risk comparing measurements you
think are of a running service when they're actually of on-disk
configuration.

The conceptual consequence matters more: **configuration being valid and the
service being running are independent properties**, and CASPAR evaluates the
first. A concrete case came up while preparing this guide — a deliberate
degradation with `SSLProtocol +SSLv3` produced configuration that Ubuntu
22.04's OpenSSL 3.0 refuses to load (`SSLv3 not supported by this version of
OpenSSL`): Apache wouldn't start, but the configuration remained assessable
and scoreable. Note also that `apache2ctl configtest` returning `Syntax OK`
doesn't guarantee startup either — cipher validation only happens when the
SSL module actually initializes.

### 1.4 Introducing vulnerabilities in a controlled way

**Back up first.** You're about to edit a real service's configuration:

```bash
sudo cp /etc/apache2/apache2.conf /etc/apache2/apache2.conf.orig
sudo cp /etc/apache2/conf-available/security.conf \
        /etc/apache2/conf-available/security.conf.orig
```

Ubuntu puts Apache's security directives in `conf-available/security.conf`.
Degrade them one at a time, so you can watch each one move the score:

```bash
sudo tee -a /etc/apache2/conf-available/security.conf >/dev/null <<'EOF'

# --- Deliberate degradation for CVM testing (remove afterward) ---
ServerTokens Full
ServerSignature On
TraceEnable On
EOF

sudo systemctl reload apache2
caspar scan --live apache2
```

> **If `reload` says `apache2.service is not active, cannot reload`** — the
> service was already down *before* this change; these three directives pass
> `configtest` without issue (verified on a clean Ubuntu 22.04). `reload`
> only reloads a running service, and won't tell you why it isn't one.
> Diagnose before continuing:
>
> ```bash
> sudo apache2ctl configtest      # syntax error? names the file and line
> sudo ss -lptn 'sport = :80'     # another process (nginx!) on port 80?
> sudo tail -20 /var/log/apache2/error.log
> ```
>
> The two causes we hit on this VM were (1) `SSLProtocol +SSLv3` from an
> earlier step — OpenSSL 3.0 removed SSLv3 from the code rather than just
> disabling it, so `configtest` fails; and (2) nginx from §1.1 still holding
> port 80, in which case `configtest` says `Syntax OK` and startup still
> fails with `AH00072: could not bind to address [::]:80`. See §1.1 and
> §1.4.
>
> After fixing it: `sudo systemctl start apache2 && systemctl is-active apache2`.

The score must rise relative to 1.2, and the `info-disclosure-chain` chain
should appear: `ServerTokens` and `ServerSignature` in isolation are
information disclosure; together they give the attacker the exact version
*and* confirmation of the software.

**Second step — permissions and directory listing:**

```bash
sudo tee -a /etc/apache2/conf-available/security.conf >/dev/null <<'EOF'
<Directory /var/www/html>
    Options Indexes FollowSymLinks
    AllowOverride All
</Directory>
EOF

sudo systemctl reload apache2
caspar scan --live apache2
```

**Third step — obsolete TLS:**

```bash
sudo a2enmod ssl
sudo tee -a /etc/apache2/conf-available/security.conf >/dev/null <<'EOF'
SSLProtocol all -SSLv2
SSLCipherSuite AES128-SHA
EOF

sudo apache2ctl configtest && sudo systemctl reload apache2
systemctl is-active apache2
caspar scan --live apache2 --report -f json -o live-degraded
```

> **Don't use `SSLProtocol +SSLv3` or RC4 ciphers here**, however tempting
> as a degradation. Ubuntu 22.04's OpenSSL 3.0 removed them from the code
> entirely, not just disabled them: `SSLv3` makes `configtest` itself fail
> (`SSLv3 not supported by this version of OpenSSL`) and Apache stops
> starting — you'd be left with no service to test, and subsequent `--live`
> scans would silently fall back to reading on-disk configuration (§1.3).
>
> `all -SSLv2` leaves TLSv1.0 and TLSv1.1 enabled, and `AES128-SHA` has no
> forward secrecy: both are still bad configurations, which is what the test
> needs, but they start.

### 1.5 The same target, two modes

Compare `--live` mode with file mode over the same configuration:

```bash
caspar scan /etc/apache2/apache2.conf --report -f json -o file-mode
caspar scan --live apache2             --report -f json -o live-mode
caspar diff file-mode/*.json live-mode/*.json
```

Expect differences, and they're informative: `--live` mode follows Apache's
`Include`s (so it sees the `security.conf` you degraded) and knows the
running version, which enables CVE cross-referencing. File mode only sees
the file you gave it.

### 1.6 NGINX

```bash
sudo cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.orig
sudo sed -i 's/# server_tokens off;/server_tokens on;/' /etc/nginx/nginx.conf
sudo nginx -t                      # validate syntax before reloading
caspar scan /etc/nginx/nginx.conf
```

This scan is in file mode, so it doesn't need NGINX running. If you also want
`--live` mode, swap the services first (§1.1):

```bash
sudo systemctl stop apache2 && sudo systemctl start nginx
systemctl is-active nginx
caspar scan --live nginx
```

### 1.7 Restore (don't skip this step)

```bash
sudo cp /etc/apache2/apache2.conf.orig /etc/apache2/apache2.conf
sudo cp /etc/apache2/conf-available/security.conf.orig \
        /etc/apache2/conf-available/security.conf
sudo cp /etc/nginx/nginx.conf.orig /etc/nginx/nginx.conf
sudo a2dismod ssl                   # only if you enabled it in the third step
sudo apache2ctl configtest && sudo systemctl restart apache2
systemctl is-active apache2         # confirm before measuring (§1.3)
caspar scan --live apache2          # must return to the §1.2 value
```

Returning to the initial value is itself a check: it confirms the score
reflects configuration, not accumulated state. **It's only a valid check
with the service `active`** — comparing against the stopped service, you'd
be measuring something else and still getting a similar number.

If you also tested NGINX, restore whichever state you prefer for the
machine:

```bash
sudo systemctl start nginx          # implies stopping apache2 (§1.1)
```

---

## Part 2 — Evaluation commands

### 2.1 `scan` — the four modes

```bash
caspar demo                                        # generates example targets
caspar scan caspar-demo/apache-vulnerable.conf     # file
caspar scan caspar-demo/                           # directory (recursive)
caspar scan --live apache2                         # installed service
caspar scan docker://httpd:2.4                     # container image
```

### 2.2 Report formats

`-o` is a **folder**, not a file:

```bash
caspar scan caspar-demo/apache-vulnerable.conf --report -f html      -o reports
caspar scan caspar-demo/apache-vulnerable.conf --report -f dashboard -o reports
caspar scan caspar-demo/apache-vulnerable.conf --report -f json      -o reports
caspar scan caspar-demo/apache-vulnerable.conf --report -f sarif     -o reports
ls reports/
```

SARIF is the format GitHub Code Scanning consumes; `dashboard` is the visual
infrastructure report.

### 2.3 CI gates

```bash
caspar scan caspar-demo/apache-hardened.conf --threshold 1.0 >/dev/null 2>&1
echo "exit: $?"     # 1 — 4.7 exceeds the 1.0 threshold

caspar scan caspar-demo/apache-hardened.conf --threshold 5.0 >/dev/null 2>&1
echo "exit: $?"     # 0 — 4.7 is below 5.0

caspar scan caspar-demo/apache-vulnerable.conf --threshold 8.0 >/dev/null 2>&1
echo "exit: $?"     # 1 — 8.7 exceeds the 8.0 threshold

caspar scan caspar-demo/apache-vulnerable.conf --exit-code >/dev/null 2>&1
echo "exit: $?"     # 0 — 8.7 is HIGH, not CRITICAL
```

> **Don't use `| tail` or `| grep` to read the exit code.** In a pipe, `$?`
> is the code of the *last* command in the chain, not `caspar`'s — you'll
> always see 0. Redirect to `/dev/null` as above.

`--threshold` returns 1 if the global score exceeds the limit. `--exit-code`
adds a tier: it returns 2 when the result is CRITICAL.

With the canonical knowledge base (right after seeding, before `refresh` or
`fetch-exploits`) none of the demo configurations reaches CRITICAL, so
`--exit-code` returns 0 for all of them — use `--threshold` to see the gate
fail. After enriching the base with public exploitation data, scores rise and
`--exit-code` starts triggering.

Note also that the gate fails on an **individual finding**, never on a
chain: the global score always comes from the worst finding, and chains don't
factor into it. The vulnerable Apache configuration triggers 4 chains, one of
them rated at 10.0, without that moving the score. If you want a gate
sensitive to composition, read the `ATTACK CHAINS TRIGGERED` section of the
output instead of the exit code.

### 2.4 Service version and exploits

```bash
caspar scan caspar-demo/apache-vulnerable.conf --service-version 2.4.49
```

2.4.49 has known CVEs (path traversal, CVE-2021-41773). Compare with a recent
version to see temporal amplification in action.

### 2.5 Unknown directives (requires Ollama)

```bash
caspar scan caspar-demo/apache-vulnerable.conf --show-uncovered
caspar scan caspar-demo/apache-vulnerable.conf --assess-unknown
```

The first lists what the base doesn't cover; the second asks a local LLM to
assess it. Without Ollama, the second fails — and that's how it should be:
the deterministic path never depends on the network or a model.

---

## Part 3 — State and lifecycle

### 3.1 `suppress` — accepting a known risk

```bash
caspar suppress ServerTokens -r "Mitigated by the WAF in front of the server"
caspar suppress --list
caspar scan caspar-demo/apache-vulnerable.conf     # the finding is gone
caspar suppress --remove ServerTokens
caspar suppress --list
```

The suppression lives in a `.caspar-suppress.json` file in the current
folder, with the reason and the date — it's an auditable decision, not a
silencing.

### 3.2 `fix` — remediation

```bash
caspar fix caspar-demo/apache-vulnerable.conf --dry-run    # just shows the diff
caspar fix caspar-demo/apache-vulnerable.conf              # writes .fixed
diff caspar-demo/apache-vulnerable.conf caspar-demo/apache-vulnerable.conf.fixed
caspar scan caspar-demo/apache-vulnerable.conf.fixed       # did the score drop?
```

`--in-place` rewrites the original. Test it only on a copy.

### 3.3 `history`, `trend`, `diff`

```bash
caspar history -n 20
caspar trend -n 20
caspar scan caspar-demo/apache-vulnerable.conf --report -f json -o before
caspar scan caspar-demo/apache-hardened.conf   --report -f json -o after
caspar diff before/*.json after/*.json
```

`diff` shows resolved issues, new issues, and the score change — it's what
backs the claim that the CVM measures evolution, not just state.

### 3.4 `explain` and `badge`

```bash
caspar explain ServerTokens -t apache-httpd
caspar badge caspar-demo/apache-vulnerable.conf
caspar badge caspar-demo/apache-vulnerable.conf --url-only
```

`explain` shows a rule's full provenance — benchmark section, CCE,
justification — without needing a scan. It's the knowledge base's audit
mechanism.

### 3.5 `doctor`

```bash
caspar doctor
caspar doctor --strict
```

### 3.6 `watch` — continuous monitoring

In one terminal session:

```bash
caspar watch caspar-demo/apache-vulnerable.conf -i 10 --log watch.log
```

In another, edit the file and watch the alert appear:

```bash
echo "ServerTokens Prod" >> caspar-demo/apache-vulnerable.conf
```

Finish with `Ctrl-C`. `watch` only stops on interrupt — pause and stop only
exist via the API and the console, a deliberate asymmetry.

---

## Part 4 — Knowledge base

### 4.1 Inspecting

```bash
caspar targets            # 12 targets with rules
caspar targets --all      # includes ones without built rules
```

### 4.2 `plugin`

```bash
caspar plugin --help          # subcommands: add, fetch, manual
caspar plugin fetch --help
caspar plugin manual --help
```

There's no `plugin list` — the listing of installed targets is the
`caspar targets` above. `plugin add` installs a new target from a benchmark
PDF (requires Ollama, see §4.3); `plugin fetch` downloads benchmarks from
public sources; `plugin manual` adds service documentation to an already-
installed plugin's RAG base.

### 4.3 Building (requires Ollama, takes hours)

**Don't run this in the middle of a validation** — it changes the knowledge
base and invalidates comparing scores with the previous steps.

```bash
caspar build --benchmark <file.pdf> --target <name> --dry-run
```

`--dry-run` shows the plan without writing. It's the safe way to verify the
build path works without waiting hours.

### 4.4 Network-based enrichment

Same warning: it changes the scores.

```bash
caspar refresh --target apache-httpd --dry-run
caspar fetch-exploits --product apache-httpd
```

After a real `refresh`, findings rise — the canonical base ships with
`GEL:L GRL:H` (default values) and enrichment replaces them with real NVD and
CISA KEV data. Confirm by comparing the `reproducible:` line before and
after: the `kb sha256` **must** change.

---

## Part 5 — REST API

```bash
caspar serve
```

In the Docker image and in `install-native.sh` the API's dependencies are
already installed. Only with a manual `pip install -e .` do you need the
extra: `pip install -e ".[api]"`.

In another session:

```bash
curl -s 127.0.0.1:2027/api/v1/health | python3 -m json.tool
curl -s 127.0.0.1:2027/api/v1/targets | python3 -m json.tool
curl -s -X POST 127.0.0.1:2027/api/v1/scans \
     -H 'Content-Type: application/json' \
     -d '{"input_path": "'$PWD'/caspar-demo/apache-vulnerable.conf"}' \
     | python3 -m json.tool | head -30
```

The full spec is at `http://127.0.0.1:2027/docs` — 44 operations across 38
paths.

**Authentication**, active only when the variable is set:

```bash
CASPAR_API_KEY=secret caspar serve
curl -s 127.0.0.1:2027/api/v1/scans                       # 401
curl -s -H 'X-API-Key: secret' 127.0.0.1:2027/api/v1/scans   # 200
```

**Check that matters for the thesis** — the CLI and the API must produce the
same score for the same input:

```bash
caspar scan caspar-demo/apache-vulnerable.conf --report -f json -o via-cli
# compare the JSON's global_temporal_score with the one returned by the POST above
```

---

## Part 6 — Web management console

### 6.1 Starting the console

**There's nothing to install or build.** The console comes ready in both
installation methods, and neither needs Node on your machine:

- **Docker** — the image builds the console during the build, in its own
  stage;
- **Native** (`install-native.sh`) — `frontend/dist` is versioned in the
  repository, so a `git clone` already brings it built.

```bash
caspar serve
```

Startup prints the API URL (`/docs`) and the CVM console URL (`/app`). If the
console is missing — only happens on a source tree where someone deleted
`dist` — the `/app` line is replaced by an explicit warning, instead of
giving you an address that returns 404. In that case: `git checkout
frontend/dist`.

> You only need Node if you're going to **edit** the React code
> (`frontend/src`). Then you run `npm install && npm run build` to
> regenerate `dist` — which must be committed, otherwise the versioned
> console falls out of sync with the code.

### 6.2 Going through the eight pages

Open `http://127.0.0.1:2027/app/` (without the trailing slash, the server
responds 307 to it).

| Page | What to check |
|---|---|
| **Dashboard** | global score, findings by severity, active chains, recent scans |
| **Assessment** | run a scan (upload and server path), history, comparison, Remediate |
| **Knowledge Base** | browse targets, rules, and chains; each rule's provenance |
| **Plugins** | installed plugins |
| **Build** | build form with a live execution log |
| **Watch** | active sessions, pause, resume, stop |
| **Reports** | generate and download reports |
| **Settings** | theme, preferences, accepted risks (suppressions), base health |

**Specific checks:**

1. **Remediate shows but doesn't apply.** In Assessment → Remediate, generate
   the patch preview. The file on disk **must not** change — writing via
   HTTP is deliberately nonexistent.
2. **Suppressions in Settings → Accepted risks.** Create one, confirm it
   appears in the file; remove it, confirm it disappears.
3. **Watch has pause and stop**, which the CLI doesn't — see §6.3, which is a
   full procedure, not a list item.
4. **Light and dark theme** with the selector.
5. **Finding detail.** Click a row in the findings table (on the Dashboard or
   in a scan result). Opens a panel with the description, the potential
   impact, the exploitation scenario, the remediation, and the justification
   for **each CCSS metric**. It's the same information the Knowledge Base
   shows for the corresponding rule.

> The console at `/app` is the only Web interface. The Jinja2 dashboard that
> used to exist at `/dashboard` has been removed — if you find a reference to
> it in old notes, that address returns 404.

---

### 6.3 Testing `watch` mode in the console

`watch` is the hardest thing to test, because three different things all
look like "the panel isn't moving." This procedure separates them.

#### Step 0 — the trap: the service has to be running

This has brought down two validation VMs. Apache and NGINX both start
automatically and compete for port 80; NGINX usually wins, and Apache ends
up `failed`. `--live` still returns a score — it reads the on-disk
configuration, on purpose — and the easy misreading is that the CVM isn't
reacting.

```bash
systemctl is-active apache2 nginx     # must say "active" twice
sudo ss -lptn 'sport = :80'           # only apache2 here
```

If NGINX is holding port 80, apply §1.1 (move it to 8080) — stopping NGINX
only holds until the next reboot. As of the current version, a scan against
a stopped service **warns** instead of silently returning a score.

#### Step 1 — use the demo configuration, not the service

To see the mechanism work, use the configuration prepared for it:

```bash
python3 scripts/watch_demo.py --prepare
```

Creates `.watch_demo/httpd.conf` and prints the path to watch. Copying your
own `/etc/apache2/apache2.conf` **also works, but usually shows nothing** —
see the Step 3 warning.

> **The filename matters.** Plugin selection is done by name — a
> `demo.conf` doesn't match any plugin, and the session dies with
> "No registered plugin can handle input". Keep `apache2.conf`,
> `nginx.conf`, `sshd_config`, etc.

#### Step 2 — start the session from the console

In **Watch → Start session**, give the path
(`/home/<user>/watch-demo/apache2.conf`) and a short interval (2 seconds) so
you don't have to wait. The API equivalent, useful for confirming what the
console is doing:

```bash
curl -s -X POST 127.0.0.1:2027/api/v1/watch \
     -H 'Content-Type: application/json' \
     -d '{"path": "'$HOME'/watch-demo/apache2.conf", "interval": 2}'
```

The response carries the `watch_session`. Within a few seconds it should
appear in the list with `live: true` and `runner_state: "running"`.

#### Step 3 — triggering the change

> **Why "I edited it and nothing changed."** This is the number-one `watch`
> confusion, and it's almost never a malfunction. The global score is the
> **worst individual finding**. If you edit a directive whose finding is
> *below* that maximum, the CVM records the new issue — the issue count goes
> up — but the **score doesn't move**, because the top stays where it was.
> Worse still: directives like `Timeout` have no rule at all (in a normal
> install ~12 directives go uncovered), and touching them changes absolutely
> nothing. Editing a source `/etc/apache2/apache2.conf` almost always lands
> in one of these two cases, and it looks like watch is dead.

In another terminal, apply the prepared steps:

```bash
python3 scripts/watch_demo.py --auto      # all of them, 8s apart
python3 scripts/watch_demo.py --step 1    # or one at a time
```

Each step remediates whichever finding is on top, exposing the next one.
Measured on this fixture (reconfirm with `--verify`):

| Step | Change | Global score |
|---|---|---|
| — | initial state | **8.7** |
| 1 | `User root` → `www-data` | **7.9** |
| 2 | `Group root` → `www-data` | **7.1** |
| 3 | `ServerTokens Full` → `Prod` | **6.0** |
| 4 | `ServerSignature On` → `Off` | 6.0 |
| 5 | `TraceEnable On` → `Off` | 6.0 |

Steps 1–3 make the number drop in the panel. **Steps 4 and 5 don't** — and
that's the correct behavior, not a failure: from 6.0 on, the top finding
becomes a `Header` finding these steps don't touch. The issue list gets
shorter, the score stays. Worth seeing both cases, because it's exactly the
difference that makes `watch` look broken when it isn't.

API confirmation (`events` must grow with each step):

```bash
curl -s 127.0.0.1:2027/api/v1/watch/$S | python3 -m json.tool | head -20
```

Measured latency: **~2 seconds** between writing the file and the new event,
with `interval=2`.

To reset and repeat:

```bash
python3 scripts/watch_demo.py --reset
```

#### Step 4 — pause, resume, stop

These are capabilities the CLI doesn't have. Tested via the console's
buttons or:

```bash
S=<watch_session>
curl -s -X POST 127.0.0.1:2027/api/v1/watch/$S/pause
curl -s -X POST 127.0.0.1:2027/api/v1/watch/$S/resume
curl -s -X POST 127.0.0.1:2027/api/v1/watch/$S/stop
```

`runner_state` should go through `running → paused → running → stopped`.

> **Why does `live` stay `true` on a paused session?** They're two
> independent signals: `live` comes from the heartbeat, and a paused session
> keeps beating on purpose. `runner_state` is what drives the label. A
> session started by `caspar watch` in the terminal has no `runner_state`
> (this process doesn't own it) and is read only by the heartbeat.

#### Step 5 — only now, the real service

With the mechanism already confirmed, repeat against the service, which is
the dissertation's scenario:

```bash
sudo cp /etc/apache2/conf-available/security.conf /tmp/security.conf.bak
sudo tee -a /etc/apache2/conf-available/security.conf >/dev/null <<'EOF'

# --- Deliberate degradation for CVM testing (remove afterward) ---
ServerTokens Full
ServerSignature On
TraceEnable On
EOF
sudo apache2ctl configtest && sudo systemctl reload apache2
```

`reload` must say it ran. If it says `apache2.service is not active, cannot
reload`, go back to Step 0 — the changes **are not in effect** and the score
you're seeing isn't the running service's.

Restore at the end:

```bash
sudo cp /tmp/security.conf.bak /etc/apache2/conf-available/security.conf
sudo systemctl reload apache2
```

#### If the panel doesn't move — in this order

| Symptom | Likely cause | Confirmation |
|---|---|---|
| **Score doesn't change but issues go up** | **normal** — the edited finding is below the top one | compare `total_issues` between events: if it grows, watch is working |
| **Neither score nor issues change** | directive has no rule in the knowledge base | `caspar scan <file> --show-uncovered` |
| Session disappears right after creation | filename doesn't match a plugin | server log: "No registered plugin can handle input" |
| Score doesn't change after editing | edited file ≠ watched file | compare the session's `path` with what you edited |
| Score doesn't change with the service | `reload` failed; service stopped | `systemctl is-active apache2` |
| List shows only stopped sessions | old sessions from previous runs | the console opens on the live session; `runner_state` tells which |
| Nothing shows up in the list | session never actually ran | `tail` the `caspar serve` terminal |
| Dark screen when returning to a page | render error (fixed) | browser console (F12) |

The first two rows cover the vast majority of "watch isn't moving" cases.
Before suspecting the mechanism, confirm that the directive you edited **has
a rule** and that its finding **is the highest** in the file.

---

### 6.4 Vulnerable Docker images

A deliberately insecure image is the cleanest way to test: it doesn't touch
the system, always gives the same result, and doesn't need `sudo`. The CVM
reads the configuration from inside the image via the `docker://` scheme.

The repository ships two:

```bash
docker build -t caspar-vuln-apache:test -f tests/docker_fixtures/Dockerfile.vulnerable tests/docker_fixtures/
docker build -t caspar-vuln-nginx:test docker/nginx-vulnerable/
```

Evaluate (no need for the container to be running — the image just has to
exist):

```bash
caspar scan docker://caspar-vuln-apache:test
caspar scan docker://caspar-vuln-nginx:test
```

Values measured in this version:

| Image | Score | Highest finding | Chains |
|---|---|---|---|
| `caspar-vuln-apache:test` | **8.7 HIGH** | `User root` (8.7) | 9 |
| `caspar-vuln-nginx:test` | **7.5 HIGH** | — | 3 |

The Apache image is the same configuration `watch_demo.py` uses, which makes
it useful for comparing the two paths: the one-off scan of the image and the
watch session over the file should give the same starting score (8.7).

These images also serve the console's **Assessment** page: build them,
evaluate via `docker://`, and the result shows up in the history like any
other.

> To test `--live` against a service actually running inside a container
> (instead of the on-disk configuration), the container has to be active and
> the configuration accessible — see §1.3 on what `--live` observes.

---

## Part 7 — Test suite

```bash
pip install -e ".[dev]"
python3 -m pytest tests/ -q
```

The criterion is **zero failures and zero errors**. The total varies with
which source files are present (see [INSTALL.md §5](../INSTALL.md));
`passed` alongside `skipped` is a valid result.

To see the reason for each skip:

```bash
python3 -m pytest tests/ -q -rs 2>&1 | grep SKIPPED | sort | uniq -c
```

---

## Part 8 — Recording results

Fill in as you go. This is the table that backs the dissertation's
validation section.

| # | Check | Expected | Obtained | ✓/✗ |
|---|---|---|---|---|
| 1 | `caspar targets` | 12 targets | | |
| 2 | Default Apache (`--live`) | reference score | | |
| 3 | After degradation 1 (info disclosure) | score rises, chain active | | |
| 4 | After degradation 2 (permissions) | score rises | | |
| 5 | After degradation 3 (TLS) | score rises | | |
| 6 | After restore | returns to #2's value | | |
| 7 | Determinism (5 scans) | identical hash | | |
| 8 | The four report formats | 4 files generated | | |
| 9 | `--threshold` / `--exit-code` | exit 1 / 2 | | |
| 10 | `suppress` creates and removes | finding disappears and returns | | |
| 11 | `fix --dry-run` doesn't write | file untouched | | |
| 12 | `diff` between vulnerable and hardened | negative delta | | |
| 13 | API: score matches CLI | identical values | | |
| 14 | API: `X-API-Key` | 401 without key, 200 with | | |
| 15 | Console: all 8 pages load | no console errors | | |
| 16 | Console: Remediate doesn't write | file untouched | | |
| 16a | Console: finding detail (§6.2.5) | impact, remediation, and per-metric justification | | |
| 16b | Watch in the console (§6.3) | score rises after editing; `running→paused→running→stopped` | | |
| 16c | Watch: invalid session | shows as "Failed" with the reason | | |
| 17 | Test suite | 0 failures, 0 errors | | |

**Environment:** distribution, Python version, installation method (pip or
Docker), and the `reproducible:` line from a scan. Without it, the numbers
aren't comparable across machines.
